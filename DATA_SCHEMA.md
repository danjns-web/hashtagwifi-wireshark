# HashtagWiFi Check: `report` data schema (v1, prototype)

`build_report()` in `hashtagwifi_check.lua` returns `text, findings, report`. `report` is one Lua table holding every result, for the visual HTML renderer (`hashtagwifi_check_html.lua`, `htw_render_html(report)`). All numbers are plain Lua numbers. Percentages are 0 to 100. MAC addresses are lower-case hex with colons. A missing measurement is `nil`. Lists are arrays (1..n) and are already sorted as described. Empty lists are empty tables, never nil.

```
report = {
  version   = "0.3",                 -- plugin version string
  schema    = 1,                     -- schema version (this document)
  no_wlan   = false,                 -- true if the capture has no 802.11 frames (then only this flag and summary.wlan_frames = 0 are reliable)
  footer_line = "HashtagWiFi Check, a free tool by Dan Jones: https://hashtagwifi.com" or nil,

  summary = {
    duration_s = 355.1,
    wlan_frames = 227402, data = 1125, management = 11047, control = 215230,
    bssids = 4, clients = 10,
    ssids = { "ExampleWiFi", ... },            -- sorted; "<hidden>" for hidden SSIDs
    channels = { { channel = 6, frames = 226890 }, ... },   -- sorted by channel
    bands = { { band = "2.4 GHz", frames = 226890 }, ... }, -- band is "2.4 GHz", "5 GHz" or "6 GHz"
    duration_text = "6 min 55 s",   -- text form of the duration; "n/a (merged capture)" for a merged capture
    merged_capture = true or nil,   -- true only when the capture spans more than 30 days (merged files)
    have_radio = true,     -- radiotap/PPI present
    have_signal = true, have_airtime = true,
    protected_frames = 878,
  },

  findings = {                       -- sorted worst first (Problem, Watch, OK)
    { severity = "Problem" | "Watch" | "OK",
      section  = "retries" | "signal" | "roaming" | "airtime" | "overhead" | "csa" | "security"
               | "joining" | "channel_load" | "legacy_rates" | "capabilities",
      title    = "512 deauthentication/disassociation frame(s)",
      text     = "one-line plain-English explanation",
      filter   = "wlan.fc.type_subtype == 10 || ..." or nil },
  },
  counts = { problem = 3, watch = 3, ok = 3 },

  retries = {
    overall = { retries = 272, frames = 227402, pct = 0.1, severity = "OK" },
    per_bssid  = { { mac, ssid (or nil), retries, frames, pct, severity }, ... },  -- worst first, only devices with >= MIN_FRAMES_FOR_RATE
    per_client = { { mac, ssid = nil, retries, frames, pct, severity }, ... },     -- worst first
  },

  signal_rate = {
    available = true,                -- false if no signal field in the capture
    per_client = {                   -- weakest median signal first
      { client, severity,
        signal_median, signal_min, signal_max,            -- dBm
        rate_median, rate_min, rate_max,                  -- Mbps, nil if no data frames
        payload_rate_median, payload_frames,              -- median rate (Mbps) and count of payload data frames only (client to AP, no null or EAPOL)
        mcs_min, mcs_max,                                 -- numeric MCS index across all PHY types, or nil
        phy  = "HE" | "EHT" | "VHT" | "HT" | "legacy" | nil,  -- highest PHY type seen from this client
        nss_max = number or nil },                        -- spatial streams (VHT/EHT; HE uses NSTS as an upper bound)
    },
    sniffer_close_clients = { "mac", ... } or nil,  -- clients with median signal above -30 dBm: sniffer next to the client
  },

  roaming = {
    associations = 0, reassociations = 4, deauths = 512, disassocs = 0,
    roams = {                        -- timed roams, slowest first
      { client, to_bssid (or nil), ms, frame, severity,
        kind = "reassoc+eapol" | "reassoc_ft" | "assoc+eapol",
        method = "ft" | "psk" | "eap",   -- ft: 802.11r FT; psk: 4-way handshake only (PSK, PMK cache or OKC); eap: EAP exchange seen (802.1X)
        method_text = "802.11r FT" },    -- plain label for method
    },
    reconnects = {                   -- client rejoined the same AP, not counted as a roam
      { client, bssid, ms, frame, kind = "reconnect_same_ap", from_kind },
    },
    incomplete = { { client, to_bssid, frame, kind }, ... },  -- request seen, no completion
    failed = { { client, bssid, frame, kind = "Association" | "Reassociation", status, status_text }, ... },
    deauth_reasons = { { code, count, text }, ... },          -- most frequent first; protected (802.11w) frames have no code and protected = true
    deauth_bursts = {                -- 10 or more deauth/disassoc frames from one sender to one receiver within 1 second
      { sender, receiver, frames, peak_per_second, first_frame, broadcast (true/false), severity },
    },
  },

  airtime = {
    available = true,
    total_ms = 24320, duration_s = 355.1, busy_pct = 6.8,
    per_bssid  = { { mac, ssid, ms, pct }, ... },   -- largest first, pct of total airtime
    per_client = { { mac, ssid = nil, ms, pct }, ... },
    control_frames_note = "text explaining how ACK/CTS are counted",
  },

  overhead = { beacons = 10053, probe_requests = 148, probe_responses = 279,
               frames_pct = 4.6,
               channel_time_pct = 4.4 or nil,             -- beacon and probe airtime as a share of channel time (used for severity)
               captured_airtime_share_pct = 64.7,         -- old v0.2 figure: share of the airtime of the frames in the file
               basis = "channel_time" | "unavailable_merged_capture",
               severity = "OK" | "Watch" | "Problem" },

  csa = {
    events = { { kind, bssid, new_channel (or nil), frame, time_s }, ... },
    multi_channel_bssids = { { bssid, channels = {1, 6} }, ... },
  },

  security = {                       -- one entry per SSID, sorted by SSID
    { ssid, kinds = { "PSK (WPA2-Personal)", ... } },
  },
}
```

New in v0.3, four more tables follow `security` in the report:

```
report.joining = {                   -- section 9, "Joining the network"
  handshakes = {                     -- one EAPOL 4-way handshake per client and BSSID
    { client, bssid, frame,
      started_by = "association" | "reassociation" | "eapol",
      m1, m2, m3, m4,                -- how many of each EAPOL message were seen
      retransmissions,
      result = "complete" | "complete, with retransmissions" | "message 4 not seen"
             | "wrong passphrase or key mismatch",
      severity },
  },
  refused = {                        -- AP refused the join
    { client, bssid, kind, status, status_text, frame, severity },   -- status 17 and 18 Problem, 30 Watch
  },
  unanswered = {                     -- request with no same-kind response within 100 ms
    { client, ap, kind = "Authentication request" | "Association request" | "Reassociation request", frame },
  },
},

report.channel_load = {              -- section 10, "Channel load"
  channel_busy_pct = 6.8 or nil,     -- captured frame airtime over capture time
  bss_load = {                       -- BSS Load (QBSS) advertised in beacons; Watch from 40%, Problem from 80%
    { bssid, ssid, average_pct, max_pct, max_stations, samples, severity },
  },
},

report.legacy_rates = {              -- section 11, "Legacy rates and protection"
  { bssid, ssid, band, lowest_basic_mbps,
    legacy_b_basic_rates = { 1, 2, 5.5, 11 },   -- 802.11b rates that are basic, 2.4 GHz only
    erp_protection = true | false,
    ht_protection = 0..3 },                     -- 3 = non-HT mixed
},

report.capabilities = {              -- section 12, "Roaming and security capabilities" (information)
  { ssid, bssids = { "mac", ... },
    dot11k_neighbor_report = true | false,
    dot11v_bss_transition = true | false,
    dot11r_ft = true | false,
    pmf = "required" | "capable" | "off" | "not seen" },
},

report.retries.small_capture_note = "Small capture (N frames): treat percentages as a hint, not a measurement." or nil
```

## JSON export

The JSON export is the same `report` table written as JSON, plus a few top-level fields.

How to produce it:

- Headless: `HTW_JSON_OUT=report.json tshark -r capture.pcap -q -X lua_script:hashtagwifi_check.lua`. It can be combined with `HTW_HTML_OUT`.
- In Wireshark: the **Export JSON** button in the report window, next to **Visual report**. The file is saved next to the temporary HTML report, or in the home folder.
- In the HTML report: the **Download JSON** button, next to Export PDF and Download HTML. The same JSON is embedded in the page in `<script type="application/json" id="htw-json">`.

Top-level fields added for JSON:

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | JSON schema version, "1.0" |
| `tool` | string | "HashtagWiFi Check" |
| `tool_version` | string | plugin version, "0.3" |
| `generated_at` | string | ISO 8601 time in UTC, for example "2026-12-08T11:33:19Z" |
| `capture_name` | string | capture file name, omitted if unknown |
| `wireshark_version` | string | Wireshark or tshark version, if available |

Rules:

- The Lua report's `version` and `schema` are removed from the JSON.
- Every `severity` is lower case in JSON: "problem", "watch", "ok".
- Empty lists are `[]`. Missing measurements are left out or are `null`. NaN and infinity become `null`.
- Keys are written in a stable order. `</` is escaped as `<\/` so the embedded block in the HTML cannot close early.

Trimmed example:

```json
{
  "schema_version": "1.0",
  "tool": "HashtagWiFi Check",
  "tool_version": "0.3",
  "generated_at": "2026-12-08T11:33:19Z",
  "capture_name": "example-capture.pcap",
  "wireshark_version": "4.4.19",
  "counts": { "ok": 6, "problem": 0, "watch": 4 },
  "roaming": {
    "roams": [
      { "client": "02:00:00:00:00:11", "to_bssid": "02:00:00:00:01:01", "ms": 144.875,
        "frame": 201267, "kind": "reassoc+eapol", "method": "psk",
        "method_text": "4-way handshake only: PSK, PMK cache or OKC", "severity": "watch" }
    ],
    "deauth_bursts": [
      { "sender": "02:00:00:00:01:02", "receiver": "02:00:00:00:00:12", "frames": 128,
        "peak_per_second": 128, "first_frame": 9556, "broadcast": false, "severity": "watch" }
    ]
  },
  "joining": {
    "handshakes": [
      { "client": "02:00:00:00:00:12", "bssid": "02:00:00:00:01:01", "frame": 9619,
        "started_by": "reassociation", "m1": 1, "m2": 1, "m3": 1, "m4": 1,
        "retransmissions": 0, "result": "complete", "severity": "ok" }
    ]
  },
  "channel_load": { "channel_busy_pct": 6.85, "bss_load": [] },
  "legacy_rates": [
    { "bssid": "02:00:00:00:01:03", "ssid": "DIRECT-example", "band": "2.4 GHz",
      "lowest_basic_mbps": 6, "legacy_b_basic_rates": [], "erp_protection": false, "ht_protection": 0 }
  ],
  "capabilities": [
    { "ssid": "ExampleWiFi", "bssids": ["02:00:00:00:01:01", "02:00:00:00:01:02"],
      "dot11k_neighbor_report": true, "dot11v_bss_transition": true, "dot11r_ft": false, "pmf": "off" }
  ]
}
```

## Changes in plugin v0.3 (8 Dec 2026)

- JSON export added (see above).
- `roaming.roams[]` has `method` and `method_text`. Roam severity depends on the method: 802.11r FT Watch above 50 ms and Problem above 150 ms; 4-way handshake only Watch above 100 ms and Problem above 150 ms; EAP seen Watch above 300 ms and Problem above 700 ms.
- `roaming.reconnects[]` lists clients that rejoined the same AP. They are not counted as roams.
- Deauth/disassoc severity is by reason class and bursts, not by the raw count. `roaming.deauth_bursts[]` lists bursts. Protected (802.11w) deauths are shown as "protected (802.11w), reason not readable".
- New `joining`, `channel_load`, `legacy_rates` and `capabilities` tables (sections 9 to 12).
- `overhead.channel_time_pct` is the share of channel time and is used for severity (Watch from 20%, Problem from 50%). `overhead.captured_airtime_share_pct` keeps the old v0.2 figure.
- Low data rate uses payload data frames only, with at least 20 of them (`signal_rate.per_client[].payload_rate_median`, `payload_frames`).
- Per-device retry rates need at least 100 frames sent by the device. `retries.small_capture_note` appears for captures under 10,000 frames.
- The airtime-hog finding is only raised when the channel is at least 20% busy.
- `summary.duration_text` and `summary.merged_capture` describe merged captures.

## Changes in plugin v0.2 (11:40, 8 Dec 2026)

- `retries.per_bssid` and `retries.per_client` now count frames **transmitted by** the device (`wlan.ta`), so the percentage is the device's own retries. Earlier versions counted frames where the device was sender or receiver.
- `roaming.roams[].kind` can be `reassoc+eapol`, `reassoc_ft` or `assoc+eapol`. EAPOL message 4 is only paired with a pending roam on the same BSSID.
- `roaming.incomplete[].kind` can also be `abandoned_reassoc`: a reassociation that was not completed before the client associated to another BSSID.
- `signal_rate.per_client[]` now has `phy` (EHT, HE, VHT, HT or legacy) and `nss_max`.
- `airtime.control_frames_note` says how control frames are handled: counted by receiver address for known clients, in frame counts only.
