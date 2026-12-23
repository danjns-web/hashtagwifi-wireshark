-- HashtagWiFi Check
-- Copyright (C) 2026 Dan Jones
--
-- This program is free software; you can redistribute it and/or modify
-- it under the terms of the GNU General Public License as published by
-- the Free Software Foundation; either version 2 of the License, or
-- (at your option) any later version.
--
-- This program is distributed in the hope that it will be useful,
-- but WITHOUT ANY WARRANTY; without even the implied warranty of
-- MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
-- GNU General Public License for more details.
--
-- You should have received a copy of the GNU General Public License along
-- with this program; if not, see <https://www.gnu.org/licenses/>.
--
-- SPDX-License-Identifier: GPL-2.0-or-later
--
-- HashtagWiFi Check: a one-click 802.11 capture health check for Wireshark.
-- Version 0.3. Works on Wireshark 4.x and 5.x, Mac, Windows and Linux.
--
-- GUI:      Tools > HashtagWiFi Check
-- Headless: tshark -r capture.pcap -q -X lua_script:hashtagwifi_check.lua
--

------------------------------------------------------------------------
-- THRESHOLDS: change these to suit your network.
------------------------------------------------------------------------
local T = {
  RETRY_WATCH_PCT     = 10,   -- retry rate (%) at or above this is "Watch"
  RETRY_PROBLEM_PCT   = 20,   -- retry rate (%) at or above this is "Problem"
  MIN_FRAMES_FOR_RATE = 100,  -- ignore devices with fewer frames than this for rates (A4)
  MIN_FRAMES_OVERALL  = 50,   -- do not grade the overall retry rate below this many frames
  MIN_PAYLOAD_FRAMES  = 20,   -- low-rate check needs at least this many payload data frames from the client
  -- A3: roam time targets by method (watch above / problem above), in ms
  ROAM_FT_WATCH_MS    = 50,   -- 802.11r FT
  ROAM_FT_PROBLEM_MS  = 150,
  ROAM_PSK_WATCH_MS   = 100,  -- (re)association then 4-way only (PSK, PMK cache, OKC)
  ROAM_PSK_PROBLEM_MS = 150,
  ROAM_EAP_WATCH_MS   = 300,  -- full 802.1X with an EAP exchange seen
  ROAM_EAP_PROBLEM_MS = 700,
  SMALL_CAPTURE_FRAMES = 10000,  -- A4: below this, add a small-capture note to retries
  SNIFFER_CLOSE_DBM   = -30,  -- A5: median above this means the sniffer was next to the client
  HOG_MIN_BUSY_PCT    = 20,   -- A6: airtime-hog check only when the channel is this busy
  BUSY_WATCH_PCT      = 40,   -- B2: channel busy / BSS Load
  BUSY_PROBLEM_PCT    = 80,
  RSSI_WATCH_DBM      = -67,  -- median signal below this is "Watch"
  RSSI_PROBLEM_DBM    = -75,  -- median signal below this is "Problem"
  RATE_WATCH_MBPS     = 24,   -- median data rate below this is "Watch"
  RATE_PROBLEM_MBPS   = 12,   -- median data rate below this is "Problem"
  ROAM_WATCH_MS       = 100,  -- roam (reassoc request to key handshake done) slower than this is "Watch"
  ROAM_PROBLEM_MS     = 500,  -- ... slower than this is "Problem"
  MGMT_WATCH_PCT      = 20,   -- beacon + probe share of airtime at or above this is "Watch"
  MGMT_PROBLEM_PCT    = 50,   -- ... at or above this is "Problem" (share of channel time)
  AIRTIME_WATCH_PCT   = 50,   -- one device using this much of the capture's airtime is "Watch"
  DEAUTH_WATCH_COUNT  = 5,    -- this many deauth/disassoc frames is "Watch"
  DEAUTH_PROBLEM_COUNT= 20,   -- ... this many is "Problem"
  TOP_N               = 10,   -- how many rows to show in each table
}

-- The footer line at the end of the report. Set to nil or "" to remove it.
local FOOTER_LINE = "HashtagWiFi Check, a free tool by Dan Jones: https://hashtagwifi.com"

-- Severity markers. Emoji show in the Wireshark Qt window. If a terminal shows
-- boxes or question marks instead, set USE_EMOJI = false for ASCII markers.
local USE_EMOJI = false
local MARK = USE_EMOJI and { Problem = "🔴", Watch = "🟠", OK = "🟢" }
                      or  { Problem = "[!]", Watch = "[~]", OK = "[+]" }
local RULE_CHAR = "-"    -- ASCII rules; use "─" / "═" instead for Unicode rules
local DBL_CHAR = "="
local WIDTH = 76   -- width of the report in characters
local VERSION = "0.3"
local PLUGIN_DIR = (debug and debug.getinfo and debug.getinfo(1, "S").source or ""):match("^@(.*[\\/])") or "./"

------------------------------------------------------------------------
-- Field extractors (created safely, so a field missing in one Wireshark
-- version does not stop the plugin loading).
------------------------------------------------------------------------
local function F(name)
  local ok, f = pcall(Field.new, name)
  if ok then return f end
  return nil
end

local f = {
  time      = F("frame.time_relative"),
  len       = F("frame.len"),
  ftype     = F("wlan.fc.type"),
  fsub      = F("wlan.fc.subtype"),
  retry     = F("wlan.fc.retry"),
  prot      = F("wlan.fc.protected"),
  ta        = F("wlan.ta"),
  ra        = F("wlan.ra"),
  sa        = F("wlan.sa"),
  bssid     = F("wlan.bssid"),
  ssid      = F("wlan.ssid"),
  dschan    = F("wlan.ds.current_channel"),
  chan      = F("wlan_radio.channel"),
  freq      = F("wlan_radio.frequency"),
  sig       = F("wlan_radio.signal_dbm"),
  sig_rt    = F("radiotap.dbm_antsignal"),
  rate      = F("wlan_radio.data_rate"),
  dur       = F("wlan_radio.duration"),
  mcs_n     = F("wlan_radio.11n.mcs_index"),
  mcs_ac    = F("wlan_radio.11ac.mcs"),
  reason    = F("wlan.fixed.reason_code"),
  status    = F("wlan.fixed.status_code"),
  tagnum    = F("wlan.tag.number"),
  akm       = F("wlan.rsn.akms.type"),
  wpa_akm   = F("wlan.wfa.ie.wpa.akms.type"),
  privacy   = F("wlan.fixed.capabilities.privacy"),
  eapol_msg = F("wlan_rsna_eapol.keydes.msgnr"),
  csa_ch    = F("wlan.csa.new_channel_number"),
  act_cat   = F("wlan.fixed.category_code"),
  act_code  = F("wlan.fixed.action_code"),
  auth_alg  = F("wlan.fixed.auth.alg"),
  nss_ac    = F("wlan_radio.11ac.nss"),
  he_mcs    = F("radiotap.he.data_3.data_mcs"),
  he_nsts   = F("radiotap.he.data_6.nsts"),
  eht_mcs   = F("radiotap.eht.user_info.mcs"),
  eht_nss   = F("radiotap.eht.user_info.nss"),
  eht_mcs_w = F("wlan_radio.11be.mcs"),
  eht_nss_w = F("wlan_radio.11be.nsts"),
  chan_flags= F("radiotap.channel.flags"),
  badfcs    = F("radiotap.flags.badfcs"),
  malformed = F("_ws.malformed"),
  epoch     = F("frame.time_epoch"),
  da        = F("wlan.da"),
  eap_code  = F("eap.code"),
  auth_seq  = F("wlan.fixed.auth_seq"),
  qbss_cu   = F("wlan.qbss.cu"),
  qbss_scount = F("wlan.qbss.scount"),
  rates     = F("wlan.supported_rates"),
  xrates    = F("wlan.extended_supported_rates"),
  erp_prot  = F("wlan.erp_info.use_protection"),
  ht_prot   = F("wlan.ht.info.ht_protection"),
  rm_nr     = F("wlan.rmcap.b1"),
  bt_trans  = F("wlan.extcap.b19"),
  mdid      = F("wlan.mobility_domain.mdid"),
  mfpc      = F("wlan.rsn.capabilities.mfpc"),
  mfpr      = F("wlan.rsn.capabilities.mfpr"),
  tods      = F("wlan.fc.tods"),
  eapol     = F("eapol.type"),
}

local function v1(fx)            -- first value of a field, or nil
  if not fx then return nil end
  local fi = fx()
  if fi == nil then return nil end
  return fi.value
end
local function all(fx)           -- all values of a field, as a list
  if not fx then return {} end
  local out = {}
  for _, fi in ipairs({ fx() }) do out[#out + 1] = fi.value end
  return out
end
local function num(v)
  if v == nil then return nil end
  if type(v) == "number" then return v end
  if type(v) == "boolean" then return v and 1 or 0 end
  return tonumber(tostring(v))
end
local function str(v) if v == nil then return nil end return tostring(v) end
-- MAC address as plain lower-case hex (no vendor name resolution)
local function mac(fx)
  if not fx then return nil end
  local fi = fx()
  if fi == nil then return nil end
  local ok, hex = pcall(function() return fi.range:bytes():tohex() end)
  if ok and hex and #hex == 12 then
    hex = hex:lower()
    return (hex:gsub("(%x%x)", "%1:"):sub(1, 17))
  end
  return tostring(fi.value)
end
-- SSID as readable text
local function ssid_of(fx)
  if not fx then return nil end
  local fi = fx()
  if fi == nil then return nil end
  local ok, s = pcall(function() return fi.range:string() end)
  if ok and s then return s end
  return tostring(fi.value)
end

------------------------------------------------------------------------
-- Decoders
------------------------------------------------------------------------
local REASON = {
  [1]="unspecified reason", [2]="previous authentication no longer valid",
  [3]="station is leaving (or has left)", [4]="inactive for too long",
  [5]="AP cannot handle all associated stations", [6]="class 2 frame from non-authenticated station",
  [7]="class 3 frame from non-associated station", [8]="station is leaving the BSS",
  [9]="station not authenticated when requesting association", [10]="power capability not acceptable",
  [11]="supported channels not acceptable", [12]="BSS transition management", [13]="invalid element",
  [14]="message integrity (MIC) failure", [15]="4-way handshake timeout (often a wrong password)",
  [16]="group key handshake timeout", [17]="4-way handshake element mismatch",
  [18]="invalid group cipher", [19]="invalid pairwise cipher", [20]="invalid AKM",
  [21]="unsupported RSN version", [22]="invalid RSN capabilities", [23]="802.1X authentication failed",
  [24]="cipher suite rejected by policy", [25]="TDLS teardown, peer unreachable", [26]="TDLS teardown, unspecified",
  [32]="QoS-related reason", [33]="not enough bandwidth for this QoS station",
  [34]="too many frames not acknowledged (poor channel conditions)", [35]="transmitting outside its TXOP limits",
  [36]="requesting station leaving", [37]="requesting station no longer using the stream",
  [38]="requesting station needs setup", [39]="timeout", [45]="peer key mismatch",
  [46]="authorised access limit reached", [47]="external service requirements",
  [48]="invalid fast transition action frame count", [49]="invalid PMKID", [50]="invalid MDE", [51]="invalid FTE",
  [65]="mesh channel switch, regulatory requirement", [66]="mesh channel switch, unspecified",
  [71]="the AP said the signal was too weak (poor RSSI)",
}
local STATUS = {
  [0]="success", [1]="unspecified failure", [10]="capabilities not supported",
  [11]="reassociation denied, no existing association", [12]="association denied for another reason",
  [13]="authentication algorithm not supported", [14]="authentication sequence out of order",
  [15]="challenge failure", [16]="authentication timeout", [17]="AP cannot handle more stations",
  [18]="basic rates not supported", [30]="rejected temporarily, try again later (PMF)",
  [31]="robust management frame policy violation", [37]="request declined", [40]="invalid element",
  [43]="invalid AKM", [53]="invalid PMKID", [72]="invalid RSN element contents",
  [76]="SAE anti-clogging token required", [77]="SAE group not supported",
  [82]="rejected, BSS transition suggested",
}
local AKM = {
  [1]="802.1X (WPA2-Enterprise)", [2]="PSK (WPA2-Personal)", [3]="FT over 802.1X", [4]="FT-PSK",
  [5]="802.1X-SHA256", [6]="PSK-SHA256", [8]="SAE (WPA3-Personal)", [9]="FT-SAE",
  [11]="Suite B 802.1X", [12]="Suite B 192-bit (WPA3-Enterprise 192)", [13]="FT 802.1X-SHA384",
  [18]="OWE (Enhanced Open)", [24]="SAE-EXT-KEY (WPA3-Personal)", [25]="FT-SAE-EXT-KEY",
}
local function reason_text(c) return REASON[c] or ("reason code " .. tostring(c)) end
local function status_text(c) return STATUS[c] or ("status code " .. tostring(c)) end

local function band_of(freq, ch)
  if freq then
    if freq < 3000 then return "2.4 GHz" elseif freq < 5925 then return "5 GHz" else return "6 GHz" end
  end
  if ch then
    if ch <= 14 then return "2.4 GHz" else return "5 GHz" end
  end
  return nil
end

local function is_group(addr)
  if not addr then return true end
  local first = tonumber(addr:sub(1, 2), 16)
  return first == nil or (first % 2 == 1)   -- group bit set (broadcast/multicast)
end

------------------------------------------------------------------------
-- Statistics collection
------------------------------------------------------------------------
------------------------------------------------------------------------
-- Capture file name (base name only)
------------------------------------------------------------------------
local function basename(p)
  if not p or p == "" then return nil end
  return (p:gsub("[/\\]+$", ""):match("([^/\\]+)$"))
end

local function capture_name()
  -- GUI: Wireshark exposes get_filename() in some versions
  if type(get_filename) == "function" then
    local ok, n = pcall(get_filename)
    if ok and n and n ~= "" then return basename(n) end
  end
  -- tshark on Linux: read our own command line for -r <file>
  local fh = io.open("/proc/self/cmdline", "rb")
  if fh then
    local s = fh:read("*a"); fh:close()
    local args = {}
    for x in s:gmatch("[^%z]+") do args[#args + 1] = x end
    for i = 1, #args do
      if args[i] == "-r" and args[i + 1] then return basename(args[i + 1]) end
      local v = args[i]:match("^%-r(.+)$")
      if v then return basename(v) end
    end
  end
  -- optional override for other systems
  local env = os.getenv("HTW_CAPTURE_NAME")
  if env and env ~= "" then return basename(env) end
  return nil
end

local S

local function new_dev()
  return { frames = 0, retries = 0, airtime = 0, sig = {}, rate = {}, mcs = {}, tx = 0,
           nss = {}, phy = {}, tx_frames = 0, tx_retries = 0 }
end

local function reset()
  S = {
    frames = 0, wlan_frames = 0, first = nil, last = nil,
    retries = 0, data = 0, mgmt = 0, ctrl = 0, protected = 0,
    beacons = 0, probereq = 0, proberesp = 0, mgmt_air = 0, total_air = 0,
    have_radio = false, have_sig = false, have_dur = false,
    bss = {}, cli = {}, ssids = {}, chans = {}, bands = {},
    bss_ssid = {}, bss_chans = {},
    reassoc = 0, assoc = 0, roams = {}, pending = {}, failed = {},
    deauths = {}, deauth_count = 0, disassoc_count = 0,
    csa = {}, sec = {},
    seen_assoc = {}, ft_auth = {}, ctrl_by_ra = {}, reconnects = {},
    -- v0.3 collectors
    eap_events = {},        -- client -> list of { t, code }
    deauth_events = {},     -- every deauth/disassoc: { t, frame, ta, ra, da, rc, prot }
    hs = {},                -- EAPOL 4-way handshakes, in order
    hs_active = {},         -- "client|bssid" -> handshake
    join_reqs = {},         -- auth/assoc/reassoc requests: { t, frame, client, ap, sub, retry }
    join_resps = {},        -- responses: { t, frame, client, ap, sub, status }
    auth_status = {},       -- refused authentications
    qbss = {},              -- bssid -> { sum, n, max, scount }
    caps = {},              -- bssid -> capability flags from beacons/probe responses
  }
end
reset()

local function dev(tbl, mac)
  local d = tbl[mac]
  if not d then d = new_dev(); tbl[mac] = d end
  return d
end

local collect_v03   -- defined below (v0.3 collectors)
local function on_packet(pinfo)
  collect_v03(pinfo)
  local ftype = num(v1(f.ftype))
  if ftype == nil then return end
  S.wlan_frames = S.wlan_frames + 1
  local t = num(v1(f.time)) or 0
  if not S.first or t < S.first then S.first = t end
  if not S.last or t > S.last then S.last = t end

  local sub   = num(v1(f.fsub)) or -1
  local retry = num(v1(f.retry)) == 1
  local ta    = mac(f.ta)
  local ra    = mac(f.ra)
  local bssid = mac(f.bssid)
  if bssid and is_group(bssid) then bssid = nil end
  if bssid == "00:00:00:00:00:00" then bssid = nil end

  local ch    = num(v1(f.chan))
  local freq  = num(v1(f.freq))
  local sig   = num(v1(f.sig)) or num(v1(f.sig_rt))
  local rate  = num(v1(f.rate))
  local dur   = num(v1(f.dur))
  local bad = false
  if f.badfcs and v1(f.badfcs) ~= nil then
    local bf = v1(f.badfcs)
    if bf == true or num(bf) == 1 then bad = true end
  end
  if not bad and f.malformed and v1(f.malformed) ~= nil then bad = true end
  if f.epoch then
    local ep = num(v1(f.epoch))
    if ep then
      if not S.ep_first or ep < S.ep_first then S.ep_first = ep end
      if not S.ep_last or ep > S.ep_last then S.ep_last = ep end
    end
  end
  local mcs, nss, phy
  do
    local eht = num(v1(f.eht_mcs))
    if eht == 0 then eht = nil end          -- wlan_radio.11be.mcs reads 0 when there is no EHT user info
    if not eht then
      local w = num(v1(f.eht_mcs_w))
      if w and w > 0 then eht = w end
    end
    local he  = num(v1(f.he_mcs))
    local ac  = num(v1(f.mcs_ac))
    local n   = num(v1(f.mcs_n))
    if eht then
      mcs, phy = eht, "EHT"
      nss = num(v1(f.eht_nss))
      if not nss or nss == 0 then
        local w = num(v1(f.eht_nss_w))
        nss = (w and w > 0) and w or nil
      end
    elseif he then
      mcs, phy = he, "HE"
      local st = num(v1(f.he_nsts)); if st and st > 0 then nss = st end   -- radiotap HE NSTS is already the stream count
    elseif ac then mcs, phy, nss = ac, "VHT", num(v1(f.nss_ac))
    elseif n then
      mcs, phy = n, "HT"
      if n < 77 then nss = math.floor(n / 8) + 1 end
    end
  end
  if ch or freq then S.have_radio = true end
  if sig then S.have_sig = true end
  if not dur and rate and rate > 0 then
    dur = ((num(v1(f.len)) or 0) * 8) / rate   -- rough estimate in microseconds
  end
  if dur then S.have_dur = true end
  dur = dur or 0
  S.total_air = S.total_air + dur

  if ch then S.chans[ch] = (S.chans[ch] or 0) + 1 end
  local band = band_of(freq, ch)
  if band == nil then
    local cf = num(v1(f.chan_flags))
    if cf then
      if cf % 2048 >= 1024 then band = "6 GHz"
      elseif cf % 512 >= 256 then band = "5 GHz"
      elseif cf % 256 >= 128 then band = "2.4 GHz" end
    end
  end
  if band then S.bands[band] = (S.bands[band] or 0) + 1 end

  if retry then S.retries = S.retries + 1 end
  if ta and not is_group(ta) then
    local d = S.bss[ta] or S.cli[ta]
    if d then
      d.tx_frames = d.tx_frames + 1
      if retry then d.tx_retries = d.tx_retries + 1 end
    else
      S.tx_later = S.tx_later or {}
      local x = S.tx_later[ta] or { f = 0, r = 0 }
      x.f = x.f + 1; if retry then x.r = x.r + 1 end
      S.tx_later[ta] = x
    end
  end
  if num(v1(f.prot)) == 1 then S.protected = S.protected + 1 end

  -- Work out which side is the client. Frames with a bad FCS or a malformed
  -- dissection can carry bit-corrupted addresses, so they do not create clients.
  local client
  if bssid and not bad then
    if ta and ta ~= bssid and not is_group(ta) then client = ta
    elseif ra and ra ~= bssid and not is_group(ra) then client = ra end
  end
  -- Control frames (ACK, CTS) have no BSSID; skip client attribution for them.

  if bssid then
    local b = dev(S.bss, bssid)
    b.frames = b.frames + 1
    if retry then b.retries = b.retries + 1 end
    b.airtime = b.airtime + dur
    if ch then S.bss_chans[bssid] = S.bss_chans[bssid] or {}; S.bss_chans[bssid][ch] = true end
  end
  if client then
    local c = dev(S.cli, client)
    c.frames = c.frames + 1
    if retry then c.retries = c.retries + 1 end
    c.airtime = c.airtime + dur
    c.bssid = bssid
    if ta == client then
      c.tx = c.tx + 1
      if ftype == 2 then c.data_tx = (c.data_tx or 0) + 1 end
      if sig then c.sig[#c.sig + 1] = sig end
      if rate and ftype == 2 then c.rate[#c.rate + 1] = rate end
      -- Payload data frames only: client to AP (To DS), not null/QoS-null (subtype bit 2), not EAPOL.
      -- Null and EAPOL frames usually go out at the lowest basic rate, which would fake a "low rate".
      if rate and ftype == 2 and num(v1(f.tods)) == 1 and (sub % 8) < 4 and not (f.eapol and v1(f.eapol) ~= nil) then
        c.payload_rate = c.payload_rate or {}
        c.payload_rate[#c.payload_rate + 1] = rate
      end
      if mcs and ftype == 2 then
        c.mcs[#c.mcs + 1] = mcs
        if nss then c.nss[#c.nss + 1] = nss end
      end
      if phy and ftype == 2 then c.phy[phy] = (c.phy[phy] or 0) + 1 end
    end
  elseif bssid and ta == bssid and sig then
    local b = S.bss[bssid]; b.sig[#b.sig + 1] = sig
  end

  -- Multicast or broadcast sent by a station from the AP side (From DS, e.g. mesh peers):
  -- the BSSID is the sender, so no client is found above. If the sender is already a known
  -- client, still record the data rate and MCS of what it sent.
  if not client and ftype == 2 and ta and bssid == ta and S.cli[ta] then
    local c = S.cli[ta]
    c.data_tx = (c.data_tx or 0) + 1
    if rate then c.rate[#c.rate + 1] = rate end
    if mcs then
      c.mcs[#c.mcs + 1] = mcs
      if nss then c.nss[#c.nss + 1] = nss end
    end
    if phy then c.phy[phy] = (c.phy[phy] or 0) + 1 end
  end

  -- Control frames (ACK, CTS, Block Ack ...) have no BSSID. Their receiver address
  -- is the device whose frame is being acknowledged, so we remember them by RA.
  if ftype == 1 and ra and not is_group(ra) then
    S.ctrl_by_ra[ra] = (S.ctrl_by_ra[ra] or 0) + 1
  end

  if ftype == 0 then
    S.mgmt = S.mgmt + 1
    if sub == 8 or sub == 4 or sub == 5 then S.mgmt_air = S.mgmt_air + dur end
    if sub == 8 then S.beacons = S.beacons + 1
    elseif sub == 4 then S.probereq = S.probereq + 1
    elseif sub == 5 then S.proberesp = S.proberesp + 1 end

    -- SSIDs and security from beacons and probe responses
    if (sub == 8 or sub == 5) and bssid then
      local ssid = ssid_of(f.ssid)
      if ssid == nil or ssid == "" or ssid:find("^%z+$") then ssid = "<hidden>" end
      S.ssids[ssid] = true
      S.bss_ssid[bssid] = ssid
      local dsch = num(v1(f.dschan))
      if dsch then S.bss_chans[bssid] = S.bss_chans[bssid] or {}; S.bss_chans[bssid][dsch] = true end
      local akms = all(f.akm)
      local kinds = {}
      for _, a in ipairs(akms) do kinds[#kinds + 1] = AKM[num(a)] or ("AKM " .. tostring(a)) end
      local sec
      if #akms > 0 then sec = table.concat(kinds, " + ")
      elseif #all(f.wpa_akm) > 0 then sec = "WPA (legacy TKIP era)"
      elseif num(v1(f.privacy)) == 1 then sec = "WEP (privacy bit, no RSN)"
      else sec = "Open (no encryption)" end
      S.sec[ssid] = S.sec[ssid] or {}
      S.sec[ssid][sec] = true
    end

    -- Channel switch announcements (CSA element 37, extended CSA element 60).
    -- Only beacons, probe responses and action frames can carry a real CSA. Corrupted
    -- deauths can decode as random tag numbers, so they are not scanned. One event per frame:
    -- a CSA action frame usually also carries a CSA element.
    if (sub == 8 or sub == 5 or sub == 13) and not bad then
      local elem, ext
      for _, tn in ipairs(all(f.tagnum)) do
        local n = num(tn)
        if n == 37 then elem = true elseif n == 60 then ext = true end
      end
      local act = (sub == 13 and num(v1(f.act_cat)) == 0 and num(v1(f.act_code)) == 4)
      if elem or ext or act then
        local kind
        if act then kind = "Channel Switch action frame"
        elseif elem then kind = "Channel Switch Announcement"
        else kind = "Extended Channel Switch Announcement" end
        S.csa[#S.csa + 1] = { t = t, bssid = bssid or ta or "?", newch = num(v1(f.csa_ch)), frame = pinfo.number, kind = kind }
      end
    end

    -- Roaming and joins
    if sub == 11 and ra and ta and bssid and ta == bssid and num(v1(f.auth_alg)) == 2 then
      S.ft_auth[ra] = { bssid = bssid, t = t }    -- FT authentication to a client
    end
    if sub == 0 then
      S.assoc = S.assoc + 1
      if ta then
        -- A fresh association counts as a roam if the client was already on another BSSID,
        -- or had an unfinished reassociation to a different BSSID (restart the timer here).
        local pend = S.pending[ta]
        local prev = (pend and pend.to) or S.seen_assoc[ta]
        if prev and bssid and prev == bssid then
          -- Same AP again: a reconnect, not a roam. Time it for information only.
          S.pending[ta] = { t = t, to = bssid, frame = pinfo.number, kind = "reconnect", reconnect = true }
        elseif prev and bssid and prev ~= bssid then
          if pend and pend.kind ~= "assoc+eapol" then
            S.abandoned = S.abandoned or {}
            S.abandoned[#S.abandoned + 1] = { client = ta, to = pend.to, frame = pend.frame, new_bssid = bssid }
          end
          S.pending[ta] = { t = t, to = bssid, frame = pinfo.number, kind = "assoc+eapol" }
        else
          S.pending[ta] = nil
        end
        S.seen_assoc[ta] = bssid
      end
    end
    if sub == 2 and ta then
      S.reassoc = S.reassoc + 1
      local fta = S.ft_auth[ta]
      local kind = (fta and (not bssid or fta.bssid == bssid)) and "reassoc_ft" or "reassoc+eapol"
      local prev = S.seen_assoc[ta]
      S.pending[ta] = { t = t, to = bssid, frame = pinfo.number, kind = kind,
                        reconnect = (prev ~= nil and bssid ~= nil and prev == bssid) or nil }
      if bssid then S.seen_assoc[ta] = bssid end   -- a reassociation also tells us which AP the client is on
    end
    if (sub == 1 or sub == 3) and ra then
      local st = num(v1(f.status))
      if st and st ~= 0 then
        S.failed[#S.failed + 1] = { t = t, client = ra, bssid = bssid, status = st, frame = pinfo.number,
                                    kind = (sub == 3) and "Reassociation" or "Association" }
        S.pending[ra] = nil
      elseif S.pending[ra] then
        local p = S.pending[ra]
        p.resp = t
        if p.kind == "reassoc_ft" and sub == 3 then
          -- 802.11r FT: keys come from the FT exchange, there is no EAPOL 4-way handshake
          if p.reconnect then
            S.reconnects[#S.reconnects + 1] = { client = ra, to = p.to, ms = (t - p.t) * 1000, frame = p.frame, kind = p.kind, t0 = p.t, t1 = t }
          else
            S.roams[#S.roams + 1] = { client = ra, to = p.to, ms = (t - p.t) * 1000, frame = p.frame, kind = "reassoc_ft", t0 = p.t, t1 = t }
          end
          S.pending[ra] = nil
        end
        if p.to then S.seen_assoc[ra] = p.to end
      elseif st == 0 and sub == 1 then
        S.seen_assoc[ra] = bssid or S.seen_assoc[ra]
      end
    end
    if sub == 10 or sub == 12 then
      local prot = num(v1(f.prot)) == 1
      local rc = num(v1(f.reason)) or 0
      if sub == 12 then S.deauth_count = S.deauth_count + 1 else S.disassoc_count = S.disassoc_count + 1 end
      -- A deauth or disassoc does not change which AP the client was last associated to.
      -- seen_assoc keeps that AP, so a later (re)association to the same AP is reported as
      -- "reconnected to same AP", while one to another AP is still a roam.
      local key = prot and "protected" or rc
      S.deauth_events[#S.deauth_events + 1] = { t = t, frame = pinfo.number, ta = ta, ra = ra, da = mac(f.da),
                                               rc = (not prot) and rc or nil, prot = prot, sub = sub, bad = bad }
      S.deauths[key] = S.deauths[key] or { n = 0, frames = {} }
      S.deauths[key].n = S.deauths[key].n + 1
    end
  elseif ftype == 1 then
    S.ctrl = S.ctrl + 1
  elseif ftype == 2 then
    S.data = S.data + 1
    -- EAPOL message 4 (from the client) completes the key handshake
    local m = num(v1(f.eapol_msg))
    if m == 4 and ta and S.pending[ta] and (not bssid or not S.pending[ta].to or bssid == S.pending[ta].to) then
      local p = S.pending[ta]
      if p.reconnect then
        S.reconnects[#S.reconnects + 1] = { client = ta, to = p.to, ms = (t - p.t) * 1000, frame = p.frame, kind = p.kind, t0 = p.t, t1 = t }
      else
        S.roams[#S.roams + 1] = { client = ta, to = p.to, ms = (t - p.t) * 1000, frame = p.frame, kind = p.kind or "reassoc+eapol", t0 = p.t, t1 = t }
      end
      S.pending[ta] = nil
      if p.to then S.seen_assoc[ta] = p.to end
    end
  end
end

------------------------------------------------------------------------
-- v0.3 collectors: joins, key handshakes, deauth bursts, beacon capabilities
------------------------------------------------------------------------
local function hs_key(client, bssid) return (client or "?") .. "|" .. (bssid or "?") end

local function hs_start(client, bssid, t, frame, how)
  local k = hs_key(client, bssid)
  local h = S.hs_active[k]
  if h and h.m4 == 0 and (t - h.t0) <= 2 then return h end
  h = { client = client, bssid = bssid, t0 = t, frame = frame, how = how,
        m = { 0, 0, 0, 0 }, retries = 0, m1 = 0, m4 = 0, last_t = t }
  S.hs[#S.hs + 1] = h
  S.hs_active[k] = h
  return h
end

collect_v03 = function(pinfo)
  local ftype = num(v1(f.ftype))
  if ftype == nil then return end
  local sub = num(v1(f.fsub)) or -1
  local t = num(v1(f.time)) or 0
  local ta, ra, bssid = mac(f.ta), mac(f.ra), mac(f.bssid)
  if bssid and (is_group(bssid) or bssid == "00:00:00:00:00:00") then bssid = nil end
  local retry = num(v1(f.retry)) == 1
  local bad = false
  if f.badfcs and v1(f.badfcs) ~= nil then local bf = v1(f.badfcs); if bf == true or num(bf) == 1 then bad = true end end
  if not bad and f.malformed and v1(f.malformed) ~= nil then bad = true end

  if ftype == 0 and not bad then
    -- Join requests and responses
    if sub == 11 then
      local seq = num(v1(f.auth_seq))
      local from_ap = (bssid ~= nil and ta == bssid)
      if seq == 1 and ta and ra and not from_ap then
        S.join_reqs[#S.join_reqs + 1] = { t = t, frame = pinfo.number, client = ta, ap = ra, sub = 11, retry = retry }
      elseif seq == 1 and ta and ra and from_ap then
        -- SAE: the AP's own commit (sequence 1) answers the client's commit
        S.join_resps[#S.join_resps + 1] = { t = t, frame = pinfo.number, client = ra, ap = ta, sub = 11, status = num(v1(f.status)) }
      elseif seq and seq % 2 == 0 and ta and ra then
        local st = num(v1(f.status))
        S.join_resps[#S.join_resps + 1] = { t = t, frame = pinfo.number, client = ra, ap = ta, sub = 11, status = st }
        if st and st ~= 0 and st ~= 76 and st ~= 126 then
          S.auth_status[#S.auth_status + 1] = { t = t, frame = pinfo.number, client = ra, bssid = bssid or ta,
                                               status = st, kind = "Authentication" }
        end
      end
    elseif (sub == 0 or sub == 2) and ta and ra then
      S.join_reqs[#S.join_reqs + 1] = { t = t, frame = pinfo.number, client = ta, ap = ra, sub = sub, retry = retry }
      hs_start(ta, bssid or ra, t, pinfo.number, (sub == 2) and "reassociation" or "association")
    elseif (sub == 1 or sub == 3) and ta and ra then
      S.join_resps[#S.join_resps + 1] = { t = t, frame = pinfo.number, client = ra, ap = ta, sub = sub, status = num(v1(f.status)) }
    end

    -- Beacon and probe response capabilities
    if (sub == 8 or sub == 5) and bssid then
      local c = S.caps[bssid]
      if not c then c = { frames = 0, rates = {}, basic = {} }; S.caps[bssid] = c end
      c.frames = c.frames + 1
      local freq = num(v1(f.freq))
      local ch = num(v1(f.chan))
      local band = band_of(freq, ch)
      if band then c.band = band end
      for _, fld in ipairs({ f.rates, f.xrates }) do
        for _, v in ipairs(all(fld)) do
          local n = num(v)
          if n then
            local mbps = (n % 128) * 0.5
            c.rates[mbps] = true
            if n >= 128 then
              c.basic[mbps] = true
              if not c.lowest_basic or mbps < c.lowest_basic then c.lowest_basic = mbps end
            end
          end
        end
      end
      local function flag(fx)
        local v = fx and v1(fx)
        if v == nil then return nil end
        return (v == true or num(v) == 1)
      end
      local ep = flag(f.erp_prot); if ep ~= nil then c.erp_seen = true; if ep then c.erp_prot = true end end
      local hp = num(v1(f.ht_prot)); if hp then c.ht_prot = math.max(c.ht_prot or 0, hp); c.ht_seen = true end
      local k = flag(f.rm_nr); if k ~= nil then c.k_seen = true; if k then c.k = true end end
      local vv = flag(f.bt_trans); if vv ~= nil then c.v_seen = true; if vv then c.v = true end end
      if f.mdid and v1(f.mdid) ~= nil then c.r = true end
      local pc = flag(f.mfpc); if pc ~= nil then c.pmf_seen = true; if pc then c.mfpc = true end end
      local pr = flag(f.mfpr); if pr ~= nil then c.pmf_seen = true; if pr then c.mfpr = true end end
      local cu = num(v1(f.qbss_cu))
      if cu then
        local q = S.qbss[bssid] or { sum = 0, n = 0, max = 0 }
        local pctv = cu / 255 * 100
        q.sum = q.sum + pctv; q.n = q.n + 1; if pctv > q.max then q.max = pctv end
        local sc = num(v1(f.qbss_scount)); if sc then q.scount_max = math.max(q.scount_max or 0, sc) end
        S.qbss[bssid] = q
      end
    end
  elseif ftype == 2 and not bad then
    local m = num(v1(f.eapol_msg))
    if m and m >= 1 and m <= 4 then
      -- who is the client? the side that is not the BSSID
      local client
      if bssid then
        if ta == bssid then client = ra else client = ta end
      else
        client = (m == 2 or m == 4) and ta or ra
      end
      local k = hs_key(client, bssid)
      local h = S.hs_active[k]
      if not h and m == 1 then h = hs_start(client, bssid, t, pinfo.number, "eapol") end
      if not h then
        -- look for a handshake of this client on any BSSID (BSSID missing in one direction)
        for _, x in ipairs(S.hs) do
          if x.client == client and (t - x.last_t) <= 2 then h = x end
        end
      end
      if h then
        if (t - h.t0) > 2 and h.m4 == 0 and m == 1 and (t - h.last_t) > 2 then
          h = hs_start(client, bssid, t, pinfo.number, "eapol")
        end
        h.m[m] = h.m[m] + 1
        if m == 1 then h.m1 = h.m1 + 1 end
        if (m == 1 or m == 3) and retry then h.retries = h.retries + 1 end
        if m == 4 then h.m4 = h.m4 + 1; h.t4 = t end
        h.last_t = t
      end
    end
    local ec = f.eap_code and num(v1(f.eap_code))
    if ec and not m then
      local client = (bssid and ta == bssid) and ra or ta
      if client then
        S.eap_events[client] = S.eap_events[client] or {}
        table.insert(S.eap_events[client], { t = t, code = ec })
      end
    end
  end
end

------------------------------------------------------------------------
-- Report building
------------------------------------------------------------------------
local function median(list)
  if #list == 0 then return nil end
  local c = {}
  for i, v in ipairs(list) do c[i] = v end
  table.sort(c)
  local m = math.floor((#c + 1) / 2)
  if #c % 2 == 0 then return (c[m] + c[m + 1]) / 2 end
  return c[m]
end
local function minmax(list)
  if #list == 0 then return nil, nil end
  local lo, hi = list[1], list[1]
  for _, v in ipairs(list) do if v < lo then lo = v end if v > hi then hi = v end end
  return lo, hi
end
local function pct(a, b) if not b or b == 0 then return 0 end return 100 * a / b end
local function keys_sorted(t, cmp)
  local k = {}
  for key in pairs(t) do k[#k + 1] = key end
  table.sort(k, cmp)
  return k
end
local function fmt(n, d) return string.format("%." .. (d or 1) .. "f", n) end

local function build_report()
  local L = {}
  local findings = {}   -- { sev=, section=, title=, why=, filter= }
  local R = { version = VERSION, schema = 1, no_wlan = (S.wlan_frames == 0) }
  R.capture_name = capture_name()
  if FOOTER_LINE and FOOTER_LINE ~= "" then R.footer_line = FOOTER_LINE end

  local function out(s) L[#L + 1] = s or "" end
  local function sev_rank(s) return (s == "Problem" and 3) or (s == "Watch" and 2) or 1 end
  local function rjust(s, w) s = tostring(s); if #s >= w then return s end return string.rep(" ", w - #s) .. s end
  local function ljust(s, w) s = tostring(s); if #s >= w then return s end return s .. string.rep(" ", w - #s) end
  local function mark(sev, w)
    -- emoji take two columns in most fonts, so pad accordingly
    local pad = (USE_EMOJI and w or w + 2)
    return ljust(MARK[sev] or sev, pad)
  end
  local function rule(ch)
    if ch == "─" then ch = RULE_CHAR elseif ch == "═" then ch = DBL_CHAR end
    return string.rep(ch, WIDTH)
  end
  local function heading(title, note)
    out("")
    out(title .. (note and ("   " .. note) or ""))
    out(rule("─"))
  end
  local function filter_line(flt) out("         -> Filter: " .. flt) end
  local function finding(sev, section, title, why, filter)
    findings[#findings + 1] = { sev = sev, section = section, title = title, why = why, filter = filter }
    out(string.format("  %s %-7s  %s", mark(sev, 2), sev, title))
    out("         " .. why)
    if filter then filter_line(filter) end
  end

  -- Title bar
  out(rule("═"))
  out("  HASHTAGWIFI CHECK" .. string.rep(" ", WIDTH - 22 - #("v" .. VERSION) - 2) .. "v" .. VERSION)
  out(rule("═"))

  if S.wlan_frames == 0 then
    out("")
    out("No 802.11 frames found in this capture.")
    out("This check needs a monitor-mode Wi-Fi capture (radiotap, PPI or native 802.11).")
    out("Captures taken on a normal Wi-Fi adapter show up as Ethernet and cannot be checked.")
    R.summary = { wlan_frames = 0 }
    R.findings, R.counts = {}, { problem = 0, watch = 0, ok = 0 }
    return table.concat(L, "\n"), findings, R
  end

  local dursec = (S.last or 0) - (S.first or 0)
  -- Captures merged from files recorded at different times can span years. Over 30 days
  -- the duration is not meaningful, so it is shown as n/a.
  local merged = dursec > 30 * 86400
  if not merged and S.ep_first and S.ep_last and (S.ep_last - S.ep_first) > 30 * 86400 then merged = true end
  local dur_text = merged and "n/a (merged capture)" or (fmt(dursec, 1) .. " s")
  local function devname(m, pad)
    local n = m .. (S.bss_ssid[m] and (" (" .. S.bss_ssid[m] .. ")") or "")
    return pad and ljust(n, pad) or n
  end

  ---------------------------------------------------------------- 1
  heading("1. CAPTURE SUMMARY")
  local nb = 0; for _ in pairs(S.bss) do nb = nb + 1 end
  local nc = 0; for _ in pairs(S.cli) do nc = nc + 1 end
  local ss = keys_sorted(S.ssids)
  local chs = keys_sorted(S.chans)
  local chl, chan_rows = {}, {}
  for _, c in ipairs(chs) do
    chl[#chl + 1] = string.format("%d (%d %s)", c, S.chans[c], S.chans[c] == 1 and "frame" or "frames")
    chan_rows[#chan_rows + 1] = { channel = c, frames = S.chans[c] }
  end
  local bl, band_rows = {}, {}
  for _, b in ipairs(keys_sorted(S.bands)) do bl[#bl + 1] = b; band_rows[#band_rows + 1] = { band = b, frames = S.bands[b] } end
  local function kv(k, v) out(string.format("  %-18s %s", k, v)) end
  kv("Duration", dur_text)
  kv("802.11 frames", string.format("%d   (data %d, management %d, control %d)", S.wlan_frames, S.data, S.mgmt, S.ctrl))
  kv("BSSIDs / clients", string.format("%d / %d", nb, nc))
  kv("SSIDs", #ss > 0 and table.concat(ss, ", ") or "none seen (no beacons or probe responses)")
  kv("Channels", #chl > 0 and table.concat(chl, ", ") or "unknown (no radio header)")
  kv("Bands", #bl > 0 and table.concat(bl, ", ") or "unknown")
  if not S.have_radio then
    out("  Note: no radiotap or PPI header, so signal, data rate and airtime cannot be measured.")
  end
  if S.protected > 0 then
    out(string.format("  Note: %d frames are encrypted. That is fine: this check reads only the 802.11 headers.", S.protected))
  end
  R.summary = {
    duration_s = (not merged) and dursec or nil, merged_capture = merged or nil, duration_text = dur_text,
    wlan_frames = S.wlan_frames, data = S.data, management = S.mgmt, control = S.ctrl,
    bssids = nb, clients = nc, ssids = ss, channels = chan_rows, bands = band_rows,
    have_radio = S.have_radio, have_signal = S.have_sig, have_airtime = (S.have_dur and S.total_air > 0),
    protected_frames = S.protected,
  }

  ---------------------------------------------------------------- 2
  heading("2. RETRIES", "(frames sent more than once because the first try was not acknowledged)")
  local overall = pct(S.retries, S.wlan_frames)
  local function rsev(p) return (p >= T.RETRY_PROBLEM_PCT and "Problem") or (p >= T.RETRY_WATCH_PCT and "Watch") or "OK" end
  local overall_sev = rsev(overall)
  local overall_why
  if S.wlan_frames < T.MIN_FRAMES_OVERALL then
    overall_sev = "OK"
    overall_why = string.format("Only %d %s in this capture, too few to grade (needs at least %d).", S.wlan_frames, S.wlan_frames == 1 and "frame" or "frames", T.MIN_FRAMES_OVERALL)
  elseif overall >= T.RETRY_WATCH_PCT then
    overall_why = "High retries waste airtime. Common causes: interference, weak signal, hidden nodes or too many devices on one channel."
  else
    overall_why = "Retries are at a healthy level."
  end
  finding(overall_sev, "retries", string.format("Overall retry rate %s%% (%d of %d frames)", fmt(overall), S.retries, S.wlan_frames),
    overall_why, "wlan.fc.retry == 1")
  R.retries = { overall = { retries = S.retries, frames = S.wlan_frames, pct = overall, severity = overall_sev },
                per_bssid = {}, per_client = {} }
  local function retry_table(tbl, label, field, store)
    local rows = {}
    for m, d in pairs(tbl) do
      local x = S.tx_later and S.tx_later[m]
      if x then d.tx_frames = d.tx_frames + x.f; d.tx_retries = d.tx_retries + x.r; S.tx_later[m] = nil end
      if d.tx_frames >= T.MIN_FRAMES_FOR_RATE then rows[#rows + 1] = { mac = m, d = d, p = pct(d.tx_retries, d.tx_frames) } end
    end
    table.sort(rows, function(a, b) return a.p > b.p end)
    out("")
    if #rows == 0 then out("  " .. label .. ": not enough frames per device to judge."); return end
    out(string.format("  %s, worst first (min %d frames sent by the device; counts its own transmissions):", label, T.MIN_FRAMES_FOR_RATE))
    for i = 1, math.min(T.TOP_N, #rows) do
      local r = rows[i]
      out(string.format("    %s %-7s  %s %s%%  %s", mark(rsev(r.p), 2), rsev(r.p), devname(r.mac, 40),
          rjust(fmt(r.p), 5), rjust(r.d.tx_retries .. "/" .. r.d.tx_frames, 11)))
    end
    for _, r in ipairs(rows) do
      store[#store + 1] = { mac = r.mac, ssid = S.bss_ssid[r.mac], retries = r.d.tx_retries, frames = r.d.tx_frames,
                           pct = r.p, severity = rsev(r.p) }
    end
    local worst = rows[1]
    if rsev(worst.p) ~= "OK" then
      out("")
      finding(rsev(worst.p), "retries", string.format("%s %s has a %s%% retry rate", label:sub(5), worst.mac, fmt(worst.p)),
        "This device is resending a lot. Check its signal and the channel it is on.",
        string.format("wlan.ta == %s && wlan.fc.retry == 1", worst.mac))
    end
  end
  retry_table(S.bss, "Per BSSID", "wlan.bssid", R.retries.per_bssid)
  retry_table(S.cli, "Per client", "wlan.addr", R.retries.per_client)
  if S.wlan_frames < T.SMALL_CAPTURE_FRAMES then
    out("")
    out(string.format("  Small capture (%d frames): treat percentages as a hint, not a measurement.", S.wlan_frames))
    R.retries.small_capture_note = string.format("Small capture (%d frames): treat percentages as a hint, not a measurement.", S.wlan_frames)
  end

  ---------------------------------------------------------------- 3
  heading("3. SIGNAL AND DATA RATE PER CLIENT", "(measured on frames the client sent)")
  R.signal_rate = { available = S.have_sig, per_client = {} }
  if not S.have_sig then
    out("  No signal strength in this capture (no radiotap/PPI signal field). Skipped.")
  else
    local rows = {}
    for m, d in pairs(S.cli) do if #d.sig > 0 then rows[#rows + 1] = { mac = m, d = d, m = median(d.sig) } end end
    table.sort(rows, function(a, b) return a.m < b.m end)
    local function phy_of(d)
      for _, p in ipairs({ "EHT", "HE", "VHT", "HT" }) do if d.phy[p] then return p end end
      return (#d.rate > 0) and "legacy" or nil
    end
    out(string.format("  %s %-7s  %-17s  %22s  %22s  %s", ljust("", USE_EMOJI and 2 or 4), "", "Client",
        "Signal dBm med (range)", "Rate Mbps med (range)", "MCS / NSS / PHY"))
    local weak, slow = {}, {}
    for i = 1, #rows do
      local r = rows[i]
      local lo, hi = minmax(r.d.sig)
      local rm = median(r.d.rate); local rlo, rhi = minmax(r.d.rate)
      local mlo, mhi = minmax(r.d.mcs)
      local _, nsshi = minmax(r.d.nss)
      local phy = phy_of(r.d)
      -- A5: the weak-signal finding can be Problem below RSSI_PROBLEM_DBM, so the row matches it.
      local sev = (r.m < T.RSSI_PROBLEM_DBM and "Problem") or (r.m < T.RSSI_WATCH_DBM and "Watch") or "OK"
      local pr = r.d.payload_rate or {}
      local pm = median(pr)
      local low = (#pr >= T.MIN_PAYLOAD_FRAMES and pm ~= nil and pm < T.RATE_WATCH_MBPS)
      if low then
        -- Low data rate is graded Watch at most, so the row agrees with the low-rate finding below.
        if sev_rank("Watch") > sev_rank(sev) then sev = "Watch" end
        slow[#slow + 1] = r.mac
      end
      if r.m < T.RSSI_WATCH_DBM then weak[#weak + 1] = r.mac end
      local mcs_txt = "-"
      if mlo then
        mcs_txt = (mlo == mhi) and fmt(mlo, 0) or string.format("%s..%s", fmt(mlo, 0), fmt(mhi, 0))
        if nsshi then mcs_txt = mcs_txt .. " / " .. fmt(nsshi, 0) .. "ss" else mcs_txt = mcs_txt .. " / -" end
        if phy then mcs_txt = mcs_txt .. " / " .. phy end
      elseif phy then mcs_txt = "- / - / " .. phy end
      R.signal_rate.per_client[#R.signal_rate.per_client + 1] = {
        client = r.mac, severity = sev,
        signal_median = r.m, signal_min = lo, signal_max = hi,
        rate_median = rm, rate_min = rlo, rate_max = rhi,
        payload_rate_median = pm, payload_frames = #pr,
        mcs_min = mlo, mcs_max = mhi, phy = phy, nss_max = nsshi,
      }
      if i <= T.TOP_N then
        out(string.format("  %s %-7s  %-17s  %22s  %22s  %s", mark(sev, 2), sev, r.mac,
          string.format("%s (%s..%s)", fmt(r.m, 0), fmt(lo, 0), fmt(hi, 0)),
          rm and string.format("%s (%s..%s)", fmt(rm), fmt(rlo), fmt(rhi))
            or ((#r.d.mcs > 0 or (r.d.data_tx or 0) > 0) and "rate not in capture" or "no data frames"),
          mcs_txt))
      end
    end
    out("")
    local close = {}
    for _, r in ipairs(rows) do if r.m > T.SNIFFER_CLOSE_DBM then close[#close + 1] = r.mac end end
    local worst_med = rows[1] and rows[1].m
    local sniff_note = " Signal here is what the sniffer heard, not what the client hears from the AP. Measure with the client device if you can."
    if #weak > 0 then
      local ssev = (worst_med and worst_med < T.RSSI_PROBLEM_DBM) and "Problem" or "Watch"
      finding(ssev, "signal", string.format("%d client(s) with weak median signal (below %d dBm)", #weak, T.RSSI_WATCH_DBM),
        "Weak clients slow down everyone because they need more airtime per frame. Coverage or AP placement may need a look." .. sniff_note,
        string.format("wlan_radio.signal_dbm < %d", T.RSSI_WATCH_DBM))
    else
      finding("OK", "signal", "No clients with weak signal", "All measured clients are above " .. T.RSSI_WATCH_DBM .. " dBm." .. sniff_note, nil)
    end
    if #close > 0 then
      out(string.format("  Note: %d client(s) have a median signal above %d dBm: signal measured next to the client; not useful for coverage.",
        #close, T.SNIFFER_CLOSE_DBM))
      R.signal_rate.sniffer_close_clients = close
    end
    if #slow > 0 then
      local slow_filter
      local payload = "wlan.fc.tods == 1 && !(wlan.fc.subtype & 0x04) && !eapol"
      if #slow == 1 then
        slow_filter = string.format("wlan.ta == %s && %s && wlan_radio.data_rate < %d", slow[1], payload, T.RATE_WATCH_MBPS)
      else
        local parts = {}
        for _, m in ipairs(slow) do parts[#parts + 1] = "wlan.ta == " .. m end
        slow_filter = string.format("(%s) && %s && wlan_radio.data_rate < %d", table.concat(parts, " || "), payload, T.RATE_WATCH_MBPS)
      end
      finding("Watch", "signal", string.format("%d client(s) sending data at low rates (median below %d Mbps)", #slow, T.RATE_WATCH_MBPS),
        string.format("Only payload data frames sent by the client to the AP count (not null or EAPOL frames), and only with at least %d of them. A slow device holds up everyone else on the channel while it transmits. Check its signal, or whether low legacy rates are still switched on.", T.MIN_PAYLOAD_FRAMES),
        slow_filter)
    end
  end

  ---------------------------------------------------------------- 4
  heading("4. ROAMING AND DISCONNECTIONS")
  kv("Associations", tostring(S.assoc))
  kv("Reassociations", tostring(S.reassoc) .. "   (a client moving to a new AP)")
  kv("Deauth / disassoc", string.format("%d / %d", S.deauth_count, S.disassoc_count))
  R.roaming = { associations = S.assoc, reassociations = S.reassoc, deauths = S.deauth_count,
                disassocs = S.disassoc_count, roams = {}, incomplete = {}, failed = {}, deauth_reasons = {} }
  local KIND = { ["reassoc+eapol"] = "reassociation, timed to key handshake",
                 ["reassoc_ft"] = "802.11r FT, timed to reassociation response",
                 ["assoc+eapol"] = "fresh association, timed to key handshake" }
  -- A3: method of each roam, and thresholds by method
  local METHOD_LABEL = { ft = "802.11r FT", psk = "4-way handshake only: PSK, PMK cache or OKC", eap = "EAP exchange seen (802.1X)" }
  local function roam_method(r)
    if r.kind == "reassoc_ft" then return "ft" end
    local ev = S.eap_events[r.client]
    if ev and r.t0 then
      for _, e in ipairs(ev) do
        if e.t >= r.t0 - 0.001 and e.t <= (r.t1 or r.t0) + 0.001 then return "eap" end
      end
    end
    return "psk"
  end
  local function roam_sev(r)
    local m = roam_method(r)
    local w, p
    if m == "ft" then w, p = T.ROAM_FT_WATCH_MS, T.ROAM_FT_PROBLEM_MS
    elseif m == "eap" then w, p = T.ROAM_EAP_WATCH_MS, T.ROAM_EAP_PROBLEM_MS
    else w, p = T.ROAM_PSK_WATCH_MS, T.ROAM_PSK_PROBLEM_MS end
    return (r.ms > p and "Problem") or (r.ms > w and "Watch") or "OK", m
  end
  if #S.roams > 0 then
    table.sort(S.roams, function(a, b) return a.ms > b.ms end)
    out("")
    out("  Timed roams (slowest first):")
    local worst
    for i = 1, #S.roams do
      local r = S.roams[i]
      local sev, m = roam_sev(r)
      r.method = m
      R.roaming.roams[#R.roaming.roams + 1] = { client = r.client, to_bssid = r.to, ms = r.ms, frame = r.frame,
                                               severity = sev, kind = r.kind, method = m, method_text = METHOD_LABEL[m] }
      if not worst or sev_rank(sev) > sev_rank(worst.sev) or (sev_rank(sev) == sev_rank(worst.sev) and r.ms > worst.r.ms) then
        worst = { sev = sev, r = r, m = m }
      end
      if i <= T.TOP_N then
        out(string.format("    %s %-7s  %s -> %s  %s ms  frame %s   %s", mark(sev, 2), sev, r.client,
            ljust(r.to or "?", 17), rjust(fmt(r.ms, 0), 6), rjust(r.frame, 6),
            (KIND[r.kind] or r.kind or "") .. ((m == "eap") and "; EAP seen" or "")))
      end
    end
    out("         Targets: 802.11r FT under 50 ms; 4-way only under 100 ms; full 802.1X under 300 ms. Voice needs about 150 ms.")
    out("         A sniffer cannot see the RADIUS side, so a lab with a local RADIUS server can be far quicker than typical figures.")
    if worst and worst.sev ~= "OK" then
      out("")
      finding(worst.sev, "roaming", string.format("Slow roam: %s took %s ms (%s)", worst.r.client, fmt(worst.r.ms, 0), METHOD_LABEL[worst.m]),
        string.format("This roam took %s ms. Voice calls need the whole hand-over to finish within about 150 ms. 802.11r (Fast BSS Transition) or OKC usually brings it under 50 to 100 ms.", fmt(worst.r.ms, 0)),
        "wlan.fc.type_subtype == 2 || wlan.fc.type_subtype == 3 || eapol")
    end
  end
  if #S.reconnects > 0 then
    out("")
    out("  Reconnected to the same AP (not counted as roams):")
    R.roaming.reconnects = {}
    table.sort(S.reconnects, function(a, b) return a.frame < b.frame end)
    for _, r in ipairs(S.reconnects) do
      out(string.format("    %s %-7s  %s -> %s  %s ms  frame %s   reconnected to same AP", mark("OK", 2), "OK", r.client,
          ljust(r.to or "?", 17), rjust(fmt(r.ms, 0), 6), rjust(r.frame, 6)))
      R.roaming.reconnects[#R.roaming.reconnects + 1] = { client = r.client, bssid = r.to, ms = r.ms, frame = r.frame,
                                                         kind = "reconnect_same_ap", from_kind = r.kind }
    end
  else
    R.roaming.reconnects = {}
  end
  for _, x in ipairs(S.abandoned or {}) do
    out(string.format("    Reassociation by %s to %s at frame %d was not completed; the client then associated to %s.",
        x.client, x.to or "?", x.frame, x.new_bssid or "?"))
    R.roaming.incomplete[#R.roaming.incomplete + 1] = { client = x.client, to_bssid = x.to, frame = x.frame, kind = "abandoned_reassoc" }
  end
  for c, p in pairs(S.pending) do
    out(string.format("    Roam by %s to %s at frame %d: no completed key handshake seen.", c, p.to or "?", p.frame))
    R.roaming.incomplete[#R.roaming.incomplete + 1] = { client = c, to_bssid = p.to, frame = p.frame, kind = p.kind }
  end
  if #S.failed > 0 then
    for _, x in ipairs(S.failed) do
      out(string.format("    FAILED %s for %s: %s (frame %d)", x.kind, x.client, status_text(x.status), x.frame))
      R.roaming.failed[#R.roaming.failed + 1] = { client = x.client, bssid = x.bssid, frame = x.frame, kind = x.kind,
                                                 status = x.status, status_text = status_text(x.status) }
    end
    -- The finding for refused joins is in section 9 (Joining the network), which also covers authentication.
  end
  local total_d = S.deauth_count + S.disassoc_count
  if total_d > 0 then
    out("")
    out("  Deauth/disassoc reasons:")
    local codes = keys_sorted(S.deauths, function(a, b) return S.deauths[a].n > S.deauths[b].n end)
    for _, rc in ipairs(codes) do
      if rc == "protected" then
        out(string.format("    %s x  protected (802.11w), reason not readable", rjust(S.deauths[rc].n, 5)))
        R.roaming.deauth_reasons[#R.roaming.deauth_reasons + 1] = { code = nil, count = S.deauths[rc].n,
          text = "protected (802.11w), reason not readable", protected = true }
      else
        out(string.format("    %s x  %s (code %d)", rjust(S.deauths[rc].n, 5), reason_text(rc), rc))
        R.roaming.deauth_reasons[#R.roaming.deauth_reasons + 1] = { code = rc, count = S.deauths[rc].n, text = reason_text(rc) }
      end
    end
  end
  out("")
  -- A7: severity by reason class and by bursts, not by the raw count
  local dsev = "OK"
  local KEY_REASONS = { [14] = true, [15] = true, [16] = true, [17] = true, [23] = true, [24] = true }
  local RADIO_REASONS = { [34] = true, [71] = true, [4] = true, [5] = true }
  local ROUTINE_REASONS = { [3] = true, [8] = true, [12] = true, [36] = true, [37] = true, [38] = true, [39] = true }
  local STALE_REASONS = { [6] = true, [7] = true }
  local cnt = {}
  for _, e in ipairs(S.deauth_events) do
    if e.rc then cnt[e.rc] = (cnt[e.rc] or 0) + 1 end
  end
  local key_n, key_code, radio_n, stale_n = 0, nil, 0, 0
  for rc, n in pairs(cnt) do
    if KEY_REASONS[rc] or (rc == 2 and n >= 2) then key_n = key_n + n; if not key_code or n > (cnt[key_code] or 0) then key_code = rc end end
    if RADIO_REASONS[rc] then radio_n = radio_n + n end
    if STALE_REASONS[rc] then stale_n = stale_n + n end
  end
  local function raise(a, b) return (sev_rank(b) > sev_rank(a)) and b or a end
  if key_n > 0 then dsev = raise(dsev, "Problem") end
  if radio_n >= 3 then dsev = raise(dsev, "Watch") end
  if stale_n >= 5 then dsev = raise(dsev, "Watch") end

  -- Bursts: 10 or more from one sender to one receiver within any 1-second window
  local groups = {}
  for _, e in ipairs(S.deauth_events) do
    if not e.bad and e.ta then
      local recv = e.da or e.ra or "?"
      local k = e.ta .. ">" .. recv
      groups[k] = groups[k] or { ta = e.ta, recv = recv, ev = {} }
      table.insert(groups[k].ev, e)
    end
  end
  local bursts = {}
  for _, g in pairs(groups) do
    local ev = g.ev
    local best, bi = 0, 1
    local j = 1
    for i = 1, #ev do
      while ev[i].t - ev[j].t > 1.0 do j = j + 1 end
      if i - j + 1 > best then best = i - j + 1; bi = j end
    end
    if best >= 10 then
      local reasons = {}
      for i = bi, bi + best - 1 do local rc = ev[i].rc; if rc then reasons[rc] = (reasons[rc] or 0) + 1 end end
      local top_rc, top_n = nil, 0
      for rc, n in pairs(reasons) do if n > top_n then top_rc, top_n = rc, n end end
      bursts[#bursts + 1] = { ta = g.ta, recv = g.recv, peak = best, total = #ev, first_frame = ev[bi].frame,
                             broadcast = is_group(g.recv), top_reason = top_rc }
    end
  end
  table.sort(bursts, function(a, b) return a.peak > b.peak end)
  local pmf_off = false
  for b, c in pairs(S.caps) do
    if c.pmf_seen and not c.mfpc and not c.mfpr then pmf_off = true end
  end
  R.roaming.deauth_bursts = {}
  if #bursts > 0 then
    out("  Bursts (10 or more deauth/disassoc frames from one sender to one receiver within 1 second):")
    for _, x in ipairs(bursts) do
      local sev = x.broadcast and "Problem" or "Watch"
      dsev = raise(dsev, sev)
      local line
      if x.broadcast then
        line = string.format("%d deauthentication/disassociation frames from %s were sent to everyone (the broadcast address), at up to %d a second.",
          x.total, x.ta, x.peak)
      else
        line = string.format("%d deauthentication/disassociation frames from %s to %s, at up to %d a second (first frame %d)%s.",
          x.total, x.ta, x.recv, x.peak, x.first_frame,
          x.top_reason and (", mostly " .. reason_text(x.top_reason) .. string.format(" (reason %d)", x.top_reason)) or "")
      end
      out(string.format("    %s %-7s  %s", mark(sev, 2), sev, line))
      R.roaming.deauth_bursts[#R.roaming.deauth_bursts + 1] = { sender = x.ta, receiver = x.recv, frames = x.total,
        peak_per_second = x.peak, first_frame = x.first_frame, broadcast = x.broadcast, severity = sev:lower() }
    end
    out("")
  end
  local dwhy
  if key_n > 0 then
    dwhy = string.format("The AP threw a device off because of a key or security failure (%d frame(s), reason %d: %s). This is the usual sign of a wrong Wi-Fi password, or of lost handshake frames.",
      key_n, key_code, reason_text(key_code))
  elseif #bursts > 0 and bursts[1].broadcast then
    dwhy = "A well-behaved AP does not do this. It looks like a deauthentication attack, or a broken device."
  elseif total_d > 0 then
    dwhy = "Clients being kicked off or leaving. Look at the reasons above."
  else
    dwhy = "No clients were kicked off during the capture."
  end
  if (#bursts > 0 or key_n > 0) and pmf_off then
    dwhy = dwhy .. " Protected Management Frames (802.11w) would stop spoofed deauths."
  end
  finding(dsev, "roaming", string.format("%d deauthentication/disassociation frame(s)", total_d), dwhy,
    "wlan.fc.type_subtype == 10 || wlan.fc.type_subtype == 12")

  ---------------------------------------------------------------- 5
  heading("5. AIRTIME ESTIMATE", "(time on air, from frame length and data rate)")
  local ctrl_note = "Control frames (ACK, CTS, Block Ack) have no BSSID. They are attributed to the device in their receiver address when that device is a known client; otherwise they count in the total only."
  R.airtime = { available = (S.have_dur and S.total_air > 0), per_bssid = {}, per_client = {}, control_frames_note = ctrl_note }
  if not S.have_dur or S.total_air == 0 then
    out("  No data rate in this capture, so airtime cannot be estimated. Skipped.")
  else
    local cap_us = math.max(dursec * 1e6, 1)
    local busy = (dursec >= 0.001 and not merged) and pct(S.total_air, cap_us) or nil
    out(string.format("  Total measured airtime %s ms over %s of capture (%s, captured frames only).",
        fmt(S.total_air / 1000, 0), merged and "an unknown time (merged capture)" or (fmt(dursec, 1) .. " s"),
        busy and (fmt(busy) .. "% busy") or "busy n/a"))
    R.airtime.total_ms, R.airtime.duration_s, R.airtime.busy_pct = S.total_air / 1000, (not merged) and dursec or nil, busy
    local function air_table(tbl, label, field, store)
      local rows = {}
      for m, d in pairs(tbl) do rows[#rows + 1] = { mac = m, a = d.airtime } end
      table.sort(rows, function(a, b) return a.a > b.a end)
      if #rows > 0 then
        out("")
        out("  " .. label .. ":")
      end
      for _, r in ipairs(rows) do
        store[#store + 1] = { mac = r.mac, ssid = S.bss_ssid[r.mac], ms = r.a / 1000, pct = pct(r.a, S.total_air) }
      end
      for i = 1, math.min(T.TOP_N, #rows) do
        local r = rows[i]
        out(string.format("    %s %s ms  %s%% of airtime", devname(r.mac, 42), rjust(fmt(r.a / 1000, 1), 9),
            rjust(fmt(pct(r.a, S.total_air)), 5)))
      end
      local chan_busy = (S.have_dur and dursec >= 0.001 and not merged) and pct(S.total_air / 1e6, dursec) or nil
      if #rows > 1 and pct(rows[1].a, S.total_air) >= T.AIRTIME_WATCH_PCT and label == "By client"
         and chan_busy and chan_busy >= T.HOG_MIN_BUSY_PCT then
        out("")
        finding("Watch", "airtime", string.format("Client %s uses %s%% of the airtime", rows[1].mac, fmt(pct(rows[1].a, S.total_air), 0)),
          "One device is dominating the channel. Check whether it is a big download or a slow, weak client.",
          string.format("%s == %s", field, rows[1].mac))
      elseif #rows > 1 and pct(rows[1].a, S.total_air) >= T.AIRTIME_WATCH_PCT and label == "By client" then
        out("")
        out(string.format("  Info: client %s uses %s%% of the captured airtime, but the channel was only %s busy, so this is not a finding.",
          rows[1].mac, fmt(pct(rows[1].a, S.total_air), 0), chan_busy and (fmt(chan_busy) .. "%") or "lightly"))
      end
    end
    air_table(S.bss, "By BSSID", "wlan.bssid", R.airtime.per_bssid)
    air_table(S.cli, "By client", "wlan.addr", R.airtime.per_client)
    if S.ctrl > 0 then
      local attributed = 0
      for m, n in pairs(S.ctrl_by_ra or {}) do if S.cli[m] then attributed = attributed + n end end
      out("")
      out(string.format("  Note: %d of %d control frames have a known client as receiver.", attributed, S.ctrl))
    end
  end

  ---------------------------------------------------------------- 6
  heading("6. MANAGEMENT OVERHEAD")
  out(string.format("  Beacons %d, probe requests %d, probe responses %d (%s%% of frames).",
      S.beacons, S.probereq, S.proberesp, fmt(pct(S.beacons + S.probereq + S.proberesp, S.wlan_frames))))
  R.overhead = { beacons = S.beacons, probe_requests = S.probereq, probe_responses = S.proberesp,
                 frames_pct = pct(S.beacons + S.probereq + S.proberesp, S.wlan_frames) }
  if S.have_dur and S.total_air > 0 and dursec >= 0.001 and not merged then
    -- Share of channel time (capture duration), not of the airtime of the frames in the file:
    -- a file of mostly beacons would otherwise always look like near 100% overhead.
    local mp = pct(S.mgmt_air / 1e6, dursec)
    local ms = (mp >= T.MGMT_PROBLEM_PCT and "Problem") or (mp >= T.MGMT_WATCH_PCT and "Watch") or "OK"
    R.overhead.channel_time_pct, R.overhead.severity = mp, ms
    R.overhead.captured_airtime_share_pct = pct(S.mgmt_air, S.total_air)
    R.overhead.basis = "channel_time"
    out(string.format("  Beacons and probe frames take %s%% of the channel's time.", fmt(mp)))
    out("  A single sniffer sees only what it decodes, so this is a lower bound.")
    finding(ms, "overhead", string.format("Beacons and probe frames take %s%% of the channel's time", fmt(mp)),
      (mp >= T.MGMT_WATCH_PCT) and "High overhead. Common causes are too many SSIDs, 1 Mbps basic rates, or many APs on one channel."
        or string.format("That is normal. Above %d%% it starts to cost real throughput: common causes are too many SSIDs, 1 Mbps basic rates, or many APs on one channel.", T.MGMT_WATCH_PCT),
      "wlan.fc.type_subtype == 8 || wlan.fc.type_subtype == 4 || wlan.fc.type_subtype == 5")
  elseif merged and S.have_dur and S.total_air > 0 then
    out("  Overhead as a share of channel time: n/a (merged capture).")
    R.overhead.basis = "unavailable_merged_capture"
  end

  ---------------------------------------------------------------- 7
  heading("7. CHANNEL SWITCHES, DFS AND CSA")
  R.csa = { events = {}, multi_channel_bssids = {} }
  local moved = {}
  for b, set in pairs(S.bss_chans) do
    local l = {}
    for c in pairs(set) do l[#l + 1] = c end
    if #l > 1 then
      table.sort(l)
      local ls = {}
      for _, c in ipairs(l) do ls[#ls + 1] = tostring(c) end
      moved[#moved + 1] = b .. " on channels " .. table.concat(ls, ", ")
      R.csa.multi_channel_bssids[#R.csa.multi_channel_bssids + 1] = { bssid = b, channels = l }
    end
  end
  for _, x in ipairs(S.csa) do
    R.csa.events[#R.csa.events + 1] = { kind = x.kind, bssid = x.bssid, new_channel = x.newch, frame = x.frame, time_s = x.t }
  end
  if #S.csa > 0 then
    for i = 1, math.min(T.TOP_N, #S.csa) do
      local x = S.csa[i]
      out(string.format("    %s from %s%s (frame %d)", x.kind, x.bssid, x.newch and (", new channel " .. x.newch) or "", x.frame))
    end
    finding("Watch", "csa", string.format("%d channel switch announcement(s) seen", #S.csa),
      "An AP announced it is changing channel, often because radar was detected (DFS). Clients may drop briefly.",
      "wlan.tag.number == 37 || wlan.tag.number == 60")
  else
    finding("OK", "csa", "No channel switch announcements", "No AP announced a channel change (no DFS radar events seen).",
      "wlan.tag.number == 37 || wlan.tag.number == 60")
  end
  for _, m in ipairs(moved) do out("    Note: BSSID " .. m .. " (may be a channel change, or the capture hopped channels)") end

  ---------------------------------------------------------------- 8
  heading("8. SECURITY SEEN", "(from beacons and probe responses)")
  R.security = {}
  local any = false
  local has_open, has_legacy = false, false
  for _, ssid in ipairs(keys_sorted(S.sec)) do
    any = true
    local l = {}
    for k in pairs(S.sec[ssid]) do
      l[#l + 1] = k
      if k:find("^Open") then has_open = true end
      if k:find("WEP") or k:find("^WPA %(") then has_legacy = true end
    end
    table.sort(l)
    out(string.format("    %-32s %s", ssid, table.concat(l, "; ")))
    R.security[#R.security + 1] = { ssid = ssid, kinds = l }
  end
  if not any then
    out("    No beacons or probe responses, so security settings are unknown.")
  else
    out("")
    if has_legacy then
      finding("Problem", "security", "WEP or legacy WPA seen", "These are broken. Move to WPA2 (AES) or WPA3.", "wlan.fixed.capabilities.privacy == 1 && !wlan.rsn.version")
    end
    if has_open then
      finding("Watch", "security", "Open network(s) seen", "Traffic on open SSIDs is not encrypted. Consider OWE (Enhanced Open) for guest networks.", "(wlan.fc.type_subtype == 8 || wlan.fc.type_subtype == 5) && wlan.fixed.capabilities.privacy == 0")
    end
    if not has_legacy and not has_open then
      finding("OK", "security", "All SSIDs use WPA2 or newer", "No open or legacy-security networks seen.", nil)
    end
  end

  ---------------------------------------------------------------- 9
  heading("9. JOINING THE NETWORK", "(key handshakes, refused joins and unanswered requests)")
  R.joining = { handshakes = {}, refused = {}, unanswered = {} }
  local KEY_DEAUTH = { [14] = true, [15] = true, [16] = true, [17] = true }
  local hs_problem, hs_watch, wrong_psk = 0, 0, 0
  local hs_rows = {}
  for _, h in ipairs(S.hs) do
    if h.m1 > 0 or h.m[2] > 0 or h.m[3] > 0 or h.m4 > 0 then
      local complete = h.m4 > 0
      local wrong = false
      if not complete and h.m1 >= 2 then
        for _, e in ipairs(S.deauth_events) do
          if e.rc and KEY_DEAUTH[e.rc] and e.t >= h.t0 and e.t <= h.last_t + 5 then
            local ends = { e.ta, e.ra, e.da }
            for _, a in ipairs(ends) do if a == h.client then wrong = true end end
          end
        end
      end
      local status, sev
      if complete then
        if h.retries > 0 or h.m1 > 1 then status, sev = "complete, with retransmissions", "Watch"; hs_watch = hs_watch + 1
        else status, sev = "complete", "OK" end
      elseif wrong then
        status, sev = "wrong passphrase or key mismatch", "Problem"; hs_problem = hs_problem + 1; wrong_psk = wrong_psk + 1
      else
        status, sev = "message 4 not seen", "Problem"; hs_problem = hs_problem + 1
      end
      hs_rows[#hs_rows + 1] = { h = h, status = status, sev = sev }
    end
  end
  if #hs_rows == 0 then
    out("  No EAPOL 4-way handshakes seen.")
  else
    out("  Key handshakes (EAPOL 4-way):")
    out(string.format("    %s %-17s  %-17s  %3s %3s %3s %3s  %s", ljust("", USE_EMOJI and 7 or 9), "Client", "BSSID", "M1", "M2", "M3", "M4", "Result"))
    for i, r in ipairs(hs_rows) do
      local h = r.h
      R.joining.handshakes[#R.joining.handshakes + 1] = {
        client = h.client, bssid = h.bssid, frame = h.frame, started_by = h.how,
        m1 = h.m[1], m2 = h.m[2], m3 = h.m[3], m4 = h.m[4], retransmissions = h.retries,
        result = r.status, severity = r.sev }
      if i <= T.TOP_N then
        out(string.format("    %s %-17s  %-17s  %3d %3d %3d %3d  %s", mark(r.sev, 7), h.client or "?", h.bssid or "?",
          h.m[1], h.m[2], h.m[3], h.m[4], r.status))
      end
    end
  end
  out("")
  if wrong_psk > 0 then
    finding("Problem", "joining", string.format("%d key handshake(s) look like a wrong passphrase or key mismatch", wrong_psk),
      "The AP sent message 1 more than once, the handshake never finished, and a deauthentication with a key-handshake reason (14 to 17) followed. With a wrong Wi-Fi password this is exactly what you see.",
      "eapol || wlan.fc.type_subtype == 12")
  elseif hs_problem > 0 then
    finding("Problem", "joining", string.format("%d key handshake(s) with no message 4 seen", hs_problem),
      "The AP sent message 1 but message 4 was not seen within 2 seconds. A sniffer can miss frames, so this says 'not seen', not 'failed', unless a deauthentication reason backs it up.",
      "eapol")
  end
  if hs_watch > 0 then
    finding("Watch", "joining", string.format("%d key handshake(s) needed retransmissions", hs_watch),
      "Each retransmission adds at least 100 ms to a roam or join.", "eapol && wlan.fc.retry == 1")
  end
  if #hs_rows > 0 and hs_problem == 0 and hs_watch == 0 then
    finding("OK", "joining", "All key handshakes completed", "Every EAPOL 4-way handshake seen finished with message 4, with no retransmissions.", nil)
  end

  -- Refused joins: association/reassociation failures plus authentication failures (not SAE 76/126)
  local refused = {}
  for _, x in ipairs(S.failed) do refused[#refused + 1] = x end
  for _, x in ipairs(S.auth_status) do refused[#refused + 1] = x end
  if #refused > 0 then
    out("")
    out("  Refused joins:")
    local worst = "Watch"
    for _, x in ipairs(refused) do
      local sev = "Watch"
      if x.status == 17 or x.status == 18 then sev = "Problem" end
      if x.status == 30 then sev = "Watch" end
      if sev_rank(sev) > sev_rank(worst) then worst = sev end
      out(string.format("    %s %-7s  %s for %s from %s: status %d, %s (frame %d)", mark(sev, 2), sev, x.kind or "Join",
        x.client or "?", x.bssid or "?", x.status, status_text(x.status), x.frame))
      R.joining.refused[#R.joining.refused + 1] = { client = x.client, bssid = x.bssid, kind = x.kind, status = x.status,
                                                   status_text = status_text(x.status), frame = x.frame, severity = sev }
    end
    finding(worst, "joining", string.format("%d join attempt(s) refused by the AP", #refused),
      "The AP said no. The status code above says why.", "wlan.fixed.status_code != 0 && !(wlan.fixed.status_code == 76) && !(wlan.fixed.status_code == 126)")
  end

  -- Unanswered requests: a request (not a retry) with no response from that AP within 100 ms
  local unanswered = {}
  local resps = S.join_resps
  for _, q in ipairs(S.join_reqs) do
    if not q.retry then
      local answered = false
      for _, r in ipairs(resps) do
        -- the response must be of the same kind: auth 11 -> 11, assoc 0 -> 1, reassoc 2 -> 3
        local want = (q.sub == 11) and 11 or (q.sub + 1)
        if r.sub == want and r.client == q.client and r.ap == q.ap and r.t >= q.t and r.t - q.t <= 0.1 then answered = true; break end
      end
      if not answered then
        -- collapse repeats of the same request within 100 ms
        local dup = false
        for _, u in ipairs(unanswered) do
          if u.client == q.client and u.ap == q.ap and q.t - u.t <= 0.1 then dup = true end
        end
        if not dup then unanswered[#unanswered + 1] = q end
      end
    end
  end
  if #unanswered > 0 then
    out("")
    out("  Requests with no answer seen (within 100 ms):")
    local SUBNAME = { [0] = "Association request", [2] = "Reassociation request", [11] = "Authentication request" }
    for i, u in ipairs(unanswered) do
      if i <= 3 then
        out(string.format("    %s from %s to %s: no answer seen (frame %d).", SUBNAME[u.sub] or "Join request", u.client, u.ap, u.frame))
      end
      R.joining.unanswered[#R.joining.unanswered + 1] = { client = u.client, ap = u.ap, kind = SUBNAME[u.sub] or "Join request", frame = u.frame }
    end
    local usev = (#unanswered >= 3) and "Problem" or "Watch"
    finding(usev, "joining", string.format("%d join request(s) with no answer seen", #unanswered),
      "The client asked to join and no response from the AP was seen within 100 ms. The sniffer may have missed the reply.",
      "wlan.fc.type_subtype == 0 || wlan.fc.type_subtype == 2 || wlan.fc.type_subtype == 11")
  end

  ---------------------------------------------------------------- 10
  heading("10. CHANNEL LOAD", "(channel busy from captured frames, and BSS Load advertised by APs)")
  R.channel_load = { bss_load = {} }
  local busy_pct = nil
  if S.have_dur and S.total_air > 0 and dursec >= 0.001 and not merged then busy_pct = pct(S.total_air / 1e6, dursec) end
  R.channel_load.channel_busy_pct = busy_pct
  if busy_pct then
    local bsev = (busy_pct >= T.BUSY_PROBLEM_PCT and "Problem") or (busy_pct >= T.BUSY_WATCH_PCT and "Watch") or "OK"
    out(string.format("  Channel busy (captured frames over capture time): %s%%", fmt(busy_pct)))
    finding(bsev, "channel_load", string.format("Channel busy %s%% (from captured frames)", fmt(busy_pct)),
      (bsev == "OK") and "The channel was not busy in this capture. A single sniffer only sees what it decodes."
        or "Above 40% the channel is crowded and users notice; above 80% there are serious performance problems.",
      nil)
  else
    out("  Channel busy: n/a" .. (merged and " (merged capture)" or ""))
  end
  local qk = keys_sorted(S.qbss)
  if #qk == 0 then
    out("  BSS Load not advertised by any AP seen.")
  else
    out("")
    out("  BSS Load advertised in beacons:")
    for _, b in ipairs(qk) do
      local q = S.qbss[b]
      local avg = q.sum / q.n
      local qsev = (avg >= T.BUSY_PROBLEM_PCT and "Problem") or (avg >= T.BUSY_WATCH_PCT and "Watch") or "OK"
      out(string.format("    %s %-7s  %s  average %s%%, worst %s%%%s", mark(qsev, 2), qsev, devname(b, 40), fmt(avg, 0), fmt(q.max, 0),
        q.scount_max and string.format(", up to %d stations", q.scount_max) or ""))
      R.channel_load.bss_load[#R.channel_load.bss_load + 1] = { bssid = b, ssid = S.bss_ssid[b], average_pct = avg, max_pct = q.max,
        max_stations = q.scount_max, samples = q.n, severity = qsev }
      if qsev ~= "OK" then
        finding(qsev, "channel_load", string.format("AP %s reported its channel %s%% busy on average and %s%% at its worst", b, fmt(avg, 0), fmt(q.max, 0)),
          "Above 40% the channel is crowded and users notice. Look at co-channel APs, neighbouring networks or a few heavy clients.",
          "wlan.qbss.cu")
      elseif q.max >= T.BUSY_WATCH_PCT then
        out(string.format("             Note: spikes up to %s%% busy.", fmt(q.max, 0)))
      end
    end
  end

  ---------------------------------------------------------------- 11
  heading("11. LEGACY RATES AND PROTECTION", "(from beacons and probe responses)")
  R.legacy_rates = {}
  local ck = keys_sorted(S.caps)
  local B_RATES = { 1, 2, 5.5, 11 }
  if #ck == 0 then
    out("  No beacons or probe responses, so rates and protection are unknown.")
  else
    local legacy_aps, prot_aps = {}, {}
    for _, b in ipairs(ck) do
      local c = S.caps[b]
      local lb = {}
      if c.band == "2.4 GHz" then
        for _, r in ipairs(B_RATES) do if c.basic[r] then lb[#lb + 1] = (r % 1 == 0) and tostring(math.floor(r)) or tostring(r) end end
      end
      local prot = {}
      if c.erp_prot then prot[#prot + 1] = "ERP protection on" end
      if c.ht_prot == 3 then prot[#prot + 1] = "HT protection mode 3 (non-HT mixed)" end
      local parts = {}
      parts[#parts + 1] = c.lowest_basic and string.format("lowest basic rate %s Mbps", (c.lowest_basic % 1 == 0) and tostring(math.floor(c.lowest_basic)) or tostring(c.lowest_basic)) or "basic rates not seen"
      if #lb > 0 then parts[#parts + 1] = "802.11b basic rates " .. table.concat(lb, ", ") .. " Mbps" end
      for _, x in ipairs(prot) do parts[#parts + 1] = x end
      if c.band then parts[#parts + 1] = c.band end
      out(string.format("    %s  %s", devname(b, 40), table.concat(parts, "; ")))
      R.legacy_rates[#R.legacy_rates + 1] = { bssid = b, ssid = S.bss_ssid[b], band = c.band, lowest_basic_mbps = c.lowest_basic,
        legacy_b_basic_rates = (function() local n = {}; for _, x in ipairs(lb) do n[#n + 1] = tonumber(x) or x end; return n end)(), erp_protection = c.erp_prot or false, ht_protection = c.ht_prot }
      if #lb > 0 then legacy_aps[#legacy_aps + 1] = b end
      if #prot > 0 then prot_aps[#prot_aps + 1] = b end
    end
    out("")
    if #legacy_aps > 0 then
      finding("Watch", "legacy_rates", string.format("%d 2.4 GHz AP(s) still require 802.11b rates", #legacy_aps),
        "This 2.4 GHz network still requires 802.11b rates (1, 2, 5.5 and 11 Mbps). Beacons go out at 1 Mbps and every device must wait for slow frames. Unless you have 802.11b devices, switch the 1, 2, 5.5 and 11 Mbps rates off. If this is intended, ignore.",
        "wlan.fc.type_subtype == 8 && wlan.supported_rates in {0x82 0x84 0x8b 0x96}")
    end
    if #prot_aps > 0 then
      finding("Watch", "legacy_rates", string.format("%d AP(s) tell clients to use protection", #prot_aps),
        "The AP is telling its clients to use protection (RTS/CTS). More than half the throughput can be lost while an older device is in range.",
        "wlan.erp_info.use_protection == 1 || wlan.ht.info.ht_protection == 3")
    end
    if #legacy_aps == 0 and #prot_aps == 0 then
      finding("OK", "legacy_rates", "No legacy 802.11b basic rates or protection seen", "Beacons do not require 802.11b rates and do not ask for protection.", nil)
    end
  end

  ---------------------------------------------------------------- 12
  heading("12. ROAMING AND SECURITY CAPABILITIES", "(information, from beacons and probe responses)")
  R.capabilities = {}
  if #ck == 0 then
    out("  No beacons or probe responses, so capabilities are unknown.")
  else
    local by_ssid = {}
    local order = {}
    for _, b in ipairs(ck) do
      local ssid = S.bss_ssid[b] or "<unknown>"
      if not by_ssid[ssid] then by_ssid[ssid] = {}; order[#order + 1] = ssid end
      table.insert(by_ssid[ssid], b)
    end
    table.sort(order)
    local function yn(v, seen) if v then return "on" elseif seen then return "off" else return "not seen" end end
    for _, ssid in ipairs(order) do
      local bs = by_ssid[ssid]
      local k, v, r, pmf_c, pmf_r, pmf_seen = false, false, false, false, false, false
      for _, b in ipairs(bs) do
        local c = S.caps[b]
        k = k or c.k; v = v or c.v; r = r or c.r
        if c.pmf_seen then pmf_seen = true end
        pmf_c = pmf_c or c.mfpc; pmf_r = pmf_r or c.mfpr
      end
      local pmf = pmf_r and "required" or (pmf_c and "capable" or (pmf_seen and "off" or "not seen"))
      local line = string.format("SSID %s: 802.11k %s, 802.11v %s, 802.11r %s, PMF %s, on %d AP%s.", ssid,
        yn(k, true), yn(v, true), yn(r, true), pmf, #bs, #bs == 1 and "" or "s")
      out("    " .. line)
      R.capabilities[#R.capabilities + 1] = { ssid = ssid, bssids = bs, dot11k_neighbor_report = k and true or false,
        dot11v_bss_transition = v and true or false, dot11r_ft = r and true or false, pmf = pmf }
      if #bs >= 2 and not k then
        finding("Watch", "capabilities", string.format("SSID %s: 802.11k off on all %d APs", ssid, #bs),
          "Adding 802.11k lets iPhones find their next AP in one scan instead of several seconds of channel scanning.",
          "wlan.rmcap.b1 == 0")
      end
    end
  end

  ---------------------------------------------------------------- glance
  table.sort(findings, function(a, b) return sev_rank(a.sev) > sev_rank(b.sev) end)
  local np, nw = 0, 0
  for _, x in ipairs(findings) do if x.sev == "Problem" then np = np + 1 elseif x.sev == "Watch" then nw = nw + 1 end end
  R.findings = {}
  for _, x in ipairs(findings) do
    R.findings[#R.findings + 1] = { severity = x.sev, section = x.section, title = x.title, text = x.why, filter = x.filter }
  end
  R.counts = { problem = np, watch = nw, ok = #findings - np - nw }
  local head = { "", string.format("  AT A GLANCE    %s %d Problem     %s %d Watch     %s %d OK",
      MARK.Problem, np, MARK.Watch, nw, MARK.OK, #findings - np - nw) }
  for _, x in ipairs(findings) do
    if x.sev ~= "OK" then head[#head + 1] = string.format("  %s %-7s  %s", mark(x.sev, 2), x.sev, x.title) end
  end
  for i = #head, 1, -1 do table.insert(L, 4, head[i]) end

  heading("FILTERS TO COPY")
  local anyf = false
  for _, x in ipairs(findings) do
    if x.filter and x.sev ~= "OK" then
      anyf = true
      out(string.format("  %s %-7s  %s", mark(x.sev, 2), x.sev, x.title))
      out("         " .. x.filter)
      out("")
    end
  end
  if not anyf then out("  Nothing to filter for: no Problem or Watch findings.") ; out("") end
  out(rule("─"))
  out("Limits: this reads only what the capture radio heard on its channel(s). Airtime is an estimate.")
  if R.footer_line then
    out("")
    out(R.footer_line)
  end
  return table.concat(L, "\n"), findings, R
end

------------------------------------------------------------------------
-- Wiring: GUI menu, or headless tshark tap
------------------------------------------------------------------------
------------------------------------------------------------------------
-- JSON serialiser (pure Lua 5.2+, no external libraries)
------------------------------------------------------------------------
local json_escape_map = {
  ['"'] = '\\"', ['\\'] = '\\\\', ['\b'] = '\\b', ['\f'] = '\\f',
  ['\n'] = '\\n', ['\r'] = '\\r', ['\t'] = '\\t',
}
local function json_escape(s)
  s = s:gsub('[%c"\\]', function(c)
    return json_escape_map[c] or string.format('\\u%04x', string.byte(c))
  end)
  -- keep "</" from ever closing a <script> block when the JSON is embedded in HTML
  s = s:gsub("</", "<\\/")
  return '"' .. s .. '"'
end

local function is_array(t)
  local n = 0
  for k in pairs(t) do
    if type(k) ~= "number" or k < 1 or k % 1 ~= 0 then return false end
    n = n + 1
  end
  for i = 1, n do if t[i] == nil then return false end end
  return true, n
end

local function json_number(v)
  if v ~= v or v == math.huge or v == -math.huge then return "null" end
  if math.type(v) == "integer" then return string.format("%d", v) end
  local s = string.format("%.10g", v)
  if tonumber(s) ~= v then s = string.format("%.17g", v) end
  return s
end

local function encode_value(v, indent, depth, seen)
  local tv = type(v)
  if v == nil then return "null" end
  if tv == "boolean" then return v and "true" or "false" end
  if tv == "number" then return json_number(v) end
  if tv == "string" then return json_escape(v) end
  if tv ~= "table" then return json_escape(tostring(v)) end
  if seen[v] then return "null" end   -- cycle guard
  seen[v] = true
  local nl, pad, pad2 = "", "", ""
  if indent then nl = "\n"; pad = string.rep(indent, depth + 1); pad2 = string.rep(indent, depth) end
  local out = {}
  local arr, n = is_array(v)
  if arr then
    if n == 0 then seen[v] = nil; return "[]" end
    for i = 1, n do out[#out + 1] = pad .. encode_value(v[i], indent, depth + 1, seen) end
    seen[v] = nil
    return "[" .. nl .. table.concat(out, "," .. nl) .. nl .. pad2 .. "]"
  end
  local keys = {}
  for k in pairs(v) do keys[#keys + 1] = k end
  table.sort(keys, function(a, b) return tostring(a) < tostring(b) end)
  for _, k in ipairs(keys) do
    out[#out + 1] = pad .. json_escape(tostring(k)) .. ":" .. (indent and " " or "") ..
                   encode_value(v[k], indent, depth + 1, seen)
  end
  seen[v] = nil
  return "{" .. nl .. table.concat(out, "," .. nl) .. nl .. pad2 .. "}"
end
local function json_encode(v, indent) return encode_value(v, indent, 0, {}) end

------------------------------------------------------------------------
-- Build the JSON export document from the report table
------------------------------------------------------------------------
local function copy_lower_sev(v, depth)
  if type(v) ~= "table" or depth > 12 then return v end
  local out = {}
  for k, x in pairs(v) do
    if k == "severity" and type(x) == "string" then out[k] = x:lower()
    else out[k] = copy_lower_sev(x, depth + 1) end
  end
  return out
end

local function build_json_doc(report)
  local doc = copy_lower_sev(report, 0)
  doc.schema = nil
  doc.version = nil
  doc.schema_version = "1.0"
  doc.tool = "HashtagWiFi Check"
  doc.tool_version = VERSION
  doc.generated_at = os.date("!%Y-%m-%dT%H:%M:%SZ")
  if type(get_version) == "function" then
    local ok, v = pcall(get_version)
    if ok and v then doc.wireshark_version = tostring(v) end
  end
  return doc
end

function report_to_json(report, indent)
  return json_encode(build_json_doc(report), indent or "  ") .. "\n"
end

------------------------------------------------------------------------
-- Optional visual HTML report (sibling file hashtagwifi_check_html.lua)
------------------------------------------------------------------------
local function load_html_renderer()
  local ok, mod = pcall(dofile, PLUGIN_DIR .. "hashtagwifi_check_html.lua")
  if not ok then return nil end
  if type(htw_render_html) == "function" then return htw_render_html end
  if type(mod) == "function" then return mod end
  if type(mod) == "table" and type(mod.htw_render_html) == "function" then return mod.htw_render_html end
  return nil
end

local function write_html(render, report, path)
  if type(report) == "table" and report.json_text == nil then
    local okj, js = pcall(report_to_json, report, nil)
    if okj then report.json_text = js end
  end
  local ok, html = pcall(render, report)
  if type(report) == "table" then report.json_text = nil end
  if not ok or type(html) ~= "string" then return false, "the HTML renderer failed" end
  local fh = io.open(path, "w")
  if not fh then return false, "could not write " .. path end
  fh:write(html)
  fh:close()
  return true
end

local function temp_html_path()
  local name = "hashtagwifi_check_report.html"
  local ok, p = pcall(function() return os.tmpname() end)
  if ok and p then
    os.remove(p)
    local dir = p:match("^(.*[/\\])") or ""
    return dir .. name
  end
  return name
end

-- Turn a local file path into a file:// URL (Windows backslashes, spaces, non-ASCII).
local function file_url(path)
  path = path:gsub("\\", "/")
  path = path:gsub("[^%w%-%._~/:]", function(c) return string.format("%%%02X", string.byte(c)) end)
  if path:sub(1, 1) ~= "/" then path = "/" .. path end   -- Windows: file:///C:/...
  return "file://" .. path
end

local function write_text_file(path, text)
  local fh = io.open(path, "w")
  if not fh then return false, "could not write " .. path end
  fh:write(text)
  fh:close()
  return true
end

-- Where the GUI "Export JSON" button saves: next to the temp HTML file, else the home folder.
local function json_export_path()
  local base = "hashtagwifi_check_report.json"
  local html = temp_html_path()
  local dir = html:match("^(.*[/\\])")
  if dir then
    local fh = io.open(dir .. ".htw_write_test", "w")
    if fh then fh:close(); os.remove(dir .. ".htw_write_test"); return dir .. base end
  end
  local home = os.getenv("HOME") or os.getenv("USERPROFILE")
  if home and home ~= "" then
    local sep = home:find("\\") and "\\" or "/"
    return home .. sep .. base
  end
  return base
end

local function make_listener()
  local ok, tap = pcall(Listener.new, nil, "wlan")
  if not ok then tap = Listener.new() end
  tap.packet = function(pinfo, tvb) on_packet(pinfo) end
  tap.reset = function() reset() end
  return tap
end

if gui_enabled() then
  local function run_check()
    reset()
    local tap = make_listener()
    retap_packets()
    tap:remove()
    local text, findings, report = build_report()
    local win = TextWindow.new("HashtagWiFi Check")
    win:set(text)
    local render = load_html_renderer()
    if render then
      win:add_button("Visual report", function()
        local path = temp_html_path()
        local ok, err = write_html(render, report, path)
        if ok and browser_open_url then
          browser_open_url(file_url(path))
        elseif not ok then
          report_failure("HashtagWiFi Check: " .. tostring(err))
        end
      end)
    end
    win:add_button("Export JSON", function()
      local path = json_export_path()
      local ok, err = write_text_file(path, report_to_json(report))
      if ok then
        win:append("\n\nJSON export saved to: " .. path .. "\n")
      else
        win:append("\n\nJSON export failed: " .. tostring(err) .. "\n")
      end
    end)
    local shown = 0
    for _, x in ipairs(findings) do
      if x.filter and x.sev ~= "OK" and shown < 6 then
        shown = shown + 1
        local flt = x.filter
        win:add_button("Filter " .. shown .. ": " .. x.title:sub(1, 28), function()
          set_filter(flt)
          apply_filter()
        end)
      end
    end
    win:add_button("Clear filter", function() set_filter(""); apply_filter() end)
  end
  register_menu("HashtagWiFi Check", run_check, MENU_TOOLS_UNSORTED)
else
  local tap = make_listener()
  tap.draw = function()
    local text, _, report = build_report()
    print(text)
    local html_out = os.getenv("HTW_HTML_OUT")
    if html_out and html_out ~= "" then
      local render = load_html_renderer()
      if render then
        local ok, err = write_html(render, report, html_out)
        if not ok then io.stderr:write("HashtagWiFi Check: " .. tostring(err) .. "\n") end
      end
    end
    local json_out = os.getenv("HTW_JSON_OUT")
    if json_out and json_out ~= "" then
      local fh = io.open(json_out, "w")
      if fh then fh:write(report_to_json(report)); fh:close()
      else io.stderr:write("HashtagWiFi Check: could not write " .. json_out .. "\n") end
    end
    if os.getenv("HTW_DUMP_REPORT") then
      local function dump(t, ind)
        local ks = {}
        for k in pairs(t) do ks[#ks + 1] = k end
        table.sort(ks, function(x, y) return tostring(x) < tostring(y) end)
        for _, k in ipairs(ks) do
          local v = t[k]
          if type(v) == "table" then print(ind .. tostring(k) .. ":"); dump(v, ind .. "  ")
          else print(ind .. tostring(k) .. " = " .. tostring(v)) end
        end
      end
      print("---- report table ----")
      dump(report, "")
    end
  end
end
