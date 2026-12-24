<h1 align="center">HashtagWiFi Check</h1>

<p align="center"><b>A free, one-click health check for Wi-Fi captures in Wireshark.</b></p>

<p align="center">Version 0.3 &middot; GPL-2.0-or-later &middot; By <a href="https://hashtagwifi.com">Dan Jones</a></p>

Load a monitor-mode 802.11 capture and choose **Tools > HashtagWiFi Check**. You get a plain-English report on retries, signal and data rates, roaming, disconnections, airtime, management overhead, channel switches and security. Each finding is marked **Problem**, **Watch** or **OK** and comes with a display filter, so you can go straight to the frames behind it. The **Visual report** button opens the same results as a web page in your browser.

The plugin is two Lua files. There is nothing to compile.

![HashtagWiFi Check visual HTML report for office-floor-2.pcap, showing the #WiFi branding, Problem and Watch findings, copyable display filters, and the capture summary](docs/report-screenshot.png)

The picture above is the visual HTML report from plugin v0.3, opened from a short office capture on channel 36. It lists the findings, the display filters, and the capture summary.

## What is Lua?

Lua is a lightweight scripting language built into Wireshark for plugins. You do not need to install Lua, Python, or any other extra software. Copy the two `.lua` files into Wireshark's plugins folder, reload Lua plugins, and **Tools > HashtagWiFi Check** is ready to use.

## Features

- **At a glance.** A count of Problem, Watch and OK findings at the top, with the non-OK findings listed.
- **Capture summary.** Duration, frame counts by type, BSSIDs, clients, SSIDs, channels and bands (2.4, 5 and 6 GHz).
- **Retries.** The overall retry rate, plus per-BSSID and per-client retry rates. Each device's rate counts only the frames that device sent.
- **Signal and data rate per client.** Median and range of signal strength and data rate on frames each client sent, with the MCS index, spatial streams (NSS) and PHY. The PHY is shown as HT (Wi-Fi 4), VHT (Wi-Fi 5), HE (Wi-Fi 6 and 6E) or EHT (Wi-Fi 7).
- **Roaming and disconnections.** Roams timed from the reassociation request to the end of the key handshake (EAPOL message 4), refused associations, roams with no completed handshake, and deauthentication and disassociation counts with reason codes in plain English.
- **Airtime estimate.** Estimated time on air per BSSID and per client, worked out from frame length and data rate.
- **Management overhead.** The share of the channel's time used by beacons and probe requests and responses.
- **Channel switch announcements.** Channel Switch Announcement elements (IE 37 and 60) and channel switch action frames. It also notes any BSSID seen on more than one channel.
- **Security seen.** The security of each SSID, read from its beacons and probe responses: open, WEP, legacy WPA, WPA2, WPA3, OWE and fast-transition variants.
- **Copyable filters.** Every non-OK finding comes with a display filter. In Wireshark, a button applies it; in the visual report, a Copy button copies it.
- **Joining the network.** Key handshakes (EAPOL 4-way, messages M1 to M4) per client and BSSID, the wrong-passphrase pattern, joins refused by the AP with the status code, and join requests with no answer seen.
- **Channel load.** Channel busy from the captured frames, and the BSS Load that APs advertise in their beacons.
- **Legacy rates and protection.** 2.4 GHz APs that still require 802.11b rates, and APs that tell clients to use protection (ERP or HT protection).
- **Roaming and security capabilities.** An information row per SSID: 802.11k, 802.11v, 802.11r and Protected Management Frames (PMF).
- **Roam thresholds by method and deauth severity by reason.** Roam times are judged against targets for 802.11r FT, 4-way handshake only, and full 802.1X. Deauthentication severity depends on the reason code, and bursts (10 or more in one second, including broadcasts) are detected.
- **JSON export.** The same results as a JSON file, from the **Export JSON** button, the **Download JSON** button in the visual report, or `HTW_JSON_OUT` on the command line.
- **Visual HTML report.** One self-contained web page with finding cards, summary tiles and airtime and retry charts. It is built by the second file, `hashtagwifi_check_html.lua`.

### Default thresholds

| Check | Watch | Problem |
|---|---|---|
| Retry rate | 10% or more | 20% or more |
| Median client signal | below -67 dBm | below -75 dBm |
| Median client data rate | below 24 Mbps | below 12 Mbps |
| Roam time, 802.11r FT | above 50 ms | above 150 ms |
| Roam time, 4-way handshake only (PSK, PMK cache or OKC) | above 100 ms | above 150 ms |
| Roam time, full 802.1X (EAP seen) | above 300 ms | above 700 ms |
| Deauth/disassoc | by reason code and bursts (see below) | by reason code and bursts (see below) |
| Beacon and probe share of channel time | 20% or more | 50% or more |
| Channel busy and BSS Load | 40% or more | 80% or more |
| One client share of airtime | 50% or more, only when the channel is 20% busy or more | |

Roam time is "above" the value, so a roam of exactly 50 ms on FT is still OK. Deauthentication and disassociation severity depends on the reason code: key and security reasons (14 to 17, 23, 24) are a Problem from the first frame; radio-quality reasons (4, 5, 34, 71) are Watch from 3; stale-state reasons (6, 7) are Watch from 5; routine reasons stay OK unless there is a burst. A burst is 10 or more frames from one sender to one receiver within one second. A burst to the broadcast address is a Problem.

Retry rates are not judged for devices that sent fewer than 100 frames. The low data rate check counts only payload data frames sent by the client to the AP, and needs at least 20 of them. To change a threshold, edit the `THRESHOLDS` block near the top of `hashtagwifi_check.lua`, save, and reload Lua plugins.

## Install

Download the release zip and unzip it, or copy the files from this repository. Put **both** Lua files in your **personal Lua plugins** folder. Lua is already part of Wireshark, so this is the whole install:

| System | Personal Lua plugins folder |
|---|---|
| macOS | `~/.local/lib/wireshark/plugins/` |
| Linux | `~/.local/lib/wireshark/plugins/` |
| Windows | `%APPDATA%\Wireshark\plugins\` (usually `C:\Users\<you>\AppData\Roaming\Wireshark\plugins\`) |

- `hashtagwifi_check.lua` is the check itself.
- `hashtagwifi_check_html.lua` builds the visual report. Keep it in the same folder. Without it, the check still runs but has no Visual report button.

Create the folder if it does not exist. Use the unversioned `plugins` folder, not a versioned subfolder such as `plugins/4.4/`, which is for compiled plugins. If you are unsure, open **Help > About Wireshark > Folders** and look for **Personal Lua Plugins**.

Then choose **Analyze > Reload Lua Plugins** (Ctrl+Shift+L, or Cmd+Shift+L on a Mac), or restart Wireshark. **Tools > HashtagWiFi Check** should now appear.

Some Linux distribution packages of Wireshark are built without Lua. Run `tshark -v` and check that it says "with Lua".

The folder paths come from the Wireshark User's Guide (B.4 Plugin folders).

## Use it

### In Wireshark

Open a capture and choose **Tools > HashtagWiFi Check**. The report opens in a text window. The buttons are:

- **Visual report**: saves the HTML report to a temporary file and opens it in your browser.
- **Export JSON**: saves the results as a JSON file next to the temporary HTML report, or in your home folder, and shows the path in the window.
- **Filter 1** to **Filter 6**: apply the display filter for a non-OK finding (up to six).
- **Clear filter**: removes the display filter.

### From the command line with tshark

For batch checks or scripts:

```
tshark -r capture.pcap -q -X lua_script:hashtagwifi_check.lua
```

Add `> report.txt` to save the text report. To also write the visual HTML report, set `HTW_HTML_OUT`:

```
HTW_HTML_OUT=report.html tshark -r capture.pcap -q -X lua_script:hashtagwifi_check.lua > report.txt
```

To also write the JSON export, set `HTW_JSON_OUT`. It works alongside `HTW_HTML_OUT`:

```
HTW_JSON_OUT=report.json tshark -r capture.pcap -q -X lua_script:hashtagwifi_check.lua > report.txt
```

On Windows Command Prompt, run `set HTW_HTML_OUT=report.html` first, then the tshark command. Keep `hashtagwifi_check_html.lua` next to `hashtagwifi_check.lua`.

### What kind of capture

It needs a capture made in monitor mode, with a radiotap, PPI or native 802.11 link-layer header. Captures made on a normal Wi-Fi adapter in managed mode look like Ethernet and cannot be checked. The plugin says so if it finds no 802.11 frames.

## Try it on a sample capture

No capture is bundled with the plugin. These public 802.11 radiotap captures are good for a first run. Download one, open it in Wireshark and choose **Tools > HashtagWiFi Check**. Zip files need unzipping first.

| Capture | Source | What the plugin shows |
|---|---|---|
| [wpa-Induction.pcap](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/wpa-Induction.pcap) | Wireshark wiki SampleCaptures | A WPA2 client join on 2.4 GHz channel 1 with a complete 4-way handshake. Watch for 802.11b basic rates and ERP protection. |
| [mesh.pcap](https://wiki.wireshark.org/uploads/__moin_import__/attachments/SampleCaptures/mesh.pcap) | Wireshark wiki SampleCaptures | A small 802.11s mesh on channel 36. Watch for an open network, otherwise OK. |
| [pcap-quiz-1-2.zip](https://gjermundraaen.com/wp-content/uploads/2019/05/pcap-quiz-1-2.zip) | Gjermund Raaen, "Pcap Quiz 1" | Enterprise roaming with 802.11r FT on channel 36. Two fast FT roams, one reconnect to the same AP, BSS Load spikes, and a Watch because 802.11k is off on all 4 APs. |
| [03DissectingWPA3.zip](https://www.ikeriri.ne.jp/sharkfest/03DissectingWPA3.zip) (file `sf22_deauthattack.pcapng`) | SharkFest'22 US, "Dissecting WPA3" | A deauthentication flood. Problem for a broadcast deauth burst of about 4,900 frames, and for key handshakes with no message 4 seen. |
| [AP410C-01-filtered.pcap](https://versatile.bamaulion.net/pcap/AP410C-01-filtered.pcap) | Extreme Networks AP410C DFS validation | A DFS channel switch. Watch for 8 channel switch announcements from channel 52 to channel 64. |

These captures belong to their authors and have their own terms. The links go to the original sources.

## Limits

- **Tested on Wireshark 4.4 on Linux only so far.** macOS and Windows have not been tested yet. The plugin finds `hashtagwifi_check_html.lua` by looking for a forward slash in its own file path. A Windows path uses backslashes, so the Visual report button is likely to be missing on Windows. The text report is not affected.
- **Monitor mode is required.** The radio header carries the signal strength, data rate and channel. Without it, those sections are skipped.
- **Airtime is an estimate.** It is worked out from frame length and data rate. It does not include inter-frame spacing or frames the capture radio missed.
- **Roam timing** normally needs a reassociation followed by a completed 4-way handshake (EAPOL message 4). On open networks, or when the handshake is missed, the roam is listed but not timed.
- **Fast-transition (802.11r) roam timing.** The code times an FT roam from the reassociation request to the reassociation response, because FT has no EAPOL handshake. This was checked on the gjermund roaming capture.
- **Wi-Fi 7 spatial streams are untested.** The code reads EHT MCS and NSS from the radiotap header, but none of our test captures had Wi-Fi 7 frames.
- **Signal strength can be uncalibrated.** Some captures report RSSI values that are not real dBm, for example around -8 dBm or above 0 dBm. The signal check trusts what the capture adapter recorded.
- **Capture position bias.** The report reflects only what the capture radio heard on its channel or channels. Compare captures taken the same way, and treat a single capture as a sample, not the whole network.
- **Encrypted data is fine.** The plugin reads only the 802.11 headers, which are never encrypted. It does not decrypt anything.
- **The thresholds are rules of thumb.** A high management overhead in a quiet capture of mostly beacons is normal. Use your judgement.

## Data schema

The fields in the JSON export and the report table are described in [DATA_SCHEMA.md](DATA_SCHEMA.md).

## Licence

GNU General Public License, version 2 or (at your option) any later version (GPL-2.0-or-later), the same licence as Wireshark. See [LICENSE](LICENSE).

---

**HashtagWiFi Check is a free tool by Dan Jones.** More at [hashtagwifi.com](https://hashtagwifi.com) and on [GitHub](https://github.com/danjns-web/hashtagwifi-wireshark).
