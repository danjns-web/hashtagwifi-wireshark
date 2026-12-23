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
-- HashtagWiFi Check: visual HTML report renderer.
-- Defines global htw_render_html(report) -> self-contained HTML string.
-- Pure Lua 5.2+, no dependencies. Inline CSS + inline SVG, one tiny inline JS snippet.

local function esc(s)
  if s == nil then return "" end
  s = tostring(s)
  s = s:gsub("[%c]", " ")
  s = s:gsub("&", "&amp;"):gsub("<", "&lt;"):gsub(">", "&gt;"):gsub('"', "&quot;"):gsub("'", "&#39;")
  return s
end

local function num(v) if type(v) == "number" then return v end return nil end
local function tbl(v) if type(v) == "table" then return v end return {} end

local function commas(n)
  local s = string.format("%d", math.floor(n + 0.5))
  local neg = s:sub(1, 1) == "-"
  if neg then s = s:sub(2) end
  s = s:reverse():gsub("(%d%d%d)", "%1,"):reverse():gsub("^,", "")
  return (neg and "-" or "") .. s
end

local function fint(v) v = num(v); if not v then return "-" end return commas(v) end
local function ffix(v, d) v = num(v); if not v then return "-" end return string.format("%." .. (d or 1) .. "f", v) end
local function fpct(v, d) v = num(v); if not v then return "-" end return string.format("%." .. (d or 1) .. "f%%", v) end

local function fdur(s)
  s = num(s); if not s then return "-" end
  if s < 60 then return string.format("%.1f s", s) end
  local m = math.floor(s / 60)
  if m < 60 then return string.format("%d min %02d s", m, math.floor(s - m * 60 + 0.5)) end
  local h = math.floor(m / 60)
  return string.format("%d h %02d min", h, m - h * 60)
end

local SEV = {
  Problem = { color = "#d83a3a", soft = "#fdeeee", label = "Problem" },
  Watch   = { color = "#e59a0b", soft = "#fff6e0", label = "Watch" },
  OK      = { color = "#1b9e6b", soft = "#e9f7f0", label = "OK" },
}
local function sev(s) return SEV[s] or SEV.OK end

local WORDMARK = '<span class="wordmark"><span class="hash">#</span>HashtagWiFi</span>'

local CSS = [[
*{box-sizing:border-box}
body{margin:0;background:#f6f7f8;color:#1f2933;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1100px;margin:0 auto;padding:0 24px 40px}
header{background:#fff;color:#1f2933;padding:22px 0 46px;border-top:5px solid #0f766e;border-bottom:1px solid #e3e6e8}
header .wrap{padding-bottom:0}
.brand{display:flex;align-items:center;gap:14px}
.brand .wordmark{font-size:22px;font-weight:700;letter-spacing:-.02em;color:#1f2933}
.wordmark .hash{color:#0f766e;margin-right:2px}
.brand .tool{font-size:13px;font-weight:500;color:#0f766e;background:#e3f3f1;border-radius:999px;padding:3px 12px}
h1{margin:26px 0 4px;font-size:30px;font-weight:600;letter-spacing:-.02em;color:#1f2933}
.kicker{margin-top:26px;font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#0f766e;font-weight:600}
.kicker+h1{margin-top:6px}
.meta{display:flex;flex-wrap:wrap;gap:8px 22px;color:#5c6770;font-size:13px;margin-top:6px}
.meta b{color:#1f2933;font-weight:600}
h2{font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#3d4750;margin:34px 0 12px;font-weight:700}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:-26px}
.sevcard{background:#fff;border-radius:16px;padding:16px 20px;box-shadow:none;border:1px solid #e3e6e8;border-top:4px solid;display:flex;align-items:baseline;gap:12px}
.sevcard .n{font-size:38px;font-weight:700;line-height:1}
.sevcard .l{font-size:12px;letter-spacing:.1em;text-transform:uppercase;font-weight:700}
.finding{background:#fff;border:1px solid #e3e6e8;border-radius:12px;border-left:6px solid;padding:13px 18px;margin-bottom:10px;box-shadow:0 1px 4px rgba(16,40,80,.06)}
.fh{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.badge{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;padding:2px 9px;border-radius:99px}
.sec{font-size:11px;color:#7b8790;text-transform:uppercase;letter-spacing:.08em;margin-left:auto}
.ft{font-weight:650;font-size:15px}
.fx{color:#3d4750;margin-top:3px}
.chip{display:inline-flex;align-items:center;margin-top:9px;max-width:100%;background:#f6f7f8;border:1px solid #d5d9dc;border-radius:8px;overflow:hidden}
.chip code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#1f2933;padding:5px 10px;overflow-wrap:anywhere}
.chip button{border:0;border-left:1px solid #d5d9dc;background:#e3f3f1;color:#0f766e;font:500 11px -apple-system,Segoe UI,Arial,sans-serif;padding:0 11px;align-self:stretch;cursor:pointer}
.chip button:hover{background:#0f766e;color:#fff}
.tiles{display:grid;grid-template-columns:repeat(6,1fr);gap:12px}
.tile{background:#fff;border:1px solid #e3e6e8;border-radius:12px;padding:14px 16px}
.tile .v{font-size:26px;font-weight:600;color:#134e4a;line-height:1.1}
.tile .k{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#5c6770;margin-top:4px;font-weight:600}
.tile .s{font-size:12px;color:#7b8790;margin-top:2px}
.panel{background:#fff;border:1px solid #e3e6e8;border-radius:16px;padding:18px 20px;margin-bottom:16px}
.panel h3{margin:0 0 4px;font-size:16px;font-weight:600;color:#1f2933}
.panel .sub{color:#5c6770;font-size:12.5px;margin-bottom:10px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.two .panel{margin-bottom:0}
svg{display:block;width:100%;height:auto}
svg text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-size:11px;letter-spacing:.07em;text-transform:uppercase;color:#5c6770;padding:7px 10px;border-bottom:2px solid #e3e6e8;font-weight:700;white-space:nowrap}
td{padding:8px 10px;border-bottom:1px solid #eef0f2;vertical-align:middle}
tr:last-child td{border-bottom:0}
th.r,td.r{text-align:right;font-variant-numeric:tabular-nums}
td.mono,.mono{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:nowrap}
.pill{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
.none{color:#7b8790;font-style:italic;padding:6px 0}
.legend{display:flex;gap:16px;font-size:12px;color:#5c6770;margin-top:8px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}
footer{margin-top:34px;padding-top:20px;border-top:1px solid #e3e6e8;color:#5c6770;font-size:12.5px}
footer a,footer b{color:#0f766e;font-weight:500;text-decoration:none}
.fbrand{display:flex;align-items:center;gap:8px;color:#1f2933;font-weight:600;font-size:14px;margin-bottom:8px}
.fbrand .wordmark{font-size:16px}
.sm{font-size:12px;color:#7b8790;margin-top:8px}
@media(max-width:820px){.tiles{grid-template-columns:repeat(3,1fr)}.two{grid-template-columns:1fr}.cards{grid-template-columns:1fr}}
/* header actions */
.topbar{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
.actions{display:flex;gap:10px}
.btn{display:inline-flex;align-items:center;gap:6px;border-radius:8px;padding:9px 16px;font:500 14px -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;cursor:pointer;border:1px solid transparent;line-height:1.3}
.btn-primary{background:#0f766e;color:#fff;box-shadow:0 1px 2px rgba(16,24,40,.08)}
.btn-primary:hover{background:#115e59}
.btn-secondary{background:#fff;color:#115e59;border-color:#bfe0dc}
.btn-secondary:hover{background:#e3f3f1}
.btn:focus-visible{outline:2px solid #0f766e;outline-offset:2px}
@page{size:A4;margin:14mm 14mm 18mm;
  @bottom-left{content:"HashtagWiFi Check, a free tool by Dan Jones  |  hashtagwifi.com";font:9pt -apple-system,"Segoe UI",Roboto,Arial,sans-serif;color:#5c6770}
  @bottom-right{content:"Page " counter(page) " of " counter(pages);font:9pt -apple-system,"Segoe UI",Roboto,Arial,sans-serif;color:#5c6770}}
@media print{
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  html,body{background:#fff}
  .wrap{max-width:none;padding:0}
  .actions,.chip button{display:none!important}
  header{padding:6px 0 14px;border-bottom:1px solid #e3e6e8}
  .brand .wordmark{font-size:18px}
  h1{font-size:22px;margin-top:12px}
  .kicker{margin-top:12px}
  .cards{grid-template-columns:repeat(3,1fr)!important;gap:10px;margin-top:14px}
  .sevcard{padding:10px 14px;break-inside:avoid;page-break-inside:avoid}
  .sevcard .n{font-size:28px}
  h2{margin:18px 0 8px;break-after:avoid;page-break-after:avoid}
  h2+*,h2+.tiles{break-before:avoid;page-break-before:avoid}
  .finding,.panel,.tile,.sevcard,.chip{break-inside:avoid;page-break-inside:avoid}
  .panel{padding:12px 14px;margin-bottom:10px}
  .two{grid-template-columns:1fr 1fr!important;gap:10px}
  .tiles{grid-template-columns:repeat(6,1fr)!important;gap:8px}
  .tile{padding:9px 10px}
  .tile .v{font-size:20px}
  table{page-break-inside:auto}
  tr{break-inside:avoid;page-break-inside:avoid}
  thead{display:table-header-group}
  svg{max-height:170mm}
  footer{margin-top:14px;break-inside:avoid}
}
]]

local JS = [[function htwDownload(b){var d='<!DOCTYPE html>'+document.documentElement.outerHTML;var u=URL.createObjectURL(new Blob([d],{type:'text/html;charset=utf-8'}));var a=document.createElement('a');a.href=u;a.download=(b.getAttribute('data-name')||'HashtagWiFi Check')+'.html';document.body.appendChild(a);a.click();document.body.removeChild(a);setTimeout(function(){URL.revokeObjectURL(u)},2000)}
function htwDownloadJSON(b){var e=document.getElementById('htw-json');if(!e){return}var u=URL.createObjectURL(new Blob([e.textContent],{type:'application/json'}));var a=document.createElement('a');a.href=u;a.download=(b.getAttribute('data-name')||'HashtagWiFi Check')+'.json';document.body.appendChild(a);a.click();document.body.removeChild(a);setTimeout(function(){URL.revokeObjectURL(u)},2000)}
function htwCopy(b){var t=b.getAttribute('data-f'),d=b.textContent;function ok(){b.textContent='Copied';setTimeout(function(){b.textContent=d},1200)}
if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(t).then(ok,fb)}else{fb()}
function fb(){var a=document.createElement('textarea');a.value=t;document.body.appendChild(a);a.select();try{document.execCommand('copy')}catch(e){}document.body.removeChild(a);ok()}}]]

local function nodata(msg) return '<div class="none">' .. esc(msg or "No data") .. '</div>' end

local function chip(filter)
  if type(filter) ~= "string" or filter == "" then return "" end
  return '<div class="chip"><code>' .. esc(filter) .. '</code><button type="button" data-f="' .. esc(filter) ..
         '" onclick="htwCopy(this)">Copy</button></div>'
end

local function trunc(s, n)
  s = tostring(s or "")
  if #s > n then return s:sub(1, n - 1) .. "…" end
  return s
end

-- Horizontal bar chart. rows = { {label=, sub=, value=, text=, color=}, ... }
local function barchart(rows, opts)
  opts = opts or {}
  if #rows == 0 then return nodata(opts.empty or "Nothing seen") end
  local W, labelw, rowh = 760, 250, 28
  local valw = 160
  local barmax = W - labelw - valw - 10
  local maxv = opts.max or 0
  if not opts.max then for _, r in ipairs(rows) do if r.value > maxv then maxv = r.value end end end
  if maxv <= 0 then maxv = 1 end
  local H = #rows * rowh + 6
  local out = { string.format('<svg viewBox="0 0 %d %d" role="img" aria-label="%s">', W, H, esc(opts.title or "chart")) }
  for i, r in ipairs(rows) do
    local y = (i - 1) * rowh + 3
    local w = math.max(2, (r.value / maxv) * barmax)
    if w > barmax then w = barmax end
    out[#out + 1] = string.format('<text x="0" y="%d" font-size="12" fill="#1c2b3f" font-family="ui-monospace,Menlo,Consolas,monospace">%s</text>',
      y + 16, esc(trunc(r.label, 20)) .. (r.sub and r.sub ~= "" and ('</text><text x="148" y="' .. (y + 16) .. '" font-size="11" fill="#7a8ca3">' .. esc(trunc(r.sub, 18)) ) or ""))
    out[#out + 1] = string.format('<rect x="%d" y="%d" width="%d" height="18" rx="4" fill="#eaf0f6"/>', labelw, y + 2, barmax)
    out[#out + 1] = string.format('<rect x="%d" y="%d" width="%.1f" height="18" rx="4" fill="%s"/>', labelw, y + 2, w, r.color or "#19a9a4")
    out[#out + 1] = string.format('<text x="%d" y="%d" font-size="12" font-weight="600" fill="#1c2b3f">%s</text>',
      labelw + barmax + 10, y + 16, esc(r.text or ""))
  end
  out[#out + 1] = "</svg>"
  return table.concat(out)
end

local function section(title, sub, body)
  return '<div class="panel"><h3>' .. esc(title) .. '</h3>' .. (sub and ('<div class="sub">' .. esc(sub) .. '</div>') or "") .. body .. '</div>'
end

local function table_html(heads, rows)
  -- heads = { {"Name", right?}, ...}; rows = list of arrays of already-escaped cell html
  local o = { "<table><thead><tr>" }
  for _, h in ipairs(heads) do o[#o + 1] = '<th' .. (h[2] and ' class="r"' or '') .. '>' .. esc(h[1]) .. '</th>' end
  o[#o + 1] = "</tr></thead><tbody>"
  for _, r in ipairs(rows) do
    o[#o + 1] = "<tr>"
    for i, c in ipairs(r) do
      local cls = {}
      if heads[i] and heads[i][2] then cls[#cls + 1] = "r" end
      if heads[i] and heads[i][3] then cls[#cls + 1] = "mono" end
      o[#o + 1] = '<td' .. (#cls > 0 and (' class="' .. table.concat(cls, " ") .. '"') or '') .. '>' .. c .. '</td>'
    end
    o[#o + 1] = "</tr>"
  end
  o[#o + 1] = "</tbody></table>"
  return table.concat(o)
end

local function dotsev(s, text)
  return '<span class="pill" style="background:' .. sev(s).color .. '"></span>' .. esc(text)
end

local function mac_ssid(r)
  local s = esc(r.mac or r.bssid or r.client or "?")
  if r.ssid and r.ssid ~= "" then s = s end
  return s
end

local function doc_title(capname)
  if capname then
    local base = tostring(capname):gsub("%.[%a%d]+$", "")
    return "HashtagWiFi Check - " .. base
  end
  return "HashtagWiFi Check - report"
end

local function render(report)
  report = tbl(report)
  local sm = tbl(report.summary)
  local parts = {}
  local function add(s) parts[#parts + 1] = s end

  local capname = report.capture_name or report.capture or report.filename or sm.capture_name or sm.file
  if type(capname) == "string" then capname = capname:match("([^/\\]+)$") or capname end

  add('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
  add('<title>' .. esc(doc_title(capname)) .. '</title><style>' .. CSS .. '</style></head><body>')

  -- header
  add('<header><div class="wrap"><div class="topbar"><div class="brand">' .. WORDMARK .. '<span class="tool">Wi-Fi Check</span></div>' ..
      '<div class="actions"><button type="button" class="btn btn-primary" onclick="window.print()">Export PDF</button>' ..
      '<button type="button" class="btn btn-secondary" onclick="htwDownload(this)" data-name="' .. esc(doc_title(capname)) .. '">Download HTML</button>' ..
      (report.json_text and '<button type="button" class="btn btn-secondary" onclick="htwDownloadJSON(this)" data-name="' .. esc(doc_title(capname)) .. '">Download JSON</button>' or '') .. '</div></div>')
  add('<div class="kicker">Wi-Fi capture health report</div>')
  add('<h1>' .. esc(capname or "Wi-Fi capture health report") .. '</h1><div class="meta">')
  if sm.merged_capture then
    add('<span>Duration <b>' .. esc(sm.duration_text or "n/a (merged capture)") .. '</b></span>')
  else
    add('<span>Duration <b>' .. esc(fdur(sm.duration_s)) .. '</b></span>')
  end
  add('<span>802.11 frames <b>' .. esc(fint(sm.wlan_frames)) .. '</b></span>')
  if num(sm.data) then add('<span>Data <b>' .. esc(fint(sm.data)) .. '</b></span>') end
  if num(sm.management) then add('<span>Management <b>' .. esc(fint(sm.management)) .. '</b></span>') end
  if num(sm.control) then add('<span>Control <b>' .. esc(fint(sm.control)) .. '</b></span>') end
  if report.version then add('<span>Plugin v<b>' .. esc(report.version) .. '</b></span>') end
  add('</div></div></header><div class="wrap">')

  if report.no_wlan then
    add('<div class="panel" style="margin-top:30px"><h3>No Wi-Fi frames found</h3><div class="sub">This capture has no 802.11 frames, so there is nothing to analyse. Capture in monitor mode on the channel you care about and try again.</div></div>')
  else
    -- severity cards
    local counts = tbl(report.counts)
    add('<div class="cards">')
    for _, k in ipairs({ { "Problem", "problem" }, { "Watch", "watch" }, { "OK", "ok" } }) do
      local s = sev(k[1])
      add(string.format('<div class="sevcard" style="border-top-color:%s"><span class="n" style="color:%s">%s</span><span class="l" style="color:%s">%s</span></div>',
        s.color, s.color, esc(fint(counts[k[2]] or 0)), s.color, k[1]))
    end
    add('</div>')

    -- findings
    add('<h2>Findings</h2>')
    local fl = tbl(report.findings)
    if #fl == 0 then add(nodata("Nothing seen")) end
    for _, f in ipairs(fl) do
      if type(f) == "table" then
        local s = sev(f.severity)
        add(string.format('<div class="finding" style="border-left-color:%s"><div class="fh"><span class="badge" style="background:%s;color:%s">%s</span><span class="ft">%s</span><span class="sec">%s</span></div>',
          s.color, s.soft, s.color, esc(s.label), esc(f.title or "Finding"), esc(f.section or "")))
        if f.text then add('<div class="fx">' .. esc(f.text) .. '</div>') end
        add(chip(f.filter) .. '</div>')
      end
    end

    -- tiles
    add('<h2>Summary</h2><div class="tiles">')
    local function tile(v, k, s)
      add('<div class="tile"><div class="v">' .. esc(v) .. '</div><div class="k">' .. esc(k) .. '</div>' .. (s and ('<div class="s">' .. esc(s) .. '</div>') or '') .. '</div>')
    end
    local chs, bands, ssids = tbl(sm.channels), tbl(sm.bands), tbl(sm.ssids)
    local chl, bl = {}, {}
    for i, c in ipairs(chs) do if i <= 4 and type(c) == "table" then chl[#chl + 1] = tostring(c.channel) end end
    for _, b in ipairs(bands) do if type(b) == "table" then bl[#bl + 1] = tostring(b.band):gsub(" GHz", "") end end
    tile(fint(sm.bssids), "BSSIDs")
    tile(fint(sm.clients), "Clients")
    tile(tostring(#ssids), "SSIDs")
    tile(tostring(#chs), "Channels", #chl > 0 and (table.concat(chl, ", ") .. (#chs > 4 and " …" or "")) or nil)
    tile(tostring(#bands), "Bands", #bl > 0 and (table.concat(bl, " + ") .. " GHz") or nil)
    local ov = tbl(tbl(report.retries).overall)
    tile(fpct(ov.pct), "Retry rate", num(ov.retries) and (fint(ov.retries) .. " of " .. fint(ov.frames)) or nil)
    add('</div>')

    -- SSID list
    if #ssids > 0 then
      local l = {}
      for i, s in ipairs(ssids) do if i <= 12 then l[#l + 1] = esc(s) end end
      add('<div class="sm">SSIDs: ' .. table.concat(l, " · ") .. (#ssids > 12 and (" · +" .. (#ssids - 12) .. " more") or "") .. '</div>')
    end

    -- airtime charts
    add('<h2>Airtime</h2>')
    local at = tbl(report.airtime)
    if at.available == false or not report.airtime then
      add(section("Airtime", nil, nodata("No data (airtime needs radiotap data rates and lengths)")))
    else
      local function rows_for(list, lbl)
        local rs = {}
        for i, r in ipairs(tbl(list)) do
          if i > 10 then break end
          if type(r) == "table" and num(r.ms) then
            rs[#rs + 1] = { label = r.mac or "?", sub = r.ssid, value = r.ms, text = fpct(r.pct) .. " · " .. fint(r.ms) .. " ms", color = "#0f766e" }
          end
        end
        return rs
      end
      local sub = nil
      if num(at.busy_pct) then sub = "Channel busy " .. fpct(at.busy_pct) .. " of " .. fdur(at.duration_s) .. "; share of measured airtime." end
      add(section("Airtime by BSSID", sub, barchart(rows_for(at.per_bssid), { title = "Airtime by BSSID" })))
      add(section("Airtime by client", "Top 10 clients by transmit time.", barchart(rows_for(at.per_client), { title = "Airtime by client" })))
        end

    -- retries
    add('<h2>Retries</h2>')
    local rpc = tbl(tbl(report.retries).per_client)
    local rrows = {}
    for i, r in ipairs(rpc) do
      if i > 15 then break end
      if type(r) == "table" and num(r.pct) then
        rrows[#rrows + 1] = { label = r.mac or "?", value = r.pct, text = fpct(r.pct) .. " · " .. fint(r.frames) .. " fr", color = sev(r.severity).color }
      end
    end
    local legend = '<div class="legend"><span><i style="background:#d83a3a"></i>Problem</span><span><i style="background:#e59a0b"></i>Watch</span><span><i style="background:#1b9e6b"></i>OK</span></div>'
    local mx = 10
    for _, r in ipairs(rrows) do if r.value > mx then mx = r.value end end
    add(section("Retry rate per client", "Worst first. Share of each client's frames sent with the retry bit set.",
      barchart(rrows, { max = mx, title = "Retry rate per client", empty = "No data" }) .. (#rrows > 0 and legend or "")))
    local rpb = tbl(tbl(report.retries).per_bssid)
    if #rpb > 0 then
      local trs = {}
      for i, r in ipairs(rpb) do
        if i > 10 then break end
        if type(r) == "table" then
          trs[#trs + 1] = { esc(r.mac or "?"), esc(r.ssid or ""), dotsev(r.severity, fpct(r.pct)), esc(fint(r.retries)), esc(fint(r.frames)) }
        end
      end
      add(section("Retries per access point", nil, table_html({ { "BSSID", false, true }, { "SSID" }, { "Retry %", true }, { "Retries", true }, { "Frames", true } }, trs)))
    end

    -- signal / rate
    add('<h2>Signal and data rate</h2>')
    local sr = tbl(report.signal_rate)
    local srl = tbl(sr.per_client)
    if sr.available == false or #srl == 0 then
      add(section("Signal and rate per client", nil, nodata(sr.available == false and "No data (no signal field in this capture)" or "Nothing seen")))
    else
      local trs = {}
      for _, r in ipairs(srl) do
        if type(r) == "table" then
          local sg = num(r.signal_median)
          local sig = sg and dotsev(sg >= -67 and "OK" or (sg >= -75 and "Watch" or "Problem"), ffix(sg, 0)) or "-"
          local rng = (num(r.signal_min) and num(r.signal_max)) and (ffix(r.signal_min, 0) .. " to " .. ffix(r.signal_max, 0)) or "-"
          local mcs = (num(r.mcs_min) and num(r.mcs_max)) and ((r.mcs_min == r.mcs_max) and fint(r.mcs_min) or (fint(r.mcs_min) .. "-" .. fint(r.mcs_max))) or "-"
          trs[#trs + 1] = { esc(r.client or "?"), sig, esc(rng), esc(num(r.rate_median) and ffix(r.rate_median, 0) or "-"),
            esc(num(r.rate_min) and num(r.rate_max) and (ffix(r.rate_min, 0) .. "-" .. ffix(r.rate_max, 0)) or "-"),
            esc(mcs), esc(r.phy or "-"), esc(num(r.nss_max) and fint(r.nss_max) or "-") }
        end
      end
      add(section("Signal and rate per client", "Weakest first. Signal in dBm, rates in Mbps.",
        table_html({ { "Client", false, true }, { "Median dBm", true }, { "Range dBm", true }, { "Median Mbps", true }, { "Rate range", true }, { "MCS", true }, { "PHY" }, { "NSS", true } }, trs)))
    end

    local ROAM_KIND = {
      ["reassoc+eapol"] = "Reassociation, timed to key handshake",
      ["reassoc_ft"] = "802.11r FT, timed to reassociation response",
      ["assoc+eapol"] = "Fresh association, timed to key handshake",
      ["reconnect"] = "Reconnected to same AP",
      ["reconnect_same_ap"] = "Reconnected to same AP",
      ["abandoned_reassoc"] = "Reassociation not completed, client associated elsewhere",
    }
    local function roam_kind(k) return ROAM_KIND[k] or k or "" end
    local function capf(s) s = tostring(s or ""); return s:sub(1, 1):upper() .. s:sub(2) end
    local function fchips(section_name)
      local o = {}
      for _, f in ipairs(tbl(report.findings)) do
        if type(f) == "table" and f.section == section_name and f.filter and tostring(f.severity or ""):lower() ~= "ok" then
          local sv = tostring(f.severity or ""):lower()
          o[#o + 1] = '<div class="sub" style="margin-top:10px">' .. esc(capf(sv)) .. ': ' .. esc(f.title or "") .. '</div>' .. chip(f.filter)
        end
      end
      return table.concat(o)
    end
    local function sevcell(sv, text)
      local s = sev(capf(tostring(sv or "ok"):lower()))
      return '<span class="pill" style="background:' .. s.color .. '"></span>' .. esc(text or capf(tostring(sv or "")))
    end

    -- roaming
    add('<h2>Roaming</h2>')
    local ro = tbl(report.roaming)
    local rstats = string.format('%s associations · %s reassociations · %s deauths · %s disassociations',
      fint(ro.associations or 0), fint(ro.reassociations or 0), fint(ro.deauths or 0), fint(ro.disassocs or 0))
    local roams, inc, failed = tbl(ro.roams), tbl(ro.incomplete), tbl(ro.failed)
    local body
    if #roams == 0 and #inc == 0 and #failed == 0 then
      body = nodata("Nothing seen: no timed roams in this capture")
    else
      local trs = {}
      for i, r in ipairs(roams) do
        if i > 20 then break end
        if type(r) == "table" then
          trs[#trs + 1] = { esc(r.client or "?"), esc(r.to_bssid or "-"), dotsev(r.severity, ffix(r.ms, 0) .. " ms"), esc(roam_kind(r.kind)) .. ((r.method == "eap") and "; EAP seen" or "") .. (r.method_text and ('<div class="sub">Method: ' .. esc(r.method_text) .. '</div>') or ""), esc(fint(r.frame)) }
        end
      end
      body = (#trs > 0) and table_html({ { "Client", false, true }, { "To BSSID", false, true }, { "Roam time", true }, { "Type" }, { "Frame", true } }, trs) or nodata("Nothing seen: no timed roams")
      if #inc > 0 then
        local t2 = {}
        for i, r in ipairs(inc) do if i > 10 then break end
          if type(r) == "table" then t2[#t2 + 1] = { esc(r.client or "?"), esc(r.to_bssid or "-"), esc(roam_kind(r.kind)), esc(fint(r.frame)) } end end
        body = body .. '<div class="sub" style="margin-top:14px">Requests with no completion seen</div>' ..
          table_html({ { "Client", false, true }, { "To BSSID", false, true }, { "Type" }, { "Frame", true } }, t2)
      end
      if #failed > 0 then
        local t3 = {}
        for i, r in ipairs(failed) do if i > 10 then break end
          if type(r) == "table" then t3[#t3 + 1] = { esc(r.client or "?"), esc(r.bssid or "-"), esc(r.kind or ""), esc((r.status or "") .. (r.status_text and (": " .. r.status_text) or "")), esc(fint(r.frame)) } end end
        body = body .. '<div class="sub" style="margin-top:14px">Failed associations</div>' ..
          table_html({ { "Client", false, true }, { "BSSID", false, true }, { "Type" }, { "Status" }, { "Frame", true } }, t3)
      end
    end
      local rec = tbl(ro.reconnects)
      if #rec > 0 then
        local t4 = {}
        for i, r in ipairs(rec) do if i > 10 then break end
          if type(r) == "table" then t4[#t4 + 1] = { esc(r.client or "?"), esc(r.bssid or "-"), esc(num(r.ms) and (ffix(r.ms, 0) .. " ms") or "-"), esc("Reconnected to same AP"), esc(fint(r.frame)) } end end
        body = (body == nodata("Nothing seen: no timed roams in this capture")) and "" or body
        body = body .. '<div class="sub" style="margin-top:14px">Reconnected to the same AP (not counted as roams)</div>' ..
          table_html({ { "Client", false, true }, { "BSSID", false, true }, { "Time", true }, { "Type" }, { "Frame", true } }, t4)
      end
    add(section("Roams, slowest first", rstats, body))

    local dr = tbl(ro.deauth_reasons)
    local drb
    if #dr == 0 then drb = nodata("Nothing seen") else
      local trs = {}
      for i, r in ipairs(dr) do if i > 12 then break end
        if type(r) == "table" then trs[#trs + 1] = { esc(r.code), esc(r.text or ""), esc(fint(r.count)) } end end
      drb = table_html({ { "Code", true }, { "Reason" }, { "Count", true } }, trs)
    end
    local sec = tbl(report.security)
    local secb
    if #sec == 0 then secb = nodata("Nothing seen") else
      local trs = {}
      for i, r in ipairs(sec) do if i > 20 then break end
        if type(r) == "table" then trs[#trs + 1] = { esc(r.ssid or "<hidden>"), esc(table.concat(tbl(r.kinds), ", ")) } end end
      secb = table_html({ { "SSID" }, { "Security" } }, trs)
    end
      local bu = tbl(ro.deauth_bursts)
      if #bu > 0 then
        local tb = {}
        for _, x in ipairs(bu) do
          tb[#tb + 1] = { esc(x.sender or "?"), esc(x.broadcast and "Everyone (broadcast)" or (x.receiver or "?")), esc(fint(x.frames)), esc(fint(x.peak_per_second)), sevcell(x.severity, capf(x.severity)), esc(fint(x.first_frame)) } end
        drb = drb .. '<div class="sub" style="margin-top:14px">Bursts: 10 or more from one sender to one receiver within 1 second</div>' ..
          table_html({ { "Sender", false, true }, { "Receiver", false, true }, { "Frames", true }, { "Peak per second", true }, { "Severity" }, { "First frame", true } }, tb)
      end
    add('<div class="two">' .. section("Deauthentication reasons", nil, drb) .. section("Security per SSID", nil, secb) .. '</div>')

    -- CSA / channels
    add('<h2>Channel changes</h2>')
    local csa = tbl(report.csa)
    local ev, mc = tbl(csa.events), tbl(csa.multi_channel_bssids)
    local cb
    if #ev == 0 and #mc == 0 then cb = nodata("Nothing seen: no channel switch announcements") else
      cb = ""
      if #ev > 0 then
        local trs = {}
        for i, r in ipairs(ev) do if i > 20 then break end
          if type(r) == "table" then trs[#trs + 1] = { esc(r.kind or "CSA"), esc(r.bssid or "?"), esc(r.new_channel or "-"), esc(ffix(r.time_s, 2)), esc(fint(r.frame)) } end end
        cb = table_html({ { "Event" }, { "BSSID", false, true }, { "New channel", true }, { "Time (s)", true }, { "Frame", true } }, trs)
      end
      if #mc > 0 then
        local trs = {}
        for i, r in ipairs(mc) do if i > 12 then break end
          if type(r) == "table" then
            local cl = {}
            for _, c in ipairs(tbl(r.channels)) do cl[#cl + 1] = tostring(c) end
            trs[#trs + 1] = { esc(r.bssid or "?"), esc(table.concat(cl, ", ")) }
          end end
        cb = cb .. '<div class="sub" style="margin-top:14px">BSSIDs seen on more than one channel</div>' ..
          table_html({ { "BSSID", false, true }, { "Channels" } }, trs)
      end
    end
    add(section("Channel switch announcements (CSA)", nil, cb))
    -- v0.3 sections

    add('<h2>Joining the network</h2>')
    local jn = tbl(report.joining)
    local hs, refused, unans = tbl(jn.handshakes), tbl(jn.refused), tbl(jn.unanswered)
    local jb
    if #hs == 0 and #refused == 0 and #unans == 0 then
      jb = nodata("Nothing seen: no key handshakes, refused joins or unanswered requests")
    else
      jb = ""
      if #hs > 0 then
        local trs = {}
        for i, r in ipairs(hs) do if i > 20 then break end
          trs[#trs + 1] = { esc(r.client or "?"), esc(r.bssid or "?"), esc(fint(r.m1)), esc(fint(r.m2)), esc(fint(r.m3)), esc(fint(r.m4)),
                           sevcell(r.severity, r.result) , esc(fint(r.frame)) } end
        jb = jb .. table_html({ { "Client", false, true }, { "BSSID", false, true }, { "M1", true }, { "M2", true }, { "M3", true }, { "M4", true }, { "Result" }, { "Frame", true } }, trs)
      end
      if #refused > 0 then
        local trs = {}
        for _, r in ipairs(refused) do
          trs[#trs + 1] = { esc(r.client or "?"), esc(r.bssid or "?"), esc(r.kind or "Join"), esc(tostring(r.status or "") .. (r.status_text and (": " .. r.status_text) or "")), sevcell(r.severity, capf(r.severity)), esc(fint(r.frame)) } end
        jb = jb .. '<div class="sub" style="margin-top:14px">Refused joins</div>' ..
          table_html({ { "Client", false, true }, { "BSSID", false, true }, { "Type" }, { "Status" }, { "Severity" }, { "Frame", true } }, trs)
      end
      if #unans > 0 then
        local trs = {}
        for _, r in ipairs(unans) do
          trs[#trs + 1] = { esc(r.client or "?"), esc(r.ap or "?"), esc(r.kind or "Join request"), esc(fint(r.frame)) } end
        jb = jb .. '<div class="sub" style="margin-top:14px">Requests with no answer seen (within 100 ms)</div>' ..
          table_html({ { "Client", false, true }, { "AP", false, true }, { "Request" }, { "Frame", true } }, trs)
      end
    end
    add(section("Key handshakes and joins", "EAPOL 4-way handshake messages M1 to M4 per client and BSSID. A sniffer can miss frames, so 'not seen' does not always mean 'failed'.", jb .. fchips("joining")))

    add('<h2>Channel load and legacy settings</h2>')
    local cl = tbl(report.channel_load)
    local bl = tbl(cl.bss_load)
    local clb = ""
    if num(cl.channel_busy_pct) then
      clb = clb .. '<div class="sub">Channel busy, from captured frames over capture time: <b>' .. esc(fpct(cl.channel_busy_pct)) .. '</b></div>'
    end
    if #bl == 0 then
      clb = clb .. nodata("BSS Load not advertised by any AP seen")
    else
      local trs = {}
      for _, r in ipairs(bl) do
        trs[#trs + 1] = { esc(r.bssid or "?"), esc(r.ssid or ""), esc(fpct(r.average_pct, 0)), esc(fpct(r.max_pct, 0)), esc(r.max_stations and fint(r.max_stations) or "-"), sevcell(r.severity, capf(r.severity)) } end
      clb = clb .. table_html({ { "BSSID", false, true }, { "SSID" }, { "Average busy", true }, { "Worst", true }, { "Max stations", true }, { "Severity" } }, trs)
    end
    local lr = tbl(report.legacy_rates)
    local lrb
    if #lr == 0 then lrb = nodata("No beacons or probe responses, so rates and protection are unknown") else
      local trs = {}
      for _, r in ipairs(lr) do
        local lb = tbl(r.legacy_b_basic_rates)
        local prot = {}
        if r.erp_protection then prot[#prot + 1] = "ERP protection on" end
        if num(r.ht_protection) == 3 then prot[#prot + 1] = "HT protection mode 3 (non-HT mixed)" end
        trs[#trs + 1] = { esc(r.bssid or "?"), esc(r.ssid or ""), esc(r.band or "-"),
          esc(num(r.lowest_basic_mbps) and (ffix(r.lowest_basic_mbps, (r.lowest_basic_mbps % 1 == 0) and 0 or 1) .. " Mbps") or "-"),
          esc(#lb > 0 and (table.concat(lb, ", ") .. " Mbps") or "none"), esc(#prot > 0 and table.concat(prot, "; ") or "off") } end
      lrb = table_html({ { "BSSID", false, true }, { "SSID" }, { "Band" }, { "Lowest basic rate", true }, { "802.11b basic rates" }, { "Protection" } }, trs)
    end
    add(section("Channel load", "BSS Load advertised in beacons. Watch from 40%, Problem from 80%.", clb .. fchips("channel_load")))
    add(section("Legacy rates and protection", "From beacons and probe responses.", lrb .. fchips("legacy_rates")))

    local caps = tbl(report.capabilities)
    local cpb
    if #caps == 0 then cpb = nodata("No beacons or probe responses, so capabilities are unknown") else
      local trs = {}
      local function onoff(v) return v and "on" or "off" end
      for _, r in ipairs(caps) do
        trs[#trs + 1] = { esc(r.ssid or "<hidden>"), esc(fint(#tbl(r.bssids))), esc(onoff(r.dot11k_neighbor_report)), esc(onoff(r.dot11v_bss_transition)),
          esc(onoff(r.dot11r_ft)), esc(r.pmf or "-") } end
      cpb = table_html({ { "SSID" }, { "APs", true }, { "802.11k" }, { "802.11v" }, { "802.11r" }, { "PMF" } }, trs)
    end
    add(section("Roaming and security capabilities", "Information only, per SSID, from beacons and probe responses.", cpb .. fchips("capabilities")))
  end
  add('<footer><div class="fbrand">' .. WORDMARK .. '</div><div><b>HashtagWiFi Check, a free tool by Dan Jones</b> &middot; <a href="https://hashtagwifi.com">hashtagwifi.com</a> &middot; <a href="https://github.com/danjns-web/hashtagwifi-wireshark">GitHub</a></div>')
  add('<div style="margin-top:6px">Limits: this is a quick screening of one capture, not a full site survey. Results depend on where and when the capture was taken, ' ..
      'and a single monitor-mode adapter can miss frames on other channels. Treat findings as pointers and check the frames behind them.</div></footer>')
  if type(report.json_text) == "string" then
    -- The serialiser already escapes "</" as "<\/", so the block cannot close the script element early.
    add('<script type="application/json" id="htw-json">' .. report.json_text .. '</script>')
  end
  add('</div><script>' .. JS .. '</script></body></html>')
  return table.concat(parts)
end

function htw_render_html(report)
  local ok, res = pcall(render, report)
  if ok and type(res) == "string" then return res end
  return '<!DOCTYPE html><html><head><meta charset="utf-8"><title>HashtagWiFi Check</title></head><body style="font-family:sans-serif;padding:30px"><h1>HashtagWiFi Check</h1><p>The visual report could not be built: ' ..
    esc(res) .. '</p></body></html>'
end
