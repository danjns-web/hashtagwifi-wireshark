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

local LOGO_WHITE_URI = "data:image/png;base64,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"
local LOGO_DARK_URI = "data:image/png;base64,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"
local HEADER_BRAND = '<a class="brand-link" href="https://hashtagwifi.com" target="_blank" rel="noopener"><img class="logo" src="' .. LOGO_WHITE_URI .. '" alt="#WiFi" width="40" height="40"><span class="wordmark"><span class="hash">#</span>WiFi</span></a><a class="site-link" href="https://hashtagwifi.com" target="_blank" rel="noopener">HashtagWiFi</a>'
local FOOTER_BRAND = '<a class="fbrand-link" href="https://hashtagwifi.com" target="_blank" rel="noopener"><img class="flogo" src="' .. LOGO_DARK_URI .. '" alt="#WiFi" width="24" height="24"><span class="wordmark"><span class="hash">#</span>WiFi</span></a>'

local CSS = [[
*{box-sizing:border-box}
body{margin:0;background:#f8f8f8;color:#444444;font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:1100px;margin:0 auto;padding:0 24px 40px}
header{background:#272727;color:#ffffff;padding:22px 0 48px;border-top:4px solid #51c0d6;border-bottom:1px solid #1b1b1b}
header .wrap{padding-bottom:0}
.brand{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.brand-link{display:inline-flex;align-items:center;gap:10px;text-decoration:none;color:#ffffff}
.brand-link .logo{width:40px;height:40px;display:block;object-fit:contain}
.brand .wordmark{font-size:22px;font-weight:800;letter-spacing:-.02em;color:#ffffff}
.wordmark .hash{color:#51c0d6;margin-right:1px}
.site-link{font-size:13px;font-weight:600;color:#cccccc;text-decoration:none;border-left:1px solid #444444;padding-left:12px}
.site-link:hover{color:#51c0d6}
.brand .tool{font-size:12px;font-weight:700;letter-spacing:.04em;text-transform:uppercase;color:#51c0d6;background:rgba(81,192,214,.14);border:1px solid rgba(81,192,214,.38);border-radius:999px;padding:3px 11px}
h1{margin:24px 0 4px;font-size:30px;font-weight:700;letter-spacing:-.02em;color:#ffffff}
.kicker{margin-top:24px;font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#51c0d6;font-weight:700}
.kicker+h1{margin-top:6px}
.meta{display:flex;flex-wrap:wrap;gap:8px 22px;color:#cccccc;font-size:13px;margin-top:6px}
.meta b{color:#ffffff;font-weight:600}
h2{font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:#333333;margin:34px 0 12px;font-weight:700}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-top:-26px}
.sevcard{background:#ffffff;border-radius:12px;padding:16px 20px;box-shadow:0 2px 10px rgba(39,39,39,.06);border:1px solid #e9e9e9;border-top:4px solid;display:flex;align-items:baseline;gap:12px}
.sevcard .n{font-size:38px;font-weight:700;line-height:1}
.sevcard .l{font-size:12px;letter-spacing:.1em;text-transform:uppercase;font-weight:700}
.finding{background:#ffffff;border:1px solid #e9e9e9;border-radius:10px;border-left:5px solid;padding:13px 18px;margin-bottom:10px;box-shadow:0 1px 4px rgba(39,39,39,.04)}
.fh{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.badge{font-size:11px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;padding:2px 9px;border-radius:99px}
.sec{font-size:11px;color:#767676;text-transform:uppercase;letter-spacing:.08em;margin-left:auto}
.ft{font-weight:700;font-size:15px;color:#333333}
.fx{color:#444444;margin-top:3px}
.chip{display:inline-flex;align-items:center;margin-top:9px;max-width:100%;background:#f8f8f8;border:1px solid #e9e9e9;border-radius:8px;overflow:hidden}
.chip code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#333333;padding:5px 10px;overflow-wrap:anywhere}
.chip button{border:0;border-left:1px solid #e9e9e9;background:#272727;color:#ffffff;font:600 11px -apple-system,Segoe UI,Arial,sans-serif;padding:0 11px;align-self:stretch;cursor:pointer}
.chip button:hover{background:#1f8ea3;color:#ffffff}
.tiles{display:grid;grid-template-columns:repeat(6,1fr);gap:12px}
.tile{background:#ffffff;border:1px solid #e9e9e9;border-radius:10px;padding:14px 16px}
.tile .v{font-size:26px;font-weight:700;color:#1f8ea3;line-height:1.1}
.tile .k{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#767676;margin-top:4px;font-weight:700}
.tile .s{font-size:12px;color:#767676;margin-top:2px}
.panel{background:#ffffff;border:1px solid #e9e9e9;border-radius:12px;padding:18px 20px;margin-bottom:16px}
.panel h3{margin:0 0 4px;font-size:16px;font-weight:700;color:#333333}
.panel .sub{color:#767676;font-size:12.5px;margin-bottom:10px}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.two .panel{margin-bottom:0}
svg{display:block;width:100%;height:auto}
svg text{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;font-size:11px;letter-spacing:.07em;text-transform:uppercase;color:#767676;padding:7px 10px;border-bottom:2px solid #e9e9e9;font-weight:700;white-space:nowrap}
td{padding:8px 10px;border-bottom:1px solid #efefef;vertical-align:middle;color:#444444}
tr:last-child td{border-bottom:0}
th.r,td.r{text-align:right;font-variant-numeric:tabular-nums}
td.mono,.mono{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;white-space:nowrap}
.pill{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}
.none{color:#767676;font-style:italic;padding:6px 0}
.legend{display:flex;gap:16px;font-size:12px;color:#767676;margin-top:8px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}
footer{margin-top:34px;padding-top:20px;border-top:1px solid #e9e9e9;color:#767676;font-size:12.5px}
footer a,footer b{color:#1f8ea3;font-weight:600;text-decoration:none}
footer a:hover{text-decoration:underline;color:#272727}
.fbrand{display:flex;align-items:center;gap:8px;color:#333333;font-weight:700;font-size:14px;margin-bottom:8px}
.fbrand-link{display:inline-flex;align-items:center;gap:8px;text-decoration:none;color:#333333}
.fbrand .flogo{width:24px;height:24px;display:block;object-fit:contain}
.fbrand .wordmark{font-size:16px;font-weight:800;color:#333333}
.fbrand .wordmark .hash{color:#1f8ea3}
.sm{font-size:12px;color:#767676;margin-top:8px}
@media(max-width:820px){.tiles{grid-template-columns:repeat(3,1fr)}.two{grid-template-columns:1fr}.cards{grid-template-columns:1fr}}
/* header actions */
.topbar{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}
.actions{display:flex;gap:10px;flex-wrap:wrap}
.btn{display:inline-flex;align-items:center;gap:6px;border-radius:6px;padding:8px 15px;font:600 13px -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif;cursor:pointer;border:1px solid transparent;line-height:1.3}
.btn-primary{background:#51c0d6;color:#272727;font-weight:700}
.btn-primary:hover{background:#3bb2ca}
.btn-secondary{background:transparent;color:#f0f0f0;border-color:#555555}
.btn-secondary:hover{background:#3a3a3a;border-color:#767676}
.btn:focus-visible{outline:2px solid #51c0d6;outline-offset:2px}
@page{size:A4;margin:14mm 14mm 18mm;
  @bottom-left{content:"HashtagWiFi Check, a free tool by Dan Jones  |  hashtagwifi.com";font:9pt -apple-system,"Segoe UI",Roboto,Arial,sans-serif;color:#767676}
  @bottom-right{content:"Page " counter(page) " of " counter(pages);font:9pt -apple-system,"Segoe UI",Roboto,Arial,sans-serif;color:#767676}}
@media print{
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  html,body{background:#ffffff}
  .wrap{max-width:none;padding:0}
  .actions,.chip button{display:none!important}
  header{padding:12px 16px 16px;border-bottom:1px solid #e9e9e9}
  .brand .wordmark{font-size:18px}
  h1{font-size:22px;margin-top:12px}
  .kicker{margin-top:12px}
  .cards{grid-template-columns:repeat(3,1fr)!important;gap:10px;margin-top:14px}
  .sevcard{padding:10px 14px;break-inside:avoid;page-break-inside:avoid;box-shadow:none}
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
    out[#out + 1] = string.format('<text x="0" y="%d" font-size="12" fill="#333333" font-family="ui-monospace,Menlo,Consolas,monospace">%s</text>',
      y + 16, esc(trunc(r.label, 20)) .. (r.sub and r.sub ~= "" and ('</text><text x="148" y="' .. (y + 16) .. '" font-size="11" fill="#767676">' .. esc(trunc(r.sub, 18)) ) or ""))
    out[#out + 1] = string.format('<rect x="%d" y="%d" width="%d" height="18" rx="4" fill="#efefef"/>', labelw, y + 2, barmax)
    out[#out + 1] = string.format('<rect x="%d" y="%d" width="%.1f" height="18" rx="4" fill="%s"/>', labelw, y + 2, w, r.color or "#51c0d6")
    out[#out + 1] = string.format('<text x="%d" y="%d" font-size="12" font-weight="600" fill="#333333">%s</text>',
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
  add('<header><div class="wrap"><div class="topbar"><div class="brand">' .. HEADER_BRAND .. '<span class="tool">Wi-Fi Check</span></div>' ..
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
            rs[#rs + 1] = { label = r.mac or "?", sub = r.ssid, value = r.ms, text = fpct(r.pct) .. " · " .. fint(r.ms) .. " ms", color = "#1f8ea3" }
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
  add('<footer><div class="fbrand">' .. FOOTER_BRAND .. '</div><div><b>HashtagWiFi Check, a free tool by Dan Jones</b> &middot; <a href="https://hashtagwifi.com">hashtagwifi.com</a> &middot; <a href="https://github.com/danjns-web/hashtagwifi-wireshark">GitHub</a></div>')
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
