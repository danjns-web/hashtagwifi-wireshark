-- Renders the HTML report from a made-up report table (no capture needed).
-- Usage, from the repository root:  lua tools/mock_html_report.lua out.html [empty.html] [nil.html]
local here = (arg[0] or ""):match("^(.*[/\\])") or "./"
dofile(here .. "../hashtagwifi_check_html.lua")
local r = {
 version="0.2", schema=1, no_wlan=false, capture_name="example-capture.pcap",
 summary={duration_s=355.1,wlan_frames=227402,data=1125,management=11047,control=215230,bssids=4,clients=10,
  ssids={"ExampleWiFi","<script>alert(1)</script>","<hidden>"},channels={{channel=6,frames=226890},{channel=36,frames=512}},
  bands={{band="2.4 GHz",frames=226890},{band="5 GHz",frames=512}},have_radio=true,have_signal=true,have_airtime=true,protected_frames=878},
 findings={
  {severity="Problem",section="overhead",title="Beacons and probes use 64.7% of measured airtime",text="Too many low-rate beacons from many SSIDs eat airtime that clients could use.",filter="wlan.fc.type_subtype == 8"},
  {severity="Problem",section="roaming",title="512 deauthentication/disassociation frame(s)",text="Clients are being kicked off.",filter="wlan.fc.type_subtype == 10 || wlan.fc.type_subtype == 12"},
  {severity="Watch",section="roaming",title="Slow roam: 02:00:00:00:00:11 took 145 ms",text="Over 100 ms can drop voice calls.",filter='wlan.addr == 02:00:00:00:00:11 && "x"'},
  {severity="OK",section="retries",title="Overall retry rate 0.1%",text="Healthy."}},
 counts={problem=2,watch=1,ok=1},
 retries={overall={retries=272,frames=227402,pct=0.1,severity="OK"},
  per_bssid={{mac="aa:bb:cc:00:11:22",ssid="ExampleWiFi",retries=100,frames=2000,pct=5,severity="Watch"}},
  per_client={{mac="02:00:00:00:00:11",retries=30,frames=100,pct=30,severity="Problem"},{mac="aa:bb:cc:00:11:33",retries=10,frames=100,pct=10,severity="Watch"},{mac="aa:bb:cc:00:11:44",retries=1,frames=1000,pct=0.1,severity="OK"}}},
 signal_rate={available=true,per_client={{client="02:00:00:00:00:11",severity="Watch",signal_median=-78,signal_min=-85,signal_max=-70,rate_median=54,rate_min=6,rate_max=144.4,mcs_min=0,mcs_max=7,phy="HT",nss_max=2},{client="aa:bb:cc:00:11:44",severity="OK",signal_median=-50,signal_min=-55,signal_max=-45,phy="HE"}}},
 roaming={associations=0,reassociations=4,deauths=512,disassocs=0,
  roams={{client="02:00:00:00:00:11",to_bssid="aa:bb:cc:00:11:22",ms=145,frame=1234,severity="Watch",kind="reassoc+eapol"}},
  incomplete={{client="aa:bb:cc:00:11:44",to_bssid="aa:bb:cc:00:11:22",frame=99,kind="reassoc_ft"}},
  failed={{client="aa:bb:cc:00:11:44",bssid="aa:bb:cc:00:11:22",frame=5,kind="Association",status=17,status_text="AP unable to handle more stations"}},
  deauth_reasons={{code=7,count=400,text="Class 3 frame from non-associated STA"},{code=1,count=112,text="Unspecified"}}},
 airtime={available=true,total_ms=24320,duration_s=355.1,busy_pct=6.8,
  per_bssid={{mac="aa:bb:cc:00:11:22",ssid="ExampleWiFi",ms=20000,pct=82},{mac="aa:bb:cc:00:11:23",ssid='<b>x</b>',ms=4000,pct=16}},
  per_client={{mac="02:00:00:00:00:11",ms=1000,pct=4}},control_frames_note="ACK and CTS are attributed to the receiver."},
 overhead={beacons=10053,frames_pct=4.6,airtime_pct=64.7,severity="Problem"},
 csa={events={{kind="CSA",bssid="aa:bb:cc:00:11:22",new_channel=36,frame=77,time_s=12.5}},multi_channel_bssids={{bssid="aa:bb:cc:00:11:22",channels={1,6}}}},
 security={{ssid="ExampleWiFi",kinds={"PSK (WPA2-Personal)"}},{ssid="<hidden>",kinds={"Open"}}},
}
local f=io.open(arg[1],"w"); f:write(htw_render_html(r)); f:close()
local g=io.open(arg[2],"w"); g:write(htw_render_html({})); g:close()
local h=io.open(arg[3],"w"); h:write(htw_render_html(nil)); h:close()
