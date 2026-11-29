# CoconutTAK

<p align="center"><img src="../docs/logo.png" width="260" alt="CoconutTAK: an evil coconut with red eyes, a scar and a jagged grin, in a tactical helmet crowned with 14 small antennas, with night vision, a headset and a palm-frond ghillie, holding a yagi antenna and a rugged tablet with an EVIL TWIN map, wearing a WiFi Coconut on its chest rig, over a pile of fallen coconuts"></p>

The Hak5 WiFi Coconut on TAK, as a facility WiFi sensor. The Coconut is 14 receive-only 2.4 GHz radios on one USB cable, one radio on each channel, with no computer of its own. CoconutTAK runs on the computer it is plugged into (Linux or Raspberry Pi, Windows, macOS), hears every channel at once and reports what it hears to your TAK Server.

Listen only: CoconutTAK and the Coconut never transmit. Use it only where you are authorized to monitor the airwaves. Community software, not supported by Hak5.

## What it does

| Feature | How |
|---|---|
| Hears all 14 channels | **Direct**: starts Hak5's own `wifi_coconut` tool (its userspace driver) and reads the frames it captures. **Kismet**: reads the live packet stream of a Kismet server that already uses the Coconut (`/pcap/all_packets.pcapng`). `SOURCE` auto picks direct when the tool is found, else Kismet. |
| Sensor on TAK | A marker (sensor `a-f-G-E-S` by default, or facility, team member in a team color, or custom) every `SA_INTERVAL` seconds, with the Coconut, channels, access points, devices and location in its remarks. |
| Evil twin | Tick **Mine** next to your network names. Any other radio broadcasting one of them is **CRITICAL Evil twin**, marked WEAKER when its security is lower than yours (an open copy of a WPA2 network). Your own access points are the ones heard with your names while learning, or `OWN_BSSIDS`. |
| Deauth attack | `DEAUTH_FLOOD` deauthentication or disassociation frames for one network in 10 seconds is **Deauth attack**, critical on your own or known networks. Says who was targeted (everyone or how many devices) and the reason code. |
| New access points and devices | A new site is learned for `BASELINE_LEARN` seconds. After that a new access point raises **New access point** and a new WiFi device **New WiFi device**, with the network it joined and the names it looks for. Phones with random MACs never count as new. `MIN_SIGNAL` keeps far-away ones quiet. |
| Watched devices | Tick **Watch** on an access point or device (a guard's radio, a camera, a phone you look out for) to get **Watched device here** with a map marker when it shows up, and **Watched device gone** after `MISSING_AFTER` seconds. |
| Drones | Drone Remote ID broadcast over WiFi (beacon and NAN) goes on the TAK map at the drone's own position, with its operator's position when it sends one. **Drone Remote ID** alert once an hour per drone. Never masked. |
| Channels | **Channel suddenly busy** (`CHANNEL_BUSY` times its normal rate), **Interference** (`CHANNEL_BAD_PCT` damaged frames), and **Channel went quiet** when a normally busy channel hears nothing while the others still do (a radio stopped, or jamming). |
| Coconut unplugged | **WiFi Coconut stopped listening** and **listening again**. Plug it back in and CoconutTAK picks it up by itself: it checks for the Coconut every 2 seconds, gives a replugged one 5 seconds to bring up all its radios, then starts the tool fresh. It also restarts the tool if no frames come in for 45 seconds. |
| Alerts | A chat line like `[COCO-14] CRITICAL Evil twin: HQ-WiFi from an unknown radio - ...`, the console window and the web console, plus a map marker for the types in `MARKER_KINDS` (watched devices by default). Per-type on/off, levels, quiet hours, one callsign instead of everyone. Queued while TAK is down. |
| Packet captures | Everything heard on all 14 channels as a `.pcap` file (802.11 with radiotap) for Wireshark, from the web console, the `capture` chat command, or a critical alert (`CAPTURE_ON_CRITICAL`). |
| Privacy | `ID_SSID` and `ID_MAC` show / partial / hide for network names and MAC addresses sent to TAK. Local files keep the full ones. |
| GeoChat | Send and receive in the web console. Others can direct-message CoconutTAK: `status`, `where`, `alerts`, `channels`, `capture`, `help`. |
| WiFi survey | Access points, devices, channels and alerts as a TAK data package with a survey marker. |
| Location | This computer's GPS first: Windows location (a laptop's built-in GPS feeds it), gpsd, or a serial NMEA GPS. Then your ATAK (`MY_ATAK`), a saved site, manual, or the public IP. |
| Web console | `http://<computer>:8484` on every interface, password protected: Status, Map, Chat, Alerts, Radios (all 14 channels, captures, drones), WiFi (access points, devices, your networks, baseline), Settings, Setup. Fits a phone screen: see [With a phone](#with-a-phone). |

## Screenshots

Web console, with demo data.

| Status | Alerts |
|---|---|
| <img src="../docs/web-status.jpg" width="420" alt="Status tab: the WiFi Coconut listening, TAK connected, the WiFi heard here and the marker remarks (demo data)"> | <img src="../docs/web-alerts.jpg" width="420" alt="Alerts tab: alert settings and an evil twin, a deauth attack, a drone, a new access point and a watched device (demo data)"> |
| **Radios** | **WiFi** |
| <img src="../docs/web-radios.jpg" width="420" alt="Radios tab: frames a minute on all 14 channels, a packet capture and a drone heard by Remote ID (demo data)"> | <img src="../docs/web-wifi.jpg" width="420" alt="WiFi tab: access points with an evil twin of HQ-WiFi, your networks and the devices heard (demo data)"> |
| **Chat** | **Setup** |
| <img src="../docs/web-chat.jpg" width="420" alt="Chat tab: the same alerts as GeoChat lines (demo data)"> | <img src="../docs/web-setup.jpg" width="420" alt="Setup tab: TAK connection, location, web console and marker type (demo data)"> |

## Setup

1. Install Python 3.8 or newer.
2. Unzip `CoconutTAK-v1.0.0.zip` anywhere.
3. Get Hak5's `wifi_coconut` tool and put it in the `CoconutTAK` folder (or set `COCONUT_TOOL` to where it is):
   - Windows: the win64 tools from [downloads.hak5.org/coconut](https://downloads.hak5.org/coconut). Copy `wifi_coconut.exe` and the files next to it into the `CoconutTAK` folder. Then give the Coconut the WinUSB driver once with [Zadig](https://zadig.akeo.ie): plug in the Coconut, Options > List All Devices, pick an "802.11n WLAN" radio with USB ID `148F 5370`, Replace Driver. One radio does all 14. Zadig changes every Wi-Fi adapter with that chip, so check your laptop's own Wi-Fi is not one.
   - Linux / Raspberry Pi: Kali has it as a package (`sudo apt install hak5-wifi-coconut`). Elsewhere build [hak5-wifi-coconut](https://github.com/hak5/hak5-wifi-coconut) with cmake (needs `libusb-1.0-0-dev`).
   - macOS: build hak5-wifi-coconut, or use a Kismet server.
   - Kismet instead: `SOURCE` kismet, `KISMET_URL`, and `KISMET_USER` / `KISMET_PASSWORD` or `KISMET_APIKEY`.
4. Plug the Coconut's data port into this computer (add power on its second port if the computer's port is weak).
5. Start it:
   - Windows: double-click `CoconutTAK.cmd`.
   - Linux / Raspberry Pi / macOS: `./coconuttak.sh` (it uses sudo; the Coconut needs root for USB).
6. The window shows the web console's first password (also in `data/web-password.txt`). Open `http://localhost:8484`, sign in and change it in Setup.
7. Setup > TAK Server connection: a connection package (.zip), the client certificate and truststore with their passwords, or enrollment with your TAK username. No openssl needed.
8. WiFi tab: tick **Mine** next to your own network names. Leave CoconutTAK listening for `BASELINE_LEARN` (10 minutes) so it learns what belongs here.
9. Stop with Ctrl+C.

## With a phone

Open the web console in the phone's browser, on Android or iPhone, while CoconutTAK runs on the laptop or Pi with the Coconut.

1. Run CoconutTAK as in [Setup](#setup).
2. Put the phone on the same network as the computer (or the computer on the phone's hotspot).
3. Open `http://<computer name or IP>:8484` in the phone's browser and sign in. The console fits a phone screen, and wide tables scroll sideways.
4. ATAK or iTAK on the phone shows the CoconutTAK marker, the alert markers and the alert chat lines through your TAK Server.

Windows asks once to allow Python through the firewall: allow it, or the phone cannot reach port 8484. If the computer's network is set to Public, Windows may still block it: set the network to Private in Settings > Network & internet.

## Command line

```
coconuttak.py            run CoconutTAK
coconuttak.py --list     find the wifi_coconut tool and list the Coconuts plugged in
coconuttak.py --version
```

## Demo mode

Show CoconutTAK without a Coconut, for training or a demo: it plays a capture file over and over as if the Coconut heard it. Use a `.pcap` or `.pcapng` of 802.11 frames with radiotap, such as a capture CoconutTAK saved in `data/loot/captures/`. The Status tab shows the source as "test file". Everything else works as usual, including alerts to your TAK Server, so point it at a test server or tell your team.

Windows (Command Prompt in the `CoconutTAK` folder):

```
set CT_TEST_PCAP=C:\path\to\capture.pcap
py -3 coconuttak.py
```

Linux / Raspberry Pi / macOS (no sudo needed without a Coconut):

```
CT_TEST_PCAP=/path/to/capture.pcap python3 coconuttak.py
```

Add `CT_TEST_SPEED=10` the same way to play it 10 times faster.

## Files

Everything CoconutTAK saves is in `data/` next to it, so updating CoconutTAK never touches it.

| File | What |
|---|---|
| `data/coconuttak.cfg` | every setting, `KEY: value` (change them in the web console's Settings tab) |
| `data/web-password.txt` | the web console's first password (delete it once you have changed the password) |
| `data/certs/` | TAK certificates and connection packages (never share) |
| `data/baselines/` | known access points and devices, one file per site |
| `data/devices.json` | labels and watched devices |
| `data/sites.txt` | saved sites: `name\|lat\|lon` |
| `data/loot/` | WiFi survey packages and packet captures |
| `data/logs/coconuttak.log` | the log (also in the web console) |
| `data/state.json` | recent alerts, chat and the last position, kept across restarts |
| `data/queue.jsonl` | messages waiting while the TAK Server is unreachable |
| `data/run/` | Windows: the Coconut's capture stream when `COCONUT_STREAM` is `file` |

## Settings

All of these are in the web console's Settings tab.

**TAK Server**

| Setting | Default | What it does |
|---|---|---|
| `TAK_HOST` | `takserver.example.com` | TAK Server name or IP |
| `TAK_PROTO` | `tls` | tls (8089, client cert) / tcp (8087/8088) / udp (send only) |
| `TAK_PORT` | `8089` | TAK Server port |
| `TAK_VERIFY_HOST` | `0` | 1 = check the server name against its certificate |
| `CLIENT_PASSWORD` | `atakatak` | client certificate (.p12) password - TAK default atakatak |
| `CA_PASSWORD` | `atakatak` | truststore / CA (.p12) password - can differ from the client one |
| `API_PORT` | `8443` | TAK Server API port (data packages) |
| `ENROLL_PORT` | `8446` | TAK Server enrollment port |
| `CERT_WARN_DAYS` | `30` | warn this many days before the client certificate expires |

**Identity**

| Setting | Default | What it does |
|---|---|---|
| `CALLSIGN` | `COCO-14` | name on the TAK map |
| `UID` | (blank) | blank = made once from this computer |
| `TEAM` | `Cyan` | team color |
| `ROLE` | `Team Member` | team role |
| `COT_TYPE` | `a-f-G-E-S` | a-f-G-E-S sensor / a-f-G-I facility / a-f-G-U-C team member (team color) / custom |
| `SA_INTERVAL` | `60` | seconds between position/status reports |

**Location**

| Setting | Default | What it does |
|---|---|---|
| `LOC_MODE` | `auto` | primary source: auto / gps / atak / site / manual / ip (then the rest, in that order) |
| `GPS_SOURCE` | `auto` | auto / windows (Windows location) / android (rooted phone) / gpsd / serial / off |
| `GPS_DEVICE` | `auto` | serial GPS: auto / COM3 / /dev/ttyACM0 / /dev/cu.usbmodem1101 |
| `GPS_BAUD` | `9600` | serial GPS speed |
| `GPS_MAX_AGE` | `30` | seconds a GPS fix stays usable |
| `MY_ATAK` | (blank) | your ATAK callsign, for "anchor to my ATAK" |
| `ANCHOR_MAX_AGE` | `1800` | seconds your ATAK position stays usable |
| `SITE` | (blank) | saved site name used for the location |
| `MANUAL_LAT` | (blank) | manual latitude |
| `MANUAL_LON` | (blank) | manual longitude |
| `IPGEO` | `1` | 1 = rough location from the public IP as a last resort |
| `IPGEO_URL` | `https://ipinfo.io/json` | IP location service |

**WiFi Coconut**

| Setting | Default | What it does |
|---|---|---|
| `SOURCE` | `auto` | auto / direct (Hak5's wifi_coconut tool) / kismet (a Kismet server that uses the Coconut) |
| `COCONUT_TOOL` | `auto` | path of wifi_coconut / wifi_coconut.exe; auto = next to CoconutTAK, then the PATH |
| `COCONUT_DEVICE` | (blank) | blank = the first Coconut, or its number when several are plugged in |
| `COCONUT_PARTIAL` | `0` | 1 = start even when not all 14 radios were found |
| `COCONUT_LEDS` | `on` | on / invert (light only on traffic) / off (dark) |
| `COCONUT_STREAM` | `auto` | how frames come from the tool: auto (Windows pipe, else stdout) / stdout / pipe / file |
| `KISMET_URL` | `http://localhost:2501` | Kismet server for SOURCE kismet |
| `KISMET_USER` | (blank) | Kismet login |
| `KISMET_PASSWORD` | (blank) | Kismet password (never shown) |
| `KISMET_APIKEY` | (blank) | instead of user + password |

**WiFi watch**

| Setting | Default | What it does |
|---|---|---|
| `OWN_SSIDS` | (blank) | comma list of your network names: anyone else broadcasting them is an evil twin |
| `OWN_BSSIDS` | (blank) | comma list of your access points; blank = the ones heard with your names while learning |
| `AUTO_BASELINE` | `1` | 1 = everything heard in the first BASELINE_LEARN seconds at a site is its baseline |
| `BASELINE_LEARN` | `600` | seconds a new site is learned before new access point / device alerts start |
| `NEW_AP` | `1` | new access point after learning |
| `NEW_CLIENT` | `1` | new WiFi device after learning (random MACs of phones are never "new") |
| `CLIENT_MIN_FRAMES` | `3` | frames before a new device counts |
| `MIN_SIGNAL` | `-85` | dBm: weaker (farther) new access points and devices raise no alert |
| `DEAUTH_FLOOD` | `30` | deauth / disassociation frames for one network in 10 seconds = an attack |
| `WATCH_REMOTEID` | `1` | drone Remote ID (WiFi beacon and NAN) on the map |
| `CHANNEL_WATCH` | `1` | channel suddenly busy, damaged frames (interference), a busy channel going quiet |
| `CHANNEL_BUSY` | `5` | times the normal frame rate that counts as "suddenly busy" |
| `CHANNEL_BAD_PCT` | `60` | percent damaged frames in a minute that counts as interference |
| `CHANNEL_QUIET` | `300` | seconds a normally busy channel may be silent |
| `MISSING_AFTER` | `1800` | seconds a watched device can be silent before "gone" |
| `UPLINK_WATCH` | `1` | TAK link lost for longer than UPLINK_GRACE |
| `UPLINK_GRACE` | `120` | seconds the TAK link can be down before the alert |

**Packet captures (.pcap files in data/loot/captures, open them in Wireshark)**

| Setting | Default | What it does |
|---|---|---|
| `CAPTURE_SECONDS` | `60` | length of a capture from the web console, chat or an alert |
| `CAPTURE_PREROLL` | `10` | seconds heard just before the capture started that are included |
| `CAPTURE_MAX_MB` | `100` | one capture stops at this size |
| `CAPTURE_KEEP_MB` | `500` | the oldest captures are deleted to keep the folder under this size |
| `CAPTURE_ON_CRITICAL` | `0` | 1 = start a capture when a critical alert is raised |

**Alerts**

| Setting | Default | What it does |
|---|---|---|
| `ALERTS_ON` | `evil_twin,deauth,new_ap,new_client,watch,drone,channel,coconut,uplink,cert` | alert types that are raised |
| `ALERT_MARKER` | `1` | 1 = alert markers on the map for the types in MARKER_KINDS |
| `MARKER_KINDS` | `watch,test` | alert types that get a map marker (drones always get their own); e.g. add evil_twin,deauth |
| `MARKER_MIN_LEVEL` | `warning` | info / warning / critical - lowest level that gets a map marker |
| `ALERT_CHAT` | `1` | alert line to All Chat Rooms |
| `CHAT_MIN_LEVEL` | `info` | lowest level that goes to chat |
| `QUIET_HOURS` | (blank) | e.g. 22-06: no chat lines then (still logged + marked) |
| `QUIET_CRITICAL` | `1` | 1 = critical alerts still go out in quiet hours |
| `ALERT_TO` | (blank) | blank = everyone, or a callsign for a direct chat instead |
| `ALERT_STALE_HOURS` | `12` | hours an alert marker stays on the map |

**Privacy**

| Setting | Default | What it does |
|---|---|---|
| `ID_SSID` | `show` | network names in TAK chat, markers and survey: show / partial / hide |
| `ID_MAC` | `show` | MAC addresses in TAK chat, markers and survey: show / partial / hide |

**Map**

| Setting | Default | What it does |
|---|---|---|
| `MAP_SOURCE` | `usgs_topo` | usgs_topo / usgs_imagery / usgs_hybrid / osm (osm: live only, never bulk-saved) |
| `TILE_CACHE_MB` | `500` | map tile cache limit |
| `TILE_MAX_DOWNLOAD` | `20000` | most tiles one "Save this area" may fetch |

**Console**

| Setting | Default | What it does |
|---|---|---|
| `CHAT_COMMANDS` | `1` | answer "status", "where", "alerts", "channels", "capture", "help" sent to this callsign |
| `CHAT_COMMANDS_FROM` | (blank) | blank = anyone on the server, or a comma list of callsigns |
| `WEB` | `1` | 1 = web console on |
| `WEB_PORT` | `8484` | web console port |
| `WEB_BIND` | `0.0.0.0` | every interface, so it is reachable by hostname or IP |
| `WEB_TLS` | `0` | 1 = https for the web console (needs openssl once to make its certificate) |
| `WEB_PASS_HASH` | (blank) | web console password (set in Setup; never shown) |

## Good to know

- One baseline per site: set `SITE` (Setup > Location) when you move the Coconut to another building, and it learns that place separately.
- Channels 12 and 13 are quiet in the US and channel 14 is quiet almost everywhere. "Channel went quiet" only fires for channels that were busy before.
- Phones change their MAC addresses (random MACs), so they are listed for 5 minutes and never raise "New WiFi device". Laptops, cameras, printers and access points keep theirs.
- `COCONUT_LEDS` off keeps the Coconut dark.
- Windows: the pcap stream comes through a named pipe (`COCONUT_STREAM` auto). `file` uses a file in `data/run/` instead. Windows Firewall asks once to allow Python for the web console. Location must be on in Settings > Privacy & security > Location for the GPS.

## Credits

The Coconut is read through Hak5's own `wifi_coconut` tool ([hak5-wifi-coconut](https://github.com/hak5/hak5-wifi-coconut), GPL), which is not included. The web map uses [Leaflet](https://leafletjs.com) (BSD-2-Clause), bundled in `static/`. USGS map tiles are from The National Map.
