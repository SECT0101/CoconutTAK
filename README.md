# CoconutTAK – TAK for the Hak5 [WiFi Coconut](https://hak5.org/products/wifi-coconut)

<p align="center"><img src="docs/logo.png" width="260" alt="CoconutTAK: an evil coconut with red eyes, a scar and a jagged grin, in a tactical helmet crowned with 14 small antennas, with night vision, a headset and a palm-frond ghillie, holding a yagi antenna and a rugged tablet with an EVIL TWIN map, wearing a WiFi Coconut on its chest rig, over a pile of fallen coconuts"></p>

[![Buy Me a Coffee](https://img.shields.io/badge/Buy_me_a_coffee-support-FFDD00?logo=buymeacoffee&logoColor=black)](https://www.buymeacoffee.com/sect0101)

Connects the **Hak5 WiFi Coconut** to the **TAK** ecosystem (ATAK, WinTAK, iTAK, WebTAK, CloudTAK) over Cursor-on-Target, as a facility WiFi sensor. The Coconut is 14 receive-only radios, one on every 2.4 GHz channel, with no computer of its own, so CoconutTAK runs on the computer it is plugged into (Linux or Raspberry Pi, Windows, macOS). It hears every channel at once and raises TAK alerts for evil twins of your networks, deauth attacks, new access points and devices, watched devices, drones and jammed channels.

**CoconutTAK is written in Python (standard library only) and runs on the host computer, with Hak5's `wifi_coconut` tool or a Kismet server. It is community software and is not supported or guaranteed by Hak5.** See [Legal](#legal).

Also see [PlunderTAK](https://github.com/SECT0101/PlunderTAK) for the Plunder Bug, [BunnyTAK](https://github.com/SECT0101/BunnyTAK) for the Bash Bunny, [SquirrelTAK](https://github.com/SECT0101/SquirrelTAK) for the Packet Squirrel, [TurtleTAK](https://github.com/SECT0101/TurtleTAK) for the LAN Turtle, [SharkTAKDisplay](https://github.com/SECT0101/SharkTAKDisplay) for the Shark Jack Display, [PineappleTAK](https://github.com/SECT0101/PineappleTAK-MK7) for the WiFi Pineapple and [PagerTAK](https://github.com/SECT0101/PagerTAK) for the WiFi Pineapple Pager. All projects: [tak5.org](https://tak5.org).

---

## On the TAK map

<p align="center"><img src="docs/atak-coconut.jpg" width="49%" alt="ATAK: COCO-14 with the watched-device alert marker, a Remote ID drone and its operator, and the alerts in GeoChat (demo data)"> <img src="docs/wintak-coconut.jpg" width="49%" alt="WinTAK: the same markers and the alerts in chat (demo data)"></p>

ATAK (left) and WinTAK (right): the new access point, evil twin, deauth attack, drone and watched device alerts in GeoChat, with the watched device, the drone and its operator on the map. Real ATAK and WinTAK with demo data.

## Web console

<p align="center"><img src="docs/web-radios.jpg" width="49%" alt="CoconutTAK web console Radios tab: frames a minute on all 14 channels, a packet capture and a drone heard by Remote ID (demo data)"> <img src="docs/web-wifi.jpg" width="49%" alt="CoconutTAK web console WiFi tab: access points with an evil twin of HQ-WiFi, your networks and the devices heard (demo data)"></p>

## Programs

| Program | Device | Version | Description |
|---|---|---|---|
| [CoconutTAK](CoconutTAK/) | Hak5 WiFi Coconut on Linux / Raspberry Pi, Windows or macOS | 1.0.0 | Hears all 14 2.4 GHz channels through Hak5's `wifi_coconut` tool or a Kismet server; a sensor marker on TAK; alerts for evil twins of your networks, deauth attacks, new access points and devices, watched devices, drone Remote ID (drones on the map), busy, quiet or jammed channels and the Coconut unplugged; packet captures for Wireshark; GeoChat with chat commands; a WiFi survey data package; location from this computer's GPS first; TAK setup like ATAK (connection package, certificates with their own passwords, or enrollment) with no openssl needed; and a web console on port 8484 that also fits a phone. |

## Repository layout

```
CoconutTAK/
├── coconuttak.py      # the whole program: Coconut reader, WiFi watch, alerts, TAK link, web console
├── ctcrypto.py        # .p12 reader and enrollment keys in pure Python (no openssl)
├── index.html         # the web console
├── static/            # Leaflet for the web map
├── CoconutTAK.cmd     # Windows: starts it
├── coconuttak.sh      # Linux / Raspberry Pi / macOS: starts it with sudo
└── README.md          # setup, features, alerts, every setting, files
docs/
├── logo.png           # the CoconutTAK logo
├── atak-coconut.jpg   # ATAK on the TAK map (demo data)
├── wintak-coconut.jpg # WinTAK on the TAK map (demo data)
└── web-*.jpg          # web console screenshots: status, alerts, radios, WiFi, chat, setup (demo data)
.github/
├── FUNDING.yml        # Buy Me a Coffee (Sponsor button)
└── workflows/         # shellcheck + Python syntax on every push; CoconutTAK-vX.Y.Z.zip attached to every release
```

Your settings, certificates and baselines live in `CoconutTAK/data/`, created on the first run, so updating CoconutTAK never touches them.

## Requirements

- A Hak5 WiFi Coconut
- Python 3.8 or newer on the computer it plugs into
- Hak5's `wifi_coconut` tool ([downloads.hak5.org/coconut](https://downloads.hak5.org/coconut) for Windows, the Kali package or [hak5-wifi-coconut](https://github.com/hak5/hak5-wifi-coconut) elsewhere), or a Kismet server that uses the Coconut
- Windows: the WinUSB driver for the Coconut, installed once with [Zadig](https://zadig.akeo.ie). Linux / macOS: root (sudo) for USB
- A TAK Server, plus a client certificate for TLS (or enroll with a TAK username)
- Optional: a GPS (Windows location, gpsd or a serial NMEA GPS)

## Legal

CoconutTAK only listens and never transmits. Use it only where you are authorized to monitor the airwaves. You are responsible for complying with all applicable laws and policies. This project is not affiliated with or endorsed by Hak5 or the TAK Product Center.

## License

[GPL-3.0](LICENSE). Leaflet is bundled under BSD-2-Clause; see [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt). Hak5's `wifi_coconut` tool is not included; it is GPL software from Hak5.
