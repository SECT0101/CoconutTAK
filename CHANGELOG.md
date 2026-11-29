# Changelog

CoconutTAK versions (the program in `CoconutTAK/`). Newest first.

## 1.0.0
- First release for the Hak5 WiFi Coconut, as a Python 3 program (standard library only) for the computer the Coconut plugs into: Linux / Raspberry Pi, Windows and macOS.
- Hears all 14 2.4 GHz channels at once, either directly through Hak5's `wifi_coconut` tool or from a Kismet server that uses the Coconut. Listen only: nothing is ever transmitted.
- Sensor on TAK: a position and status marker every 60 s, GeoChat send and receive, chat commands `status`, `where`, `alerts`, `channels`, `capture` and `help`.
- Alerts: evil twin of your own networks (marked WEAKER when its security is lower), deauth attack, new access point and new WiFi device after a learning period, watched device here / gone, drone Remote ID, channel suddenly busy, interference, channel went quiet, WiFi Coconut stopped / listening again.
- One baseline of known access points and devices per site. Random-MAC phones never count as new.
- Drones broadcasting Remote ID over WiFi (beacon and NAN) on the TAK map, with their operator's position.
- Alerts go to a chat line (`[CS] CRITICAL|WARNING|INFO title - detail`), the console window and the web console, with a TAK marker for the types in `MARKER_KINDS`, per-type settings, levels, quiet hours and one-callsign delivery. Everything is queued while TAK is unreachable.
- Packet captures of all 14 channels as `.pcap` (802.11 with radiotap) for Wireshark, by hand, by chat command or on a critical alert.
- `ID_SSID` and `ID_MAC` privacy switches (show / partial / hide) for network names and MAC addresses sent to TAK.
- Location from this computer's GPS first (Windows location, gpsd or a serial NMEA GPS), then your ATAK, a saved site, a manual position or the public IP.
- Connecting to TAK works like ATAK, in three ways: a connection package; the client certificate and truststore, each with its own password; or enrollment with a TAK username and password. No openssl needed. Client certificate expiry shown, with an alert 30 days before.
- WiFi survey data package with the access points, devices, channels and alerts.
- Web console on port 8484 on every interface: status, map with offline tiles, chat, alerts, radios, WiFi, settings and setup. It fits a phone screen, so a phone on the same network can be the screen.
- Picks the Coconut up again by itself after it is unplugged and plugged back in, and restarts Hak5's tool if the Coconut goes silent.
- Demo mode: plays a capture file over and over instead of a Coconut (`CT_TEST_PCAP`), for training without the hardware.
