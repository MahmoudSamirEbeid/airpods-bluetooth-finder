# Research report: can AirPods be found over Bluetooth, and why not AirPods 2 in a closed case?

Each statement is labelled **[V]** verified (stated directly by a cited primary source or measured in
this project), **[I]** inferred (with its basis), or **[U]** unknown (no source found). Sources are
paraphrased; reference numbers point to the list at the end.

## 1. Why AirPods 2 cannot normally be detected inside a closed, unplugged charging case

1. **The case has no radio.** iFixit's teardowns of the AirPods 2 wireless charging case and of the original
   Lightning case found a microcontroller, charging and power-management parts, but no Bluetooth radio; the
   radio chips (H1 / W1) are in the earbuds [12][13] **[V]**. Apple's regulatory sheet for AirPods 2 lists
   radio certifications (FCC IDs BCG-A2031 / BCG-A2032) only for the two earbuds [9][14] **[V]**. Newer cases
   such as the AirPods Pro 2 case hold their own Bluetooth / UWB certification [14] **[V]** - the AirPods 2
   case does not.
2. **The earbuds switch off in a closed case.** Apple states that AirPods shut down and charge while they
   are in the case with the lid closed [5] **[V]**, and the AirPods 2 product sheet describes turning their
   Bluetooth off by closing them in the case and disconnecting the cable [9] **[V]**.
3. **No Find My network beacons.** Apple's list of AirPods that work with the Find My network (offline
   finding) contains AirPods 3, AirPods 4 (ANC), AirPods 5 with Wireless Charging Case, AirPods Pro and
   AirPods Max - not AirPods 2 [4] **[V]**. For unsupported models Find My only shows the last time and
   place they were connected; Apple's older article said AirPods inside their charging case show no live location [10][11]
   **[V]**. So AirPods 2 emit no 0x12 Find My frames that a scanner could pick up **[I]** (basis: [4],
   AirGuard identifies AirPods only through such frames [18]).
4. **Proximity-pairing frames need an open lid or earbuds out.** A peer-reviewed study that tested AirPods
   (2nd generation) found the status/battery details broadcast only when the earbuds are out of the case,
   and the case battery only while the lid is open [2] **[V]**. Community tools treat 2.5 s without frames
   as "lid closed" [20] and report that the earbuds drop the connection when the lid closes [21] **[I]**.
5. **Measured here.** A closed reference case next to the laptop produced 0 proximity-pairing frames in two
   steps, and 444 as soon as the lid opened; 0 of 14,716 advertisements across all captures came from an
   AirPods 2; 10 of 10 pages to the paired AirPods 2 went unanswered (docs/EXPERIMENTS.md) **[V]**.

**Conclusion.** With the lid fully closed, both earbuds inside and the case not on power, an AirPods 2 set
contains nothing that transmits: the case has no radio and the only radios (in the earbuds) are off. No
laptop, phone or scanner can detect what is not transmitting; this is a property of the device, not of the
software.

**Exceptions worth knowing [I]/[U]:**
* Lid open or ajar, or an earbud outside the case -> the earbuds advertise 0x07 frames (`07 19 01 0F 20 ...`)
  and `airpods_finder.py` will confirm them **[I]** (basis: [2], parsers [16][20], measured with AirPods 5).
* Case on a charger: Apple's firmware-update procedure (case on power, lid closed, AirPods near the paired
  device) implies the earbuds can wake and talk to their paired device in that state [7] **[I]**. Whether
  they then send anything a third-party scanner can see is undocumented **[U]**.
* Earbuds in a fully discharged case: no primary source; only conflicting anecdotes **[U]**.
* How long AirPods 1/2 keep advertising after the lid closes, and whether they wake periodically **[U]**.

## 2. Apple Continuity type 0x16

* No public specification or major reverse-engineering table defines a top-level Continuity type 0x16:
  furiousMAC/continuity [15], Wireshark's Apple Continuity dissector [16], hexway/apple_bleee [17], the three
  academic papers [1][2][3] and AirGuard [18] do not list it **[V]**. Where 0x16 appears in those sources it
  is a *Nearby Action* sub-type ("Remote Auto Fill Pong"), not a top-level type **[V]**.
* Community reports describe the same layout we captured (`16 08 00` + 7 bytes): from iPhones on recent
  iOS while idle/locked, sent alone about every 2 s (furiousMAC issue #10 [15]), and from Apple TV 4K /
  AirPlay receivers (UxPlay [19]) **[V]**. The 7 bytes change with each address rotation **[V]**. Its
  meaning (an AWDL/AirPlay peer hint has been suggested) is unconfirmed **[U]**.
* No source reports AirPods sending 0x16 **[V]**.
* In our captures every 0x16 frame carried a Flags AD (phones do; the AirPods frames never did), its RSSI
  tracked a phone's NearbyInfo (r = 0.96) and it kept its address through the reference pair's lid events
  **[V]**. Conclusion: here 0x16 came from a phone, not from AirPods **[I]**, and it can never be evidence for
  AirPods 2 **[I]**.

## 3. Find My (0x12) short beacons

The short Find My frames near the laptop were non-connectable, carried no Flags AD and changed address
exactly during the reference AirPods 5 lid event, while the phone did not **[V]**; they were probably the
reference pair **[I]**. AirPods 5 are a Find My network product [4] **[V]**. None of this applies to AirPods 2.

## 4. Repositories reviewed before building the tools

| Repository | What was used | Licence | Executed? |
|---|---|---|---|
| hudsonbrendon/apple-ble | 0x07 layout cross-check (lid / battery nibbles) | MIT | No (read only) |
| ahmadashwah/AirPodsTray | model-ID table cross-check; notes on address rotation and passive scanning; idea of the documented KS one-shot reconnect | none stated | No (it writes autostart settings) - no code reused |
| Markgenius/Bluetooth-RSSI-Monitor | RSSI display ideas | MIT | No |
| hbldh/bleak | BLE scanning library (dependency) | MIT | Yes, as a library |
| seemoo-lab/openhaystack | confirmed it targets custom tags on macOS; cannot locate AirPods 2 | see repo | No |

## 5. Windows behaviour discovered (practical notes)

* `RawSignalStrengthInDBm` of -127 appears when Windows has no valid reading (1.4 % of frames in E7);
  treat it as presence without distance **[V]** (measured).
* Device-enumeration watchers replay cached signal strength at start-up; only later updates are live **[V]**.
* An uncached SDP query to an absent device returns SUCCESS with 0 services after ≈ 5.1 s, the default page
  timeout [23] **[V]**.
* bleak merges advertisement and scan-response data per address; a raw `BluetoothLEAdvertisementWatcher`
  sees each PDU separately [24]. In our data both saw all 444 AirPods frames **[V]**.

## References

Academic
1. J. Martin et al., "Handoff All Your Privacy - A Review of Apple's Bluetooth Low Energy Continuity
   Protocol", *Proceedings on Privacy Enhancing Technologies* (PoPETs) 2019(4).
   https://petsymposium.org/popets/2019/popets-2019-0057.pdf
2. G. Celosia, M. Cunche, "Discontinued Privacy: Personal Data Leaks in Apple Bluetooth-Low-Energy
   Continuity Protocols", PoPETs 2020(1). https://petsymposium.org/popets/2020/popets-2020-0003.pdf
3. A. Heinrich, M. Stute, T. Kornhuber, M. Hollick, "Who Can Find My Devices? Security and Privacy of
   Apple's Crowd-Sourced Bluetooth Location Tracking System", PoPETs 2021(3).
   https://petsymposium.org/popets/2021/popets-2021-0045.pdf

Apple (official)
4. AirPods User Guide - Find your AirPods. https://support.apple.com/guide/airpods/dev8e8b93d71/web
5. AirPods User Guide - Charge AirPods. https://support.apple.com/guide/airpods/devde25a4bbe/web
6. Find your lost AirPods with Find My. https://support.apple.com/en-us/109020
7. Firmware updates for AirPods. https://support.apple.com/en-us/106340
8. Identify your AirPods. https://support.apple.com/en-us/109525
9. AirPods (2nd generation) product information sheet.
   https://cdsassets.apple.com/live/6GJYWVAV/information/ma1861_airpods-2nd-gen-wireless-case-info.pdf
10. "If you lost your AirPods" (archived 2021 version of HT207581).
    https://web.archive.org/web/20210121215945id_/https://support.apple.com/en-us/HT207581
11. "If you lost your AirPods" (archived 2019 version of HT207581).
    https://web.archive.org/web/20190505212609id_/https://support.apple.com/en-us/HT207581

Teardowns and regulatory
12. iFixit, AirPods 2 Teardown. https://www.ifixit.com/Teardown/AirPods+2+Teardown/121471
13. iFixit, AirPods Teardown. https://www.ifixit.com/Teardown/AirPods+Teardown/75578
14. FCC ID records BCG-A2032 (AirPods 2 earbud) https://fccid.io/BCG-A2032 and BCG-A2700 (AirPods Pro 2
    charging case) https://fccid.io/BCG-A2700

Reverse engineering and tools
15. furiousMAC/continuity (message tables, Wireshark dissector) https://github.com/furiousMAC/continuity -
    issue #10 "Possible new continuity type 0x16?" https://github.com/furiousMAC/continuity/issues/10
16. Wireshark, `epan/dissectors/packet-bluetooth.c` (Apple Continuity dissector).
    https://gitlab.com/wireshark/wireshark/-/blob/master/epan/dissectors/packet-bluetooth.c
17. hexway/apple_bleee. https://github.com/hexway/apple_bleee
18. seemoo-lab/AirGuard. https://github.com/seemoo-lab/AirGuard
19. UxPlay wiki, "Bluetooth LE beacon". https://github.com/FDH2/UxPlay/wiki/Bluetooth_LE_beacon
20. librepods. https://github.com/librepods-org/librepods
21. AirPodsDesktop. https://github.com/SpriteOvO/AirPodsDesktop
22. CAPod (AirPods 5 model code 0x3620). https://github.com/d4rken-org/capod

Standards and platform
23. Bluetooth Core Specification, Vol 4 Part E, HCI Write_Page_Timeout (default 0x2000 slots = 5.12 s).
    https://www.bluetooth.com/specifications/specs/core-specification/
24. Microsoft Learn, `BluetoothLEAdvertisementWatcher`.
    https://learn.microsoft.com/uwp/api/windows.devices.bluetooth.advertisement.bluetoothleadvertisementwatcher
25. Microsoft Learn, `KSPROPSETID_BtAudio` (Bluetooth audio one-shot reconnect / disconnect).
    https://learn.microsoft.com/windows-hardware/drivers/audio/kspropsetid-btaudio
