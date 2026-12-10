# Experiments, results and limitations

This document records what was actually measured while building the tools. Every number marked
**[R]** is reproduced from the anonymized captures by `python tools/reanalyze.py` and checked by
`tests/test_dataset.py`. Numbers without the mark come from read-only checks whose raw output could not
be published without personal identifiers; they are described, not quoted.

## 1. Setting

| Item | Value |
|---|---|
| Computer | Windows 11 Pro laptop, Intel Wi-Fi 6 AX201 combo adapter (Bluetooth 5.2, USB-attached) |
| Software | Python 3.14.4, bleak 3.1.0, pywinrt (winrt-runtime 4.2.1), non-elevated user session |
| Target | AirPods (2nd generation), paired to the laptop (Windows product ID 0x200F); lost indoors, believed to be inside the **closed** charging case |
| Reference pair | AirPods 5 owned by the same person, physically present (0x07 model bytes `36 20`) |
| Environment | Apartment with several other Apple devices (at least one iPhone), Find My accessories and non-Apple BLE devices |

The investigation followed one rule throughout: **nothing was paired, unpaired, reset, re-flashed or
configured**; no drivers were installed and no system or security setting was changed. The only actions
beyond passive listening were uncached SDP queries (Bluetooth pages) to the paired target and one
"reconnect" request equivalent to pressing *Connect* in Windows Settings.

## 2. Experiments

### E1 - Paired-device history (read-only)
Windows' paired-device record and event logs were read. The target was still paired; the last real audio
connection was **about three days before** the experiment. Later "connection" events on the experiment
day coincided with reboots and were artifacts. *Conclusion:* history only tells when and where the target
was last connected to this PC; it is not a live signal.

### E2 - Bluetooth Classic discovery (AEP watcher, 30 s)
No Classic device was discovered live. The watcher replayed **cached** signal-strength values at
enumeration time (t ≈ 0 s), including for devices that were switched off. Rule adopted: only readings
received ≥ 1 s after the watcher starts count as live. The target only produced cached values.

### E3 - Page probes (uncached SDP)
| Run | Probes | Answered | Duration |
|---|---|---|---|
| Interactive probe | 3 | 0 | ≈ 5.1 s each |
| Finder session **[R]** | 7 | 0 | 5.1 s each |

5.12 s is the Bluetooth default page timeout (0x2000 slots × 0.625 ms), i.e. the page was not answered.
Other paired devices that were out of range timed out identically, so **no positive control** for the
"answered" path was available.

### E4 - Reconnect request
The audio driver's one-shot reconnect request (same as *Settings > Connect*) was accepted by the driver;
the audio endpoint did not become connected within 20 s.

### E5 - Validation scan, 45 s passive (file 01) **[R]**
177 advertisements from 11 addresses; Apple types 0x10 (48), 0x12 (3), 0x16 (4); no 0x07.

### E6 - RSSI monitor validation (file 03) **[R]**
The live proximity monitor tracked a known nearby phone's NearbyInfo (0x10) frames: 19 frames, the
displayed RSSI followed the phone between about -50 and -63 dBm.

### E7 - 25-minute passive capture including an apartment walk (file 02) **[R]**
7,291 advertisements from 88 addresses, 2,121 Apple frames (0x0C 3, 0x10 1,751, 0x12 247, 0x16 120).
**Zero type-0x07 frames of any model or length.** 99 frames (1.4 %) carried the -127 dBm "no reading"
value. The last ~5 minutes overlap the first half of a walk through every room with the laptop; the
monitor used during the walk (not stored) reported 2,727 advertisements and no proximity-pairing frame.

### E8 - False-negative report and root-cause analysis
During the walk the reference AirPods 5 were placed next to the laptop and the first monitor did not react.
Root causes: (1) it alerted only on model `0F 20`; (2) an unknown model (`36 20`) was shown silently;
(3) the -127 sentinel was treated as a reading; (4) mainly, the reference case was **closed**, and a closed
case sends no 0x07 at all (E9). All four were fixed in `airpods_finder.py`.

### E9 - Guided diagnostic with the reference pair (file 04) **[R]**
Two independent pipelines ran side by side: a raw WinRT watcher (no filters) and the original
bleak-based classifier.

| Period (capture time) | Duration | 0x07 frames | Notes |
|---|---|---|---|
| Step "Baseline" - reference pair, lid closed, in another room (t = 611-651 s) | 40.2 s | 0 | Find My median -66 dBm, 0x16 median -72 dBm |
| Lid opened and pair handled next to the laptop (t = 661-792 s) | 131 s | **444** | model `36 20`, declared length 0x19, 2 addresses, RSSI -34 ... -88 dBm |
| Step "Closed case next to the laptop" (t = 949-1009 s) | 60.1 s | 0 | two Find My senders, -58 / -60 dBm, 2 frames each |

* **Pipeline agreement:** raw watcher 444 frames, original bleak pipeline 444 frames.
* **Closed case:** no 0x07 frame in either closed-case step.
* **Flags AD:** every 0x16 frame (105/105) carried a Flags AD structure, as phones do; every AirPods 0x07
  frame (444/444) and every Find My frame (175/175) carried none.
* **Correlation (strongest RSSI per 10-s bin):** 0x16 vs the main phone's NearbyInfo r = 0.96 (51 bins);
  Find My vs the same phone r = 0.83 (66 bins).
* **Before vs during the baseline step** (5 minutes before it vs the step itself): the main phone's
  NearbyInfo median fell from -39 to -68.5 dBm, Find My from -45.5 to -66 dBm and 0x16 from -40 to -72 dBm.
* **Address rotation:** both Find My addresses seen before the lid was opened stopped (last frames at
  t ≈ 736 s and 800 s) and two new ones started (t ≈ 760 s and 774 s) during the lid-open period; the new
  ones were the two Find My senders next to the laptop in the closed-case step. The 0x16 sender
  (t = 21-1106 s) and the phone kept their addresses throughout.

### E10 - Final finder session (file 05) **[R]**
11 minutes, 1,272 Apple frames. The reference pair's lid was opened several times: 399 0x07 frames
(model `36 20`) from **8 different addresses** (a new address after each lid opening), RSSI -33 ... -74 dBm,
shown in the OTHER tier with a chime. **No AirPods 2 frame.** 7 page probes, none answered.

## 3. Results summary

| Question | Answer | Basis |
|---|---|---|
| Does this PC receive AirPods proximity-pairing frames? | **Yes** - 843 frames from the reference pair, lid open | E9, E10 [R] |
| Did a parser or filter lose AirPods frames? | **No** - two independent pipelines agree 444/444; the first monitor's silence came from its model filter and a closed lid | E8, E9 [R] |
| Does a closed case send 0x07? | **No** (reference AirPods 5, two closed-case steps) | E9 [R] |
| Was any AirPods 2 frame (`0F 20`) ever received? | **No** - 0 of 14,716 advertisements | all files [R] |
| Did the paired AirPods 2 answer a Classic page? | **No** - 10 of 10 timed out | E3 |
| Is type 0x16 an AirPods signal? | **Not in these captures** - it behaved like a phone (Flags AD, r = 0.96 with the phone) | E9 [R], docs/RESEARCH.md |
| Are Find My beacons the reference pair? | Probably (address rotation at the lid event) - irrelevant for AirPods 2, which have no Find My network support | E9 [R] |

## 4. Validation status (honest)

| Capability | Status |
|---|---|
| Receiving and classifying 0x07 frames (any model) | **Validated** with a physical reference pair, two pipelines |
| Confirmation logic (≥ 2 frames / 15 s, -127 handling, tiers) | **Unit-tested**; replaying real data with the reference model as target confirms it, with `0F 20` as target confirms nothing |
| RSSI as a distance cue | **Partly**: RSSI changed -34 ... -88 dBm while the pair was handled; the controlled near/far walk test was **not completed** |
| Classic "answered" path | **Not validated** - never observed (no awake paired device was available as a positive control) |
| Detecting AirPods 2 in the field | **Never observed** - the target was lost and, per the research, radio-silent in a closed case |

## 5. Known limitations

* **AirPods 1/2 in a closed, unplugged case cannot be detected** by any Bluetooth receiver - see
  [RESEARCH.md](RESEARCH.md). The tools only help if the lid is open or ajar, an earbud is outside the case,
  or the case is on power.
* Windows passive scanning misses frames; AirPods may also pause advertising for 10-60 s even when awake.
* Indoor RSSI is noisy (body, walls, orientation); the distance words are rough heuristics.
* AirPods use rotating random addresses; a new address after each lid opening is normal.
* Tested on one laptop/adapter (Intel AX201) on Windows 11 only.
* Model IDs other than `0F 20` (decoded) and `36 20` (observed) come from public tables; AirPods 4 IDs
  are unknown to this project and appear as SUSPECTED "unknown model".
* -127 dBm frames count as presence only.
* Find My and undocumented frames are deliberately never treated as evidence for a specific device.
