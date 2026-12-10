# AirPods Bluetooth Finder

**English** | [العربية](README.ar.md)

A Windows toolkit for locating AirPods over Bluetooth. It hears **every** Apple proximity-pairing frame
without a model filter, ranks the evidence so it never cries wolf, and beeps faster as you get closer.
It also contains a guided diagnostic, a command-line investigation tool, a research report with
official and academic sources, and anonymized, reproducible measurements.

> **Read this first: AirPods 1st/2nd gen inside a closed, unplugged case cannot be detected by any
> Bluetooth device.** The case has no radio and the earbuds switch their radios off when the lid closes.
> This finder helps when the lid is open or ajar, an earbud is outside the case, or the case is on power.
> Details and sources: [docs/RESEARCH.md](docs/RESEARCH.md).

![Finder replaying a recorded session: the reference AirPods 5 are heard, no AirPods 2 signal](docs/screenshots/finder-replay-reference-pair.png)

## What is in the box

| Tool | Purpose |
|---|---|
| `airpods_finder.py` | Full-screen finder: live BLE scan + optional Classic page probe, evidence tiers, big RSSI display, proximity beeps, 60-minute sessions, replay mode |
| `airpods_diag.py` | Guided 8-step diagnostic with a reference pair (closed / open / earbuds out / pairing mode / distance), raw and library pipelines side by side, replay mode |
| `airpods_locator.py` | CLI: `scan`, `classic` (Classic discovery), `probe` (page / reconnect a paired device), `monitor` (terminal RSSI meter), `analyze` |
| `continuity.py` | Pure-Python Apple Continuity parser and the finder's decision logic (any OS) |
| `tools/` | `anonymize_captures.py` (privacy scrubber), `reanalyze.py` (reproduces every published number) |
| `data/captures/` | Five anonymized captures (14,716 advertisements) - see [data/README.md](data/README.md) |
| `docs/` | [Research report](docs/RESEARCH.md), [experiments and limitations](docs/EXPERIMENTS.md), [compatibility table](docs/COMPATIBILITY.md) |

## Evidence tiers and sounds

| Tier | Meaning | Sound |
|---|---|---|
| **CONFIRMED** | 0x07 frame with the target's model bytes (default `0F 20`, AirPods 2) at least twice from one address within 15 s, or the paired target answered a Bluetooth page / connected | three rising notes, then beeps that get higher and faster as RSSI rises |
| **SUSPECTED** | a single target frame, target bytes at an odd offset, or 0x07 from an unknown model | two low notes, then slow low beeps |
| **OTHER** | a known AirPods / Beats model that is not the target - proves the PC hears AirPods | two-note chime (at most once a minute) |
| UNVERIFIED | Find My (0x12) and undocumented types (e.g. 0x16) | silent (optional clicks) |
| CACHED | Windows' paired-device record | never treated as a live signal |

RSSI -127 dBm is a Windows "no reading" value: it counts as presence, never as a distance.

## Screenshots

All screenshots replay the anonymized captures in `data/captures/` (labelled REPLAY; no radio used).

| Finder - nothing from AirPods 2, other AirPods heard | Finder - no proximity frames at all |
|---|---|
| ![Finder, reference pair heard](docs/screenshots/finder-replay-reference-pair.png) | ![Finder, no signal](docs/screenshots/finder-replay-no-signal.png) |

Guided diagnostic, with the raw and library pipelines side by side:

![Diagnostic replay](docs/screenshots/diagnostic-replay.png)

## Requirements

* Windows 10 or 11 with a Bluetooth 4.0+ adapter (tested: Windows 11, Intel AX201)
* Python 3.10 or newer (tested: 3.14) with Tk (included in the python.org installer)

## Installation

```powershell
git clone https://github.com/MahmoudSamirEbeid/airpods-bluetooth-finder.git
cd airpods-bluetooth-finder
python -m pip install -r requirements.txt
```

If pip fails with path-length errors, install into a short folder and point the tools at it:

```powershell
python -m pip install --target C:\btlib -r requirements.txt
$env:AIRPODS_PYLIB = 'C:\btlib'
```

## Usage

**Find AirPods 2** (BLE only, works without any configuration):

```powershell
python airpods_finder.py
```

Walk slowly, pause about 10 s per spot, hold the laptop low near sofas and beds. Optional scanner check:
open the lid of any other AirPods next to the laptop - a chime and a blue line confirm the PC hears AirPods.

**Add the Classic page probe** (only for AirPods paired with this PC). List paired devices and their
addresses, then pass the address:

```powershell
python airpods_locator.py classic --seconds 15 --classic-only-table
python airpods_finder.py --address XX:XX:XX:XX:XX:XX
```

**Other models:** `python airpods_finder.py --target-model 1420` (AirPods Pro 2) - see
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md). Other options: `--minutes`, `--no-page`, `--mute`, `--logdir`.

**Guided diagnostic** with a pair you have in hand: `python airpods_diag.py`

**Replay** a recorded capture (no radio is used; clearly labelled REPLAY):

```powershell
python airpods_finder.py --replay data\captures\04-diagnostic-session.jsonl.gz --replay-from 655
python airpods_diag.py   --replay data\captures\04-diagnostic-session.jsonl.gz --replay-from 655
```

**CLI examples**

```powershell
python airpods_locator.py scan --seconds 120            # passive BLE capture + Apple summary
python airpods_locator.py monitor --target airpods --beep
python airpods_locator.py probe --address XX:XX:XX:XX:XX:XX --attempts 3
```

New logs go to `captures/` (git-ignored); existing logs are never modified.

## Tests

```powershell
python -m unittest discover -s tests -v
python tools/reanalyze.py
```

27 tests cover the parser, the tier logic (single packets never confirm, -127 handling, Find My never
confirms), reproduction of every published result from the anonymized data, a GUI replay smoke test
(Windows) and a privacy guard that fails on any real Bluetooth address, local user path, e-mail address or
identifying payload in the repository.

## Results in one table

| Question | Answer |
|---|---|
| Does the PC receive AirPods proximity frames? | Yes - 843 frames from a reference AirPods 5 with the lid open; two independent pipelines agree 444/444 |
| Does a closed case send them? | No - 0 frames in both closed-case steps |
| Any AirPods 2 frame in 14,716 advertisements? | No |
| Did the paired AirPods 2 answer a Classic page? | No - 10/10 page timeouts |
| Is Apple type 0x16 an AirPods signal? | Not in these captures - it behaved like a phone |

Methodology, validation status and limitations: [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md).

## Why AirPods 2 cannot be detected in a closed, unplugged case

1. **The case has no radio.** Teardowns show the Bluetooth chips only in the earbuds, and Apple's
   regulatory sheet lists radio certifications only for the two earbuds.
2. **The earbuds switch off.** Apple states AirPods shut down and charge in the closed case; its AirPods 2
   sheet describes turning Bluetooth off by closing them in the case and unplugging the cable.
3. **No Find My network support.** Apple does not list AirPods 2 among Find My network models, so they
   send no offline-finding beacons.
4. **Proximity frames need an open lid.** A peer-reviewed study that included AirPods 2 (Celosia & Cunche,
   PoPETs 2020) found status frames only with the earbuds out or the lid open.
5. **Measured here.** A closed reference case next to the laptop sent 0 frames; opening the lid gave 444.

Nothing in the set transmits, and no receiver can detect what is not transmitted - a property of the
device, not of the software. Full sources: [docs/RESEARCH.md](docs/RESEARCH.md).

## Safety

The tools never pair, unpair, reset or rename devices, never install drivers and never write the registry
or system settings. Radio actions beyond passive listening are an uncached SDP query (a page) to an address
you supply and, only in `airpods_locator.py probe --reconnect`, the documented audio-driver reconnect
request (the same as *Connect* in Windows Settings). The finder keeps the PC awake while it runs and
restores normal power behaviour on exit.

## Privacy

Published captures keep only relative time, pseudonymous addresses (`00:00:00:00:00:NN`), RSSI, PDU type
and the Apple TLV headers plus non-identifying bytes (e.g. model ID). Names, real addresses, timestamps,
hashes, keys and encrypted bytes are removed by `tools/anonymize_captures.py`; `tests/test_privacy.py`
enforces it. Live logs in `captures/` contain real addresses - do not publish them unprocessed.

## License

MIT for the original code in this repository - see [LICENSE](LICENSE). Third-party components and
references: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Not affiliated with or endorsed by Apple Inc. AirPods, AirTag, Find My and iPhone are trademarks of
Apple Inc.
