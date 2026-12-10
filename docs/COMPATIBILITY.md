# AirPods compatibility

How each model appears to the tools, and what was actually tested. "Model bytes" are bytes 3-4 of the
Apple 0x07 proximity-pairing frame (`07 19 <prefix> <model hi> <model lo> ...`). Use them with
`airpods_finder.py --target-model`.

| Model | Model bytes | ID source | Find My network (Apple [4]) | Closed, unplugged case detectable? | Tested in this project |
|---|---|---|---|---|---|
| AirPods (1st gen) | `02 20` | public tables | No | No (no case radio, earbuds off) | Not tested |
| **AirPods (2nd gen)** | **`0F 20`** | public tables; matches the paired pair's Windows product ID 0x200F | **No** | **No** - see [RESEARCH.md](RESEARCH.md) §1 | Parser + unit tests; finder confirmation logic tested by replay. **No live frame observed** (target lost, lid closed); Classic page: 10/10 unanswered |
| AirPods (3rd gen) | `13 20` | public tables | Yes | Not via 0x07; possibly via Find My (not tested) | Not tested |
| AirPods 4 / AirPods 4 (ANC) | unknown to this project | - | ANC model: yes | Not tested | Not tested - shown as SUSPECTED "unknown model" |
| **AirPods 5** | **`36 20`** | **observed** from a physical pair; matches CAPod [22] | Yes (with Wireless Charging Case) | No 0x07 with the lid closed (measured); Find My short frames were probably this pair | **Tested**: 843 0x07 frames received with the lid open, two independent pipelines agree, 0 with the lid closed |
| AirPods Pro | `0E 20` | public tables | Yes | Not tested | Not tested |
| AirPods Pro 2 | `14 20` | public tables | Yes | Not tested (case has its own radio [14]) | Not tested |
| AirPods Pro 2 (USB-C) | `24 20` | public tables | Yes | Not tested | Not tested |
| AirPods Pro 3 | `27 20` | public tables | Yes | Not tested | Not tested |
| AirPods Max | `0A 20` | public tables | Yes | n/a (no case lid) | Not tested |
| AirPods Max (USB-C) | `1F 20` | public tables | Yes | n/a | Not tested |
| BeatsX | `05 20` | public tables | - | - | Not tested |
| Beats Solo3 | `06 20` | public tables | - | - | Not tested |
| Powerbeats Pro | `0B 20` | public tables | - | - | Not tested |

Public tables: Wireshark `packet-bluetooth.c` [16], furiousMAC/continuity [15], librepods [20] and the
AirPodsTray model list (facts cross-checked, no code reused). Reference numbers refer to
[RESEARCH.md](RESEARCH.md).

**Unknown models are never dropped.** Any 0x07 frame whose model bytes are not in the table is shown as
SUSPECTED "unknown model XX YY" with a sound, so new models still surface.

## Platforms

| Platform | Status |
|---|---|
| Windows 11 (build 26300), Intel AX201, Python 3.14 | Tested |
| Windows 10 / other adapters | Expected to work (same WinRT APIs), not tested |
| macOS / Linux | Not supported by the GUIs; `continuity.py`, `tools/` and the tests run anywhere |
