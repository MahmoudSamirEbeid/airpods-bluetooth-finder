# Anonymized captures

Five Bluetooth LE captures recorded on 2026-12-10 with the tools in this repository on one Windows 11
laptop (Intel AX201), in an apartment with other Apple devices. They are the evidence behind
[docs/EXPERIMENTS.md](../docs/EXPERIMENTS.md); `python tools/reanalyze.py` reproduces every number and
`tests/test_dataset.py` checks them. File checksums, record counts and durations are in
[manifest.json](manifest.json).

| File | Records | Duration | Content |
|---|---|---|---|
| `01-validate-passive-45s.jsonl.gz` | 177 | 45 s | passive validation scan |
| `02-long-passive-25min.jsonl.gz` | 7,291 | 25 min | passive capture; the last ~5 min overlap an apartment walk |
| `03-monitor-validate.jsonl.gz` | 19 | 15 s | RSSI monitor validation on a nearby phone |
| `04-diagnostic-session.jsonl.gz` | 8,010 | 19 min | guided diagnostic with the reference AirPods 5 (raw watcher, bleak pipeline, step markers) |
| `05-finder-session.jsonl.gz` | 1,279 | 11 min | final finder session, including 7 Classic page-probe results |

## Format

Gzip-compressed JSON Lines (no file name or time stamp in the gzip header). One object per line; `t` is
seconds since the start of that capture. Files 01-03 were recorded through bleak, 04-05 through a raw
WinRT advertisement watcher.

| `eng` | Fields |
|---|---|
| `raw` | `addr` pseudonym, `rssi` (dBm, -127 = no reading), `adv` PDU type, `addr_type`, `mfr` = list of `[company_id, hex]`, `sec` = list of `[AD type, ""]` (types only), `flags` (Flags AD present; `null` if unknown), `via` (`"bleak"` for files 01-03), `anon: true` |
| `bleak` | output of the original classifier for the same radio traffic: `pp` (0x07 seen), `ppo` (model bytes at an odd offset), `model` |
| `marker` | diagnostic events: `raw_mode`, `step_start` / `step_end` with `step`, `closed`, `raw_stopped` |
| `classic` | `kind: "page"`, `result`, `services` (0 = not answered), `secs` |

## What was removed

* **Addresses** -> per-file pseudonyms `00:00:00:00:00:NN` (numbered by first appearance; the same number in
  two files is not the same device).
* **Wall-clock time stamps, device names, service UUIDs, TX power** -> dropped.
* **Manufacturer data of non-Apple companies** -> `["other", ""]`.
* **Apple Continuity TLVs** -> only the type and length byte plus the non-identifying leading bytes:
  0x07 keeps 3 bytes (prefix + model ID), 0x12 and 0x16 keep 1 status byte, every other type keeps none.
  Battery levels, colours, counters, hashes, keys and encrypted bytes are gone.

Example from file 04 (AirPods 5 proximity-pairing frame; `0719013620` = type 0x07, length 0x19, prefix 01,
model `36 20`):

```json
{"eng": "raw", "t": 660.964, "addr": "00:00:00:00:00:1C", "rssi": -43, "adv": "SCANNABLE_UNDIRECTED",
 "addr_type": "RANDOM", "mfr": [["004C", "0719013620"]], "anon": true, "sec": [["FF", ""]], "flags": false}
```

License: MIT, like the rest of the repository.
