# Changelog

## v1.0.0 - 2026-12-10

First public release.

* `airpods_finder.py`: live, unfiltered BLE finder with CONFIRMED / SUSPECTED / OTHER / UNVERIFIED /
  CACHED evidence tiers, proximity beeps, optional Classic page probe, 60-minute sessions, replay mode.
* `airpods_diag.py`: guided 8-step diagnostic with raw-WinRT and bleak pipelines side by side, replay mode.
* `airpods_locator.py`: CLI (`scan`, `classic`, `probe`, `monitor`, `analyze`).
* `continuity.py`: OS-independent Continuity parser and decision logic.
* Research report, experiments, compatibility table, five anonymized captures, 27 tests.
* Fixes found during field testing, compared with the first prototype: no model filter (unknown models are
  SUSPECTED, not ignored), -127 dBm treated as "no reading", single frames never confirm, Find My and
  undocumented types never confirm, other AirPods models shown as a scanner check.
