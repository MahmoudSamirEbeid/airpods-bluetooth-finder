# Third-party notices

The MIT license in [LICENSE](LICENSE) covers only the original code and documentation in this
repository. No third-party source code is vendored or copied into it.

## Runtime dependencies (installed by pip, not redistributed)

| Package | Use | License |
|---|---|---|
| [bleak](https://github.com/hbldh/bleak) 3.1.0 | BLE scanning in `airpods_locator.py` and `airpods_diag.py` | MIT |
| [pywinrt](https://github.com/pywinrt/pywinrt) (`winrt-*` packages) | Windows Runtime Bluetooth / device APIs | MIT |
| Python standard library incl. Tkinter | GUI, sound (`winsound`), parsing | PSF License / Tcl-Tk license |

See each package's own LICENSE file for the full text and copyright holders.

## Interoperability facts

* Apple Continuity message layouts and AirPods model identifiers are factual interoperability data. They
  were cross-checked against public documentation and projects - Wireshark's Apple Continuity dissector,
  furiousMAC/continuity, the PoPETs papers cited in [docs/RESEARCH.md](docs/RESEARCH.md), librepods,
  CAPod, hudsonbrendon/apple-ble (MIT) and the model list in ahmadashwah/AirPodsTray (no license stated;
  only the facts were compared, no code was used).
* The Bluetooth-audio one-shot reconnect request (`KSPROPSETID_BtAudio`) is a documented Windows driver
  interface (Microsoft Learn); the implementation here is original.

## Data

The captures in `data/captures/` were recorded by the project author, anonymized with
`tools/anonymize_captures.py`, and are released under the same MIT terms.

## Trademarks

AirPods, AirTag, Find My, iPhone and Apple are trademarks of Apple Inc. This project is not affiliated
with or endorsed by Apple Inc.
