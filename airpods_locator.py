#!/usr/bin/env python3
"""
airpods_locator.py - command-line AirPods / Apple BLE investigation tool for Windows 10/11.

Engines: bleak 3.1.0 (BLE advertisement scanning) and pywinrt (Classic discovery,
paging probe). Apple "Proximity Pairing" parsing (company 0x004C, type 0x07,
length 0x19) was cross-checked against ahmadashwah/AirPodsTray airpods_scanner.py
and hudsonbrendon/apple-ble parser.py. The optional reconnect request is the
Bluetooth audio driver's one-shot KS property that AirPodsTray auto_connect.py
uses -- the same action as the "Connect" button in Windows Settings.

Safety: never pairs, unpairs, resets, installs drivers or writes the registry.
Radio actions beyond passive listening happen only in `probe`: an uncached SDP
query (pages the device's fixed Classic address) and, with --reconnect, the
driver's reconnect request.

Commands
  scan     continuous BLE capture -> JSONL log + summary (Apple breakdown, AirPods candidates)
  classic  Bluetooth Classic (+ optional LE) discovery via Windows AEP watcher, with signal strength
  probe    non-destructive page / reconnect attempts to a paired device (--address or AIRPODS_ADDRESS)
  monitor  live RSSI proximity indicator (AirPods 2 by default, or any validation target)
  analyze  summarize an existing JSONL capture
"""
import argparse
import asyncio
import collections
import ctypes
import datetime as dt
import io
import json
import math
import os
import statistics
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
PYLIB = os.environ.get("AIRPODS_PYLIB")  # optional: a short --target folder (avoids Windows MAX_PATH issues)
if PYLIB and os.path.isdir(PYLIB) and PYLIB not in sys.path:
    sys.path.insert(0, PYLIB)

try:
    from bleak import BleakScanner
except ImportError:
    sys.exit("bleak is not importable. Install the dependencies first:\n"
             "  python -m pip install -r requirements.txt\n"
             "If pip fails with path-length errors, install into a short folder and point AIRPODS_PYLIB at it:\n"
             "  python -m pip install --target C:\\btlib -r requirements.txt\n"
             "  $env:AIRPODS_PYLIB = 'C:\\btlib'")

# --------------------------------------------------------------------------- constants
from continuity import APPLE, MODELS, CONTINUITY, COMPANIES, AIRPODS2 as AIRPODS2_MODEL  # noqa: E402

DEFAULT_ADDRESS = os.environ.get("AIRPODS_ADDRESS")  # Classic address of YOUR paired AirPods (optional)


def fmt_addr(a: int) -> str:
    return ":".join(f"{(a >> s) & 0xFF:02X}" for s in range(40, -8, -8))


def parse_addr(s: str) -> int:
    return int(s.replace(":", "").replace("-", ""), 16)


def now_iso() -> str:
    return dt.datetime.now().isoformat(timespec="milliseconds")


# --------------------------------------------------------------------------- Apple parsing
def apple_tlvs(data: bytes):
    """Split Apple manufacturer data (company ID already stripped by WinRT) into Continuity TLVs."""
    out, i = [], 0
    while i + 2 <= len(data):
        t, ln = data[i], data[i + 1]
        out.append((t, data[i:i + 2 + ln]))
        i += 2 + ln
    return out


def decode_pp(d: bytes):
    """Decode an AirPods-style Proximity Pairing TLV (type 0x07, length 0x19)."""
    if len(d) < 11 or d[0] != 0x07 or d[1] != 0x19:
        return None
    model = (d[3] << 8) | d[4]
    status = d[5]
    sender_left = bool(status & 0x20)
    s_nib, o_nib = d[6] >> 4, d[6] & 0x0F
    left, right = (s_nib, o_nib) if sender_left else (o_nib, s_nib)
    pct = lambda n: n * 10 if n <= 10 else None  # 15 = unknown / not visible
    return {
        "model_id": model, "model": MODELS.get(model, f"Unknown 0x{model:04X}"),
        "status": status, "left": pct(left), "right": pct(right), "case": pct(d[7] & 0x0F),
        "case_charging": bool((d[7] >> 4) & 0x4),
        "lid_byte": d[8], "lid_counter": d[8] & 0x07, "lid_closed_bit": bool(d[8] & 0x08),
        "color": d[9],
    }


def classify(mfr: dict):
    tags, pp, pp_other = [], None, None
    a = mfr.get(APPLE)
    if a is not None:
        for t, tlv in apple_tlvs(a):
            tags.append(CONTINUITY.get(t, f"0x{t:02X}"))
            if t == 0x07:
                dec = decode_pp(tlv)
                if dec:
                    pp = dec
                else:
                    pp_other = {"len": tlv[1] if len(tlv) > 1 else None, "hex": tlv.hex()}
    return tags, pp, pp_other


def make_record(device, adv, t0):
    mfr = {int(k): bytes(v) for k, v in (adv.manufacturer_data or {}).items()}
    tags, pp, pp_other = classify(mfr)
    rec = {
        "t": round(time.monotonic() - t0, 3), "ts": now_iso(), "addr": device.address,
        "rssi": adv.rssi, "name": adv.local_name or None,
        "mfr": {f"{k:04X}": v.hex() for k, v in mfr.items()},
        "uuids": list(adv.service_uuids or []), "tx": adv.tx_power,
    }
    try:
        raw = adv.platform_data[1]
        ev = raw.adv or raw.scan
        at = getattr(ev, "bluetooth_address_type", None)
        ty = getattr(ev, "advertisement_type", None)
        rec["addr_type"] = getattr(at, "name", None)
        rec["adv_type"] = getattr(ty, "name", None)
    except Exception:
        pass
    if tags:
        rec["apple"] = tags
    if pp:
        rec["pp"] = pp
    if pp_other:
        rec["pp_other"] = pp_other
    return rec


# --------------------------------------------------------------------------- summary / analysis
class Summary:
    def __init__(self):
        self.n = 0
        self.t_last = 0.0
        self.addrs = {}
        self.companies = collections.Counter()
        self.apple_types = collections.defaultdict(lambda: {"n": 0, "addrs": set(), "max": -999})
        self.pods = []          # all AirPods-format sightings
        self.pp_other = []      # 0x07 messages that are not AirPods-format

    def add(self, r):
        self.n += 1
        self.t_last = max(self.t_last, r["t"])
        a = self.addrs.setdefault(r["addr"], {"n": 0, "rssi": [], "names": set(), "cids": set(),
                                               "apple": set(), "first": r["t"], "last": r["t"],
                                               "addr_type": r.get("addr_type")})
        a["n"] += 1
        a["rssi"].append(r["rssi"])
        a["last"] = r["t"]
        if r.get("name"):
            a["names"].add(r["name"])
        for cid in r.get("mfr", {}):
            a["cids"].add(cid)
            self.companies[cid] += 1
        for tag in r.get("apple", []):
            a["apple"].add(tag)
            s = self.apple_types[tag]
            s["n"] += 1
            s["addrs"].add(r["addr"])
            s["max"] = max(s["max"], r["rssi"])
        if r.get("pp"):
            self.pods.append(r)
        if r.get("pp_other"):
            self.pp_other.append(r)

    def report(self, duration=None, mode=None):
        dur = duration if duration is not None else self.t_last
        p = print
        p("\n" + "=" * 78)
        p(f"BLE CAPTURE SUMMARY   duration {dur:.0f}s   mode {mode or '?'}   finished {now_iso()}")
        p("=" * 78)
        p(f"Advertisements received : {self.n}  ({self.n / max(dur, 1):.1f}/s)")
        p(f"Unique BLE addresses    : {len(self.addrs)}")
        p("\nManufacturer (company ID) frequency:")
        for cid, c in self.companies.most_common(10):
            p(f"  0x{cid}  {COMPANIES.get(int(cid, 16), ''):<10} {c:>7} adverts")
        p("\nApple Continuity message types (live radio evidence):")
        if not self.apple_types:
            p("  none")
        for tag, s in sorted(self.apple_types.items(), key=lambda kv: -kv[1]["n"]):
            p(f"  {tag:<17} {s['n']:>7} adverts  {len(s['addrs']):>4} addrs  strongest {s['max']} dBm")
        named = [(k, v) for k, v in self.addrs.items() if v["names"]]
        p("\nDevices broadcasting a name (scanner validation):")
        if not named:
            p("  none")
        for k, v in sorted(named, key=lambda kv: -max(kv[1]["rssi"]))[:20]:
            p(f"  {k}  {'/'.join(sorted(v['names']))[:28]:<28} n={v['n']:<5} "
              f"RSSI max {max(v['rssi'])} median {statistics.median(v['rssi']):.0f}")
        p("\nStrongest 12 addresses:")
        for k, v in sorted(self.addrs.items(), key=lambda kv: -max(kv[1]["rssi"]))[:12]:
            what = ",".join(sorted(v["apple"])) or ",".join(f"0x{c}" for c in sorted(v["cids"])) or "-"
            p(f"  {k}  max {max(v['rssi']):>4}  med {statistics.median(v['rssi']):>6.1f}  n={v['n']:<5} "
              f"{(v['addr_type'] or '')[:7]:<7} {what[:40]}")
        p("\nAirPods-format Proximity Pairing adverts (Apple 0x07, len 0x19):")
        if not self.pods:
            p("  NONE received.")
        else:
            by_addr = collections.defaultdict(list)
            for r in self.pods:
                by_addr[r["addr"]].append(r)
            for addr, rs in by_addr.items():
                d = rs[-1]["pp"]
                rss = [r["rssi"] for r in rs]
                p(f"  {addr}  {d['model']}  n={len(rs)}  first {rs[0]['ts'][11:19]} last {rs[-1]['ts'][11:19]}"
                  f"  RSSI {min(rss)}..{max(rss)}")
                p(f"     L {d['left']} R {d['right']} case {d['case']}  status 0x{d['status']:02X}"
                  f"  lid byte 0x{d['lid_byte']:02X} (closed-bit {d['lid_closed_bit']}, counter {d['lid_counter']})"
                  f"  raw {rs[-1]['mfr'].get('004C', '')}")
                bursts, cur = [], [rs[0]]
                for r in rs[1:]:
                    if r["t"] - cur[-1]["t"] > 5:
                        bursts.append(cur)
                        cur = []
                    cur.append(r)
                bursts.append(cur)
                p(f"     {len(bursts)} burst(s): " + "; ".join(
                    f"{b[0]['ts'][11:19]}-{b[-1]['ts'][11:19]} x{len(b)}" for b in bursts[:12]))
        a2 = [r for r in self.pods if r["pp"]["model_id"] == AIRPODS2_MODEL]
        p(f"\nVERDICT AirPods 2nd gen (model 0F 20): "
          f"{'DETECTED - ' + str(len(a2)) + ' adverts' if a2 else 'NOT DETECTED'} in {dur:.0f}s of scanning")
        if self.pp_other:
            p(f"\nOther type-0x07 messages (not AirPods format): {len(self.pp_other)} adverts from "
              f"{len({r['addr'] for r in self.pp_other})} addrs; e.g. len={self.pp_other[0]['pp_other']['len']} "
              f"{self.pp_other[0]['pp_other']['hex'][:40]}")
        p("=" * 78)


# --------------------------------------------------------------------------- scan
async def cmd_scan(args):
    os.makedirs(os.path.dirname(os.path.abspath(args.log)), exist_ok=True)
    t0 = time.monotonic()
    summ = Summary()
    f = open(args.log, "a", encoding="utf-8")
    seen_pods = set()

    def cb(device, adv):
        r = make_record(device, adv, t0)
        f.write(json.dumps(r) + "\n")
        summ.add(r)
        if r.get("pp"):
            key = (r["addr"], r["pp"]["status"], r["pp"]["lid_byte"])
            if key not in seen_pods:
                seen_pods.add(key)
                d = r["pp"]
                print(f"[{r['ts'][11:19]}] *** {d['model']} advert from {r['addr']} RSSI {r['rssi']} "
                      f"L{d['left']} R{d['right']} case{d['case']} lid 0x{d['lid_byte']:02X} "
                      f"raw {r['mfr'].get('004C')}", flush=True)

    scanner = BleakScanner(detection_callback=cb, scanning_mode=args.mode)
    print(f"[{now_iso()[11:19]}] BLE scan started (mode={args.mode}, "
          f"{'until Ctrl+C' if args.seconds <= 0 else str(args.seconds) + 's'}) -> {args.log}", flush=True)
    await scanner.start()
    try:
        nxt = 0
        while args.seconds <= 0 or time.monotonic() - t0 < args.seconds:
            await asyncio.sleep(1)
            el = time.monotonic() - t0
            if el >= nxt:
                nxt += args.status_every
                print(f"[{now_iso()[11:19]}] t={el:5.0f}s adverts={summ.n:<7} addrs={len(summ.addrs):<4} "
                      f"apple={sum(s['n'] for s in summ.apple_types.values()):<6} airpods-format={len(summ.pods)}",
                      flush=True)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await scanner.stop()
        f.close()
    summ.report(time.monotonic() - t0, args.mode)


def cmd_analyze(args):
    summ = Summary()
    with open(args.log, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                summ.add(json.loads(line))
    summ.report(None, "from log")


# --------------------------------------------------------------------------- classic (AEP watcher)
def _unbox(v):
    import winrt.system as ws
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    for fn in (ws.unbox_string, ws.unbox_boolean, ws.unbox_int32, ws.unbox_uint32, ws.unbox_int16,
               ws.unbox_uint16, ws.unbox_uint8, ws.unbox_int8, ws.unbox_int64, ws.unbox_uint64, ws.unbox_guid):
        try:
            return fn(v)
        except Exception:
            pass
    return repr(v)


def _props(props, keys):
    out = {}
    for k in keys:
        try:
            if props.has_key(k):
                out[k.split(".")[-1]] = _unbox(props.lookup(k))
        except Exception:
            pass
    return out


def cmd_classic(args):
    from winrt.windows.devices.enumeration import DeviceInformation, DeviceInformationKind
    classic = "{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}"
    le = "{bb7bb05e-5972-42b5-94fc-76eaa7084d49}"
    aqs = f'System.Devices.Aep.ProtocolId:="{classic}"'
    if args.le:
        aqs += f' OR System.Devices.Aep.ProtocolId:="{le}"'
    keys = ["System.Devices.Aep.DeviceAddress", "System.Devices.Aep.IsConnected", "System.Devices.Aep.IsPresent",
            "System.Devices.Aep.IsPaired", "System.Devices.Aep.SignalStrength", "System.Devices.Aep.ProtocolId",
            "System.Devices.Aep.Bluetooth.Cod.Major", "System.Devices.Aep.Bluetooth.Cod.Minor"]
    watcher = DeviceInformation.create_watcher(aqs, keys, DeviceInformationKind.ASSOCIATION_ENDPOINT)
    t0 = time.monotonic()
    lock = threading.Lock()
    devs = {}
    log = []
    done = {"t": None}

    def touch(dev_id, name, p, kind):
        t = round(time.monotonic() - t0, 2)
        with lock:
            d = devs.setdefault(dev_id, {"name": name, "first": t, "events": 0, "signal": [], "props": {}})
            if name:
                d["name"] = name
            d["events"] += 1
            d["props"].update(p)
            if p.get("SignalStrength") is not None:
                d["signal"].append((t, p["SignalStrength"]))
            log.append((t, kind, d["name"], p))

    watcher.add_added(lambda s, info: touch(info.id, info.name, _props(info.properties, keys), "added"))
    watcher.add_updated(lambda s, upd: touch(upd.id, None, _props(upd.properties, keys), "updated"))
    watcher.add_removed(lambda s, upd: touch(upd.id, None, {"IsPresent": False}, "removed"))
    watcher.add_enumeration_completed(lambda s, o: done.__setitem__("t", round(time.monotonic() - t0, 2)))
    print(f"[{now_iso()[11:19]}] Classic{' + LE' if args.le else ''} discovery (AEP watcher) for {args.seconds}s ...",
          flush=True)
    watcher.start()
    try:
        time.sleep(args.seconds)
    finally:
        try:
            watcher.stop()
        except Exception:
            pass
    time.sleep(0.5)
    print(f"Initial enumeration completed at t={done['t']}s; {len(devs)} endpoints; {len(log)} events\n")
    rows = []
    for dev_id, d in devs.items():
        p = d["props"]
        proto = "LE" if le[1:9] in str(p.get("ProtocolId", "")).lower() or "BluetoothLE#" in dev_id else "Classic"
        # Windows replays a cached SignalStrength/IsPresent from its device store at t~0 (verified on
        # this PC: paired LE mice show -32 dBm with IsPresent=False). Only readings that arrive after
        # the first second (i.e. from an actual inquiry/scan) count as live radio evidence.
        sig = [s for t, s in d["signal"] if t >= 1.0]
        cached = [s for t, s in d["signal"] if t < 1.0]
        live = bool(sig)
        if not live:
            sig = cached
        if args.classic_only_table and proto != "Classic":
            continue
        rows.append((not live, -(max(sig) if sig else -999), proto, d["name"] or "", p.get("DeviceAddress", ""),
                     p.get("IsPaired"), p.get("IsConnected"), p.get("IsPresent"), sig, d["first"], d["events"]))
    print(f"{'evidence':<8} {'proto':<7} {'name':<28} {'address':<18} paired conn present  signal(dBm)       first  ev")
    for nolive, _, proto, name, addr, paired, conn, pres, sig, first, ev in sorted(rows)[:args.max_rows]:
        s = f"{max(sig)}..{min(sig)} n={len(sig)}" if sig else "-"
        print(f"{'LIVE' if not nolive else 'cache':<8} {proto:<7} {name[:28]:<28} {addr:<18} "
              f"{str(paired)[:5]:<6} {str(conn)[:5]:<5} {str(pres)[:5]:<7} {s:<17} {first:>5} {ev:>3}")
    print(f"  ({sum(1 for r in rows if not r[0])} LIVE / {sum(1 for r in rows if r[0])} cache-only endpoints)")
    if not args.address:
        print("\n(Pass --address XX:XX:XX:XX:XX:XX to get a LIVE/cache verdict for one device.)")
        return _classic_events(args, log)
    tgt = args.address.upper().replace("-", ":").lower()
    hit = [r for r in rows if str(r[4]).lower() == tgt]
    print(f"\nTarget {args.address.upper()}: " + (
        "no endpoint reported" if not hit else
        f"{'LIVE radio reading ' + str(hit[0][8]) if not hit[0][0] else 'CACHE ONLY (store value ' + str(hit[0][8]) + ' replayed at enumeration; no live reading)'}"
        f"; IsPresent={hit[0][7]} IsConnected={hit[0][6]}"))
    _classic_events(args, log)


def _classic_events(args, log):
    if args.events:
        print("\nEvent log:")
        for t, kind, name, p in log:
            print(f"  t={t:>6} {kind:<8} {str(name)[:28]:<28} {p}")


# --------------------------------------------------------------------------- probe (paging + reconnect)
KSCATEGORY_AUDIO = "6994AD04-93EF-11D0-A3CC-00A0C9223196"
KSPROPSETID_BTAUDIO = "7FA06C40-B8F6-4C7E-8556-E8C33A12E54D"
A2DP_UUID = "0000110b-0000-1000-8000-00805f9b34fb"
MMDEV_RENDER = r"SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render"
PKEY_PARENT = "{b3f8fa53-0004-438e-9003-51a46e139bfc},2"
ENDPOINT_STATES = {1: "ACTIVE(connected)", 2: "DISABLED", 4: "NOTPRESENT", 8: "UNPLUGGED(disconnected)"}


def endpoint_state(addr: int):
    """Read-only: DeviceState of the A2DP 'Headphones' render endpoint for this BT address."""
    import winreg
    a = f"{addr:012x}"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, MMDEV_RENDER) as eps:
        for i in range(winreg.QueryInfoKey(eps)[0]):
            k = winreg.EnumKey(eps, i)
            try:
                with winreg.OpenKey(eps, k + r"\Properties") as pr:
                    parent = str(winreg.QueryValueEx(pr, PKEY_PARENT)[0]).lower()
                if A2DP_UUID in parent and a in parent:
                    with winreg.OpenKey(eps, k) as ep:
                        return winreg.QueryValueEx(ep, "DeviceState")[0]
            except OSError:
                continue
    return None


def _ks_paths():
    import uuid
    import ctypes.wintypes as w

    class GUID(ctypes.Structure):
        _fields_ = [("b", ctypes.c_ubyte * 16)]

    class SPDID(ctypes.Structure):
        _fields_ = [("cbSize", w.DWORD), ("guid", GUID), ("flags", w.DWORD), ("reserved", ctypes.c_void_p)]

    sa = ctypes.WinDLL("setupapi", use_last_error=True)
    sa.SetupDiGetClassDevsW.restype = ctypes.c_void_p
    sa.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), w.LPCWSTR, w.HWND, w.DWORD]
    sa.SetupDiEnumDeviceInterfaces.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(GUID), w.DWORD,
                                               ctypes.POINTER(SPDID)]
    sa.SetupDiGetDeviceInterfaceDetailW.argtypes = [ctypes.c_void_p, ctypes.POINTER(SPDID), ctypes.c_void_p,
                                                    w.DWORD, ctypes.POINTER(w.DWORD), ctypes.c_void_p]
    sa.SetupDiDestroyDeviceInfoList.argtypes = [ctypes.c_void_p]
    g = GUID()
    ctypes.memmove(g.b, uuid.UUID(KSCATEGORY_AUDIO).bytes_le, 16)
    h = sa.SetupDiGetClassDevsW(ctypes.byref(g), None, None, 0x12)  # DIGCF_PRESENT | DIGCF_DEVICEINTERFACE
    paths = []
    try:
        i = 0
        while True:
            d = SPDID(cbSize=ctypes.sizeof(SPDID))
            if not sa.SetupDiEnumDeviceInterfaces(h, None, ctypes.byref(g), i, ctypes.byref(d)):
                break
            need = w.DWORD()
            sa.SetupDiGetDeviceInterfaceDetailW(h, ctypes.byref(d), None, 0, ctypes.byref(need), None)
            buf = ctypes.create_string_buffer(need.value)
            ctypes.cast(buf, ctypes.POINTER(w.DWORD))[0] = 8 if ctypes.sizeof(ctypes.c_void_p) == 8 else 6
            if sa.SetupDiGetDeviceInterfaceDetailW(h, ctypes.byref(d), buf, need, None, None):
                paths.append(ctypes.wstring_at(ctypes.addressof(buf) + 4))
            i += 1
    finally:
        sa.SetupDiDestroyDeviceInfoList(h)
    return paths


def ks_oneshot(addr: int, prop_id: int):
    """KSPROPERTY_ONESHOT_RECONNECT (0) / DISCONNECT (1) on the device's A2DP KS filter."""
    import uuid
    import ctypes.wintypes as w
    a = f"{addr:012x}"
    path = next((p for p in _ks_paths() if A2DP_UUID in p.lower() and a in p.lower()), None)
    if not path:
        raise RuntimeError("no A2DP KS interface for this address (device not paired as headphones?)")

    class KSP(ctypes.Structure):
        _fields_ = [("set", ctypes.c_ubyte * 16), ("id", w.ULONG), ("flags", w.ULONG)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = w.HANDLE
    k32.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, ctypes.c_void_p, w.DWORD, w.DWORD, w.HANDLE]
    k32.DeviceIoControl.argtypes = [w.HANDLE, w.DWORD, ctypes.c_void_p, w.DWORD, ctypes.c_void_p, w.DWORD,
                                    ctypes.POINTER(w.DWORD), ctypes.c_void_p]
    k32.CloseHandle.argtypes = [w.HANDLE]
    h = k32.CreateFileW(path, 0xC0000000, 3, None, 3, 0, None)
    if h in (None, w.HANDLE(-1).value):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        prop = KSP()
        ctypes.memmove(prop.set, uuid.UUID(KSPROPSETID_BTAUDIO).bytes_le, 16)
        prop.id, prop.flags = prop_id, 1  # KSPROPERTY_TYPE_GET
        ret = w.DWORD()
        if not k32.DeviceIoControl(h, 0x002F0003, ctypes.byref(prop), ctypes.sizeof(prop), None, 0,
                                   ctypes.byref(ret), None):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        k32.CloseHandle(h)
    return path


def chirp_wav(seconds=0.25, f0=1800, f1=3600, rate=22050, vol=0.6):
    n = int(seconds * rate)
    frames = bytearray()
    for i in range(n):
        f = f0 + (f1 - f0) * i / n
        frames += struct.pack("<h", int(vol * 32767 * math.sin(2 * math.pi * f * i / rate)))
    buf = io.BytesIO()
    import wave
    with wave.open(buf, "wb") as wv:
        wv.setnchannels(1)
        wv.setsampwidth(2)
        wv.setframerate(rate)
        wv.writeframes(bytes(frames))
    return buf.getvalue()


async def cmd_probe(args):
    from winrt.windows.devices.bluetooth import BluetoothDevice, BluetoothCacheMode
    if not args.address:
        sys.exit("probe needs the Classic address of a PAIRED device: --address XX:XX:XX:XX:XX:XX "
                 "(list paired devices with: python airpods_locator.py classic)")
    addr = parse_addr(args.address)
    print(f"[{now_iso()[11:19]}] Probe target {fmt_addr(addr)}")
    dev = await BluetoothDevice.from_bluetooth_address_async(addr)
    if dev is None:
        print("  Windows has no device object for this address (not paired / never seen).")
        return
    paired = None
    try:
        paired = dev.device_information.pairing.is_paired
    except Exception:
        pass
    print(f"  cached record: name='{dev.name}' paired={paired} link={dev.connection_status.name} "
          f"CoD=0x{dev.class_of_device.raw_value:06X}")
    t0 = time.monotonic()
    changes = []
    tok = dev.add_connection_status_changed(
        lambda s, a: changes.append((round(time.monotonic() - t0, 2), s.connection_status.name)))
    st = endpoint_state(addr)
    if st is not None:
        print(f"  audio endpoint state now: {ENDPOINT_STATES.get(st, st)}")
    for i in range(args.attempts):
        t = time.monotonic()
        try:
            r = await asyncio.wait_for(_await(dev.get_rfcomm_services_async(
                BluetoothCacheMode.UNCACHED)), timeout=40)
            err, n = r.error.name, len(list(r.services))
        except asyncio.TimeoutError:
            err, n = "TIMEOUT(40s)", None
        except Exception as e:
            err, n = f"EXC {type(e).__name__}: {e}", None
        el = time.monotonic() - t
        # 5.12 s = Bluetooth default page timeout (8192 slots x 0.625 ms): SUCCESS with 0 services
        # after ~5.1 s means the page went unanswered (validated against paired controls).
        verdict = ("RESPONDED to page (awake & in range)" if (err == "SUCCESS" and n) else
                   "no response (page timeout)" if 4.8 <= el <= 5.6 else "no response")
        print(f"  [{now_iso()[11:19]}] page/SDP attempt {i + 1}/{args.attempts}: result={err} services={n} "
              f"in {el:.1f}s -> {verdict}; link={dev.connection_status.name}", flush=True)
        if i < args.attempts - 1:
            await asyncio.sleep(args.interval)
    if args.reconnect:
        before = endpoint_state(addr)
        print(f"  [{now_iso()[11:19]}] reconnect request (A2DP one-shot, same as Settings > Connect); "
              f"endpoint before: {ENDPOINT_STATES.get(before, before)}", flush=True)
        try:
            ks_oneshot(addr, 0)
            print("    request accepted by driver; watching endpoint state ...", flush=True)
        except Exception as e:
            print(f"    request failed: {e}")
        last, connected = before, False
        end = time.monotonic() + args.wait
        while time.monotonic() < end:
            s = endpoint_state(addr)
            if s != last:
                print(f"    [{now_iso()[11:19]}] endpoint -> {ENDPOINT_STATES.get(s, s)}", flush=True)
                last = s
            if s == 1:
                connected = True
                break
            await asyncio.sleep(0.25)
        print(f"    result after {args.wait}s: {'CONNECTED - device is awake and in range' if connected else 'not connected'}"
              f"; link={dev.connection_status.name}")
        if connected and args.tone:
            import winsound
            print("    playing locator chirps on the default output (should be the AirPods now) ...")
            w = chirp_wav()
            for _ in range(args.tone):
                winsound.PlaySound(w, winsound.SND_MEMORY)
                time.sleep(0.4)
    dev.remove_connection_status_changed(tok)
    if changes:
        print(f"  link status changes during probe: {changes}")
    dev.close()


async def _await(op):
    return await op


# --------------------------------------------------------------------------- monitor
class Track:
    def __init__(self):
        self.samples = collections.deque(maxlen=400)
        self.hist = collections.deque(maxlen=60)
        self.ema = None
        self.last_rec = None

    def add(self, t, rssi, rec):
        self.samples.append((t, rssi))
        self.last_rec = rec
        recent = [r for (ts, r) in self.samples if t - ts <= 8][-7:]
        med = statistics.median(recent)
        self.ema = med if self.ema is None else 0.35 * med + 0.65 * self.ema


def proximity(r):
    if r >= -55:
        return "VERY CLOSE (<~1 m)"
    if r >= -65:
        return "CLOSE (~1-3 m, same room)"
    if r >= -75:
        return "NEAR (same / next room)"
    if r >= -85:
        return "FAR (another room)"
    return "VERY FAR / through walls"


def bar(r, width=40):
    x = max(0.0, min(1.0, (r + 100) / 65))
    return "#" * int(x * width) + "." * (width - int(x * width))


def matcher(target):
    t = target.lower()
    if t == "airpods2":
        return lambda r: bool(r.get("pp")) and r["pp"]["model_id"] == AIRPODS2_MODEL
    if t == "airpods":
        return lambda r: bool(r.get("pp"))
    if t == "apple":
        return lambda r: bool(r.get("apple"))
    if t.startswith("apple:"):
        tag = t.split(":", 1)[1]
        return lambda r: any(tag == x.lower() for x in r.get("apple", []))
    if t.startswith("addr:"):
        a = t.split(":", 1)[1].upper()
        return lambda r: r["addr"].upper() == a
    if t.startswith("name:"):
        s = t.split(":", 1)[1]
        return lambda r: s in (r.get("name") or "").lower()
    sys.exit(f"unknown target {target}")


async def cmd_monitor(args):
    match = matcher(args.target)
    tracks = {}
    t0 = time.monotonic()
    state = {"best": None, "fresh": False, "total": 0}
    f = open(args.log, "a", encoding="utf-8") if args.log else None

    def cb(device, adv):
        state["total"] += 1
        r = make_record(device, adv, t0)
        if not match(r):
            return
        tr = tracks.setdefault(r["addr"], Track())
        tr.add(r["t"], r["rssi"], r)
        if f:
            f.write(json.dumps(r) + "\n")

    stop = threading.Event()
    if args.beep:
        import winsound

        def beeper():
            while not stop.is_set():
                b = state["best"]
                if b is None or not state["fresh"]:
                    time.sleep(0.3)
                    continue
                x = max(0.0, min(1.0, (b + 95) / 55))
                winsound.Beep(int(600 + 1600 * x), 50)
                time.sleep(1.2 - 1.1 * x)
        threading.Thread(target=beeper, daemon=True).start()

    scanner = BleakScanner(detection_callback=cb, scanning_mode=args.mode)
    await scanner.start()
    tty = sys.stdout.isatty() and not args.plain
    try:
        last_print = -1
        while args.seconds <= 0 or time.monotonic() - t0 < args.seconds:
            await asyncio.sleep(0.5)
            now = time.monotonic() - t0
            fresh = [(a, tr) for a, tr in tracks.items() if now - tr.samples[-1][0] <= args.stale]
            fresh.sort(key=lambda kv: -kv[1].ema)
            state["best"] = fresh[0][1].ema if fresh else None
            state["fresh"] = bool(fresh)
            lines = [f"AirPods locator  target={args.target}  mode={args.mode}  t={now:5.0f}s  "
                     f"adverts heard={state['total']}  matching addrs={len(tracks)}  {dt.datetime.now():%H:%M:%S}",
                     "-" * 96]
            if not fresh:
                ago = min((now - tr.samples[-1][0] for tr in tracks.values()), default=None)
                lines.append("  searching... no matching advertisement in the last "
                             f"{args.stale}s" + (f" (last one {ago:.0f}s ago)" if ago is not None else " (none yet)"))
            for a, tr in fresh[:6]:
                cur = tr.ema
                tr.hist.append((now, cur))
                old = next((v for (ts, v) in tr.hist if now - ts <= 6), cur)
                d = cur - old
                trend = "^ warmer" if d > 2 else ("v colder" if d < -2 else "= steady")
                pp = tr.last_rec.get("pp") or {}
                extra = (f"L{pp.get('left')} R{pp.get('right')} case{pp.get('case')} lid0x{pp.get('lid_byte', 0):02X}"
                         if pp else (tr.last_rec.get("name") or ",".join(tr.last_rec.get("apple", []))))
                lines.append(f"  {a}  {cur:6.1f} dBm  [{bar(cur)}]  {proximity(cur):<26} {trend}")
                lines.append(f"      raw {tr.samples[-1][1]} dBm, {len(tr.samples)} pkts, "
                             f"last {now - tr.samples[-1][0]:.1f}s ago   {extra}")
            if tty:
                sys.stdout.write("\x1b[H\x1b[J" + "\n".join(lines) + "\n")
                sys.stdout.flush()
            elif int(now) != last_print and int(now) % args.print_every == 0:
                last_print = int(now)
                print(" | ".join(x.strip() for x in lines[2:]) if fresh else
                      f"[{dt.datetime.now():%H:%M:%S}] t={now:.0f}s {lines[2].strip()}", flush=True)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        stop.set()
        await scanner.stop()
        if f:
            f.close()
    print(f"\nMonitor stopped. Matching addresses seen: {len(tracks)}")
    for a, tr in tracks.items():
        rs = [r for _, r in tr.samples]
        print(f"  {a}: {len(rs)} pkts, RSSI {min(rs)}..{max(rs)}, last smoothed {tr.ema:.1f}")


# --------------------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")

    s = sub.add_parser("scan", help="continuous BLE capture + summary")
    s.add_argument("--seconds", type=float, default=120, help="0 = until Ctrl+C")
    s.add_argument("--mode", choices=["passive", "active"], default="passive")
    s.add_argument("--log", default=os.path.join("captures", f"scan-{stamp}.jsonl"))
    s.add_argument("--status-every", type=int, default=30)

    c = sub.add_parser("classic", help="Classic (+LE) discovery via Windows AEP watcher")
    c.add_argument("--seconds", type=float, default=40)
    c.add_argument("--le", action="store_true", help="include BLE association endpoints")
    c.add_argument("--events", action="store_true", help="print every watcher event")
    c.add_argument("--classic-only-table", action="store_true", help="hide LE rows in the table")
    c.add_argument("--max-rows", type=int, default=40)
    c.add_argument("--address", default=DEFAULT_ADDRESS, help="report LIVE/cache verdict for this address")

    p = sub.add_parser("probe", help="page / reconnect a paired device (default: the AirPods)")
    p.add_argument("--address", default=DEFAULT_ADDRESS, help="Classic address of a paired device (env AIRPODS_ADDRESS)")
    p.add_argument("--attempts", type=int, default=3)
    p.add_argument("--interval", type=float, default=5)
    p.add_argument("--reconnect", action="store_true", help="also send the A2DP one-shot reconnect request")
    p.add_argument("--wait", type=float, default=15, help="seconds to watch for the connection after reconnect")
    p.add_argument("--tone", type=int, default=0, help="if it connects, play N locator chirps through it")

    m = sub.add_parser("monitor", help="live RSSI proximity indicator")
    m.add_argument("--target", default="airpods2",
                   help="airpods2 | airpods | apple | apple:<type> | addr:<AA:BB:..> | name:<substr>")
    m.add_argument("--mode", choices=["passive", "active"], default="passive")
    m.add_argument("--seconds", type=float, default=0, help="0 = until Ctrl+C")
    m.add_argument("--stale", type=float, default=10, help="seconds before a target counts as lost")
    m.add_argument("--beep", action="store_true", help="Geiger-style beeps: faster/higher = closer")
    m.add_argument("--plain", action="store_true", help="line output instead of a live screen")
    m.add_argument("--print-every", type=int, default=2)
    m.add_argument("--log", default=os.path.join("captures", f"monitor-{stamp}.jsonl"))

    a = sub.add_parser("analyze", help="summarize a JSONL capture")
    a.add_argument("log")

    args = ap.parse_args()
    if args.cmd == "scan":
        asyncio.run(cmd_scan(args))
    elif args.cmd == "classic":
        cmd_classic(args)
    elif args.cmd == "probe":
        asyncio.run(cmd_probe(args))
    elif args.cmd == "monitor":
        if args.log:
            os.makedirs(os.path.dirname(os.path.abspath(args.log)), exist_ok=True)
        asyncio.run(cmd_monitor(args))
    elif args.cmd == "analyze":
        cmd_analyze(args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
