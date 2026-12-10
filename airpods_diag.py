#!/usr/bin/env python3
"""
airpods_diag.py - guided AirPods DIAGNOSTIC mode (unfiltered, nothing simulated).

Goal: prove whether this PC can see a known, physically present REFERENCE pair of AirPods
(any model you own) in each case state, and find where a pipeline loses them.

Engines, side by side in one process:
  raw      pywinrt BluetoothLEAdvertisementWatcher, bypassing bleak. Every manufacturer
           section and data section of every advertisement is logged - no merging, no
           model or length filter. Scan mode switchable PASSIVE / ACTIVE.
  bleak    the original monitor pipeline (bleak 3.1.0 + airpods_locator.classify), passive,
           as a cross-check that exposes parser / merge false negatives.
  classic  Windows AEP watcher, started only during the pairing-mode step.

Apple classes (raw engine):
  AIRPODS-07  Continuity type 0x07 (proximity pairing): ANY length, ANY model (unknown shown raw)
  FINDMY-12   type 0x12 (Find My offline finding: newer AirPods, AirTag, iPhone, Watch ...)
  UNKNOWN     Apple type not in the documented list (e.g. 0x16)
  ANOMALY     a TLV that declares more bytes than the packet carries (parser-error detector)
RSSI -127 is a Windows 'no valid reading' sentinel and is excluded from all statistics.
All logs are NEW files (captures/diag-<time>-*); existing captures are never modified.

Usage:  python airpods_diag.py                      live, guided 8-step test
        python airpods_diag.py --replay FILE [--replay-from S] [--mute]
                                                    replay a recorded capture (no radio used)
"""
import asyncio
import collections
import ctypes
import datetime as dt
import json
import os
import queue
import statistics
import sys
import threading
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
LOGDIR = os.path.join(HERE, "captures")
os.makedirs(LOGDIR, exist_ok=True)
STAMP = dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def P(s):
    return os.path.join(LOGDIR, f"diag-{STAMP}-{s}")


if sys.stderr is None or os.path.basename(sys.executable).lower() == "pythonw.exe":
    sys.stderr = open(P("err.txt"), "a", encoding="utf-8", buffering=1)
    sys.stdout = sys.stderr

import airpods_locator as al  # noqa: E402
from bleak import BleakScanner  # noqa: E402
import tkinter as tk  # noqa: E402
import winsound  # noqa: E402

RAW_LOG, RESULTS, STEPLOG = P("raw.jsonl"), P("results.json"), P("steps.log")
STATUS = os.path.join(LOGDIR, "diag-status.json")
KNOWN_TYPES = set(al.CONTINUITY)
RANK = {"APPLE": 0, "UNKNOWN": 1, "FINDMY-12": 2, "AIRPODS-07": 3}
BG, FG, PANEL = "#111418", "#e8e8e8", "#1a1e24"
GREEN, AMBER, GREY, RED, BLUE = "#1db954", "#f0a500", "#4a5058", "#d64545", "#3b82f6"


def valid(r):
    return r is not None and -126 <= r < 0


# ----------------------------------------------------------------------------- parsing
def parse_apple(payload: bytes):
    tlvs, anomalies, i = [], [], 0
    while i < len(payload):
        if i + 2 > len(payload):
            anomalies.append(f"dangling byte at offset {i}")
            break
        t, ln = payload[i], payload[i + 1]
        body = payload[i + 2:i + 2 + ln]
        if len(body) < ln:
            anomalies.append(f"type 0x{t:02X} declares {ln} B but has {len(body)}")
        tlvs.append((t, ln, body))
        i += 2 + ln
    return tlvs, anomalies


def describe(tlvs):
    info = {"c07": False, "cfm": False, "unk": [], "detail": []}
    for t, ln, body in tlvs:
        if t == 0x07:
            info["c07"] = True
            if len(body) >= 3:
                mid = (body[1] << 8) | body[2]
                name = al.MODELS.get(mid) or f"UNKNOWN model {body[1]:02X} {body[2]:02X}"
            else:
                mid, name = None, "short 0x07 (no model bytes)"
            info.update(model=name, model_id=mid, len07=ln)
            info["detail"].append(f"0x07 len {ln}: {name}")
        elif t == 0x12:
            info["cfm"] = True
            st = body[0] if body else None
            kind = "short" if ln == 2 else "full" if ln == 0x19 else f"len {ln}"
            info["fm"] = f"{kind} status 0x{st:02X}" if st is not None else kind
            info["detail"].append("FindMy " + info["fm"])
        elif t not in KNOWN_TYPES:
            info["unk"].append(t)
            info["detail"].append(f"UNKNOWN 0x{t:02X} len {ln}")
        else:
            info["detail"].append(al.CONTINUITY[t])
    return info


# ----------------------------------------------------------------------------- engines
class Engines:
    CLASSIC_KEYS = ["System.Devices.Aep.DeviceAddress", "System.Devices.Aep.IsPaired",
                    "System.Devices.Aep.IsPresent", "System.Devices.Aep.SignalStrength",
                    "System.Devices.Aep.Bluetooth.Cod.Major", "System.Devices.Aep.Bluetooth.Cod.Minor"]

    def __init__(self, q, t0):
        self.q, self.t0 = q, t0
        self.loop = None
        self.watcher = None
        self.mode = "passive"
        self.bleak_ok = False
        self.classic = None
        self.raw_last = None
        self.raw_restarts = 0
        self.raw_stop_reason = None
        self.msg = "starting engines..."
        self.stop = threading.Event()

    def thread(self):
        try:
            asyncio.run(self._main())
        except Exception:
            traceback.print_exc()
            self.msg = "ENGINE CRASHED - see err log"

    async def _main(self):
        self.loop = asyncio.get_running_loop()
        self._start_raw(self.mode)
        bleak = None
        try:
            bleak = BleakScanner(detection_callback=self._on_bleak, scanning_mode="passive")
            await bleak.start()
            self.bleak_ok = True
        except Exception as e:
            print("bleak start failed:", e)
        while not self.stop.is_set():
            await asyncio.sleep(0.5)
            if self.raw_last and time.monotonic() - self.raw_last > 30:
                self.raw_restarts += 1
                self.q.put({"eng": "marker", "event": "raw_restart", "t": self.rel(), "ts": al.now_iso()})
                self._start_raw(self.mode)
        try:
            self.watcher.stop()
        except Exception:
            pass
        if bleak:
            try:
                await bleak.stop()
            except Exception:
                pass

    def rel(self):
        return round(time.monotonic() - self.t0, 3)

    def _start_raw(self, mode):
        from winrt.windows.devices.bluetooth.advertisement import (BluetoothLEAdvertisementWatcher,
                                                                    BluetoothLEScanningMode)
        if self.watcher is not None:
            try:
                self.watcher.stop()
            except Exception:
                pass
        w = BluetoothLEAdvertisementWatcher()
        w.scanning_mode = BluetoothLEScanningMode.ACTIVE if mode == "active" else BluetoothLEScanningMode.PASSIVE
        try:
            w.allow_extended_advertisements = True
        except Exception:
            pass
        w.add_received(self._on_raw)
        w.add_stopped(self._on_raw_stopped)
        w.start()
        self.watcher, self.mode, self.raw_last = w, mode, time.monotonic()
        self.msg = f"raw WinRT watcher {mode.upper()} + bleak passive" + ("" if self.bleak_ok or True else "")
        self.q.put({"eng": "marker", "event": "raw_mode", "mode": mode, "t": self.rel(), "ts": al.now_iso()})

    def set_mode(self, mode):
        if self.loop:
            self.loop.call_soon_threadsafe(self._start_raw, mode)

    def _on_raw_stopped(self, sender, args):
        self.raw_stop_reason = str(getattr(getattr(args, "error", None), "name", getattr(args, "error", "")))
        self.q.put({"eng": "marker", "event": "raw_stopped", "error": self.raw_stop_reason, "t": self.rel(),
                    "ts": al.now_iso()})

    def _on_raw(self, sender, a):
        try:
            self.raw_last = time.monotonic()
            adv = a.advertisement
            rec = {"eng": "raw", "mode": self.mode, "t": self.rel(), "ts": al.now_iso(),
                   "addr": al.fmt_addr(a.bluetooth_address), "rssi": a.raw_signal_strength_in_dbm,
                   "adv_type": getattr(a.advertisement_type, "name", str(a.advertisement_type)),
                   "mfr": [[f"{m.company_id:04X}", bytes(m.data).hex()] for m in adv.manufacturer_data],
                   "sec": [[f"{s.data_type:02X}", bytes(s.data).hex()] for s in adv.data_sections],
                   "name": adv.local_name or None}
            for k in ("bluetooth_address_type", "is_scan_response", "is_connectable"):
                v = getattr(a, k, None)
                if v is not None:
                    rec[k] = getattr(v, "name", v)
            self.q.put(rec)
        except Exception:
            traceback.print_exc()

    def _on_bleak(self, device, adv):
        try:
            r = al.make_record(device, adv, self.t0)
            if r.get("apple"):
                self.q.put({"eng": "bleak", "t": r["t"], "ts": r["ts"], "addr": r["addr"], "rssi": r["rssi"],
                            "apple": r["apple"], "pp": bool(r.get("pp")), "ppo": bool(r.get("pp_other")),
                            "model": (r.get("pp") or {}).get("model")})
        except Exception:
            traceback.print_exc()

    def start_classic(self):
        if self.loop:
            self.loop.call_soon_threadsafe(self._start_classic)

    def stop_classic(self):
        if self.loop:
            self.loop.call_soon_threadsafe(self._stop_classic)

    def _start_classic(self):
        try:
            from winrt.windows.devices.enumeration import DeviceInformation, DeviceInformationKind
            aqs = 'System.Devices.Aep.ProtocolId:="{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}"'
            w = DeviceInformation.create_watcher(aqs, self.CLASSIC_KEYS, DeviceInformationKind.ASSOCIATION_ENDPOINT)
            c0 = time.monotonic()

            def push(kind, dev_id, name, props):
                self.q.put({"eng": "classic", "kind": kind, "t": self.rel(), "ts": al.now_iso(),
                            "since_start": round(time.monotonic() - c0, 2), "id": dev_id, "name": name,
                            "props": {k: (v if isinstance(v, (int, bool, str, type(None))) else str(v))
                                      for k, v in props.items()}})
            w.add_added(lambda s, i: push("added", i.id, i.name, al._props(i.properties, self.CLASSIC_KEYS)))
            w.add_updated(lambda s, u: push("updated", u.id, None, al._props(u.properties, self.CLASSIC_KEYS)))
            w.start()
            self.classic = w
        except Exception:
            traceback.print_exc()

    def _stop_classic(self):
        if self.classic is not None:
            try:
                self.classic.stop()
            except Exception:
                pass
            self.classic = None


# ----------------------------------------------------------------------------- steps
NEAR_FAR = [("Hold the AirPods NEXT TO the laptop", 15), ("Move to about 1 m from the laptop", 15),
            ("Move to about 3 m from the laptop", 15), ("Go to ANOTHER ROOM (close the door if you can)", 20),
            ("Come BACK and hold them next to the laptop", 15)]
STEPS = [
    dict(key="baseline", title="Step 1 of 8 - Baseline (reference AirPods far away)", secs=40,
         instr="Put the reference AirPods with the case CLOSED in another room, as far from the laptop as you can. "
               "Leave your iPhone where it normally is. Come back, click Start, and wait.",
         expect="Records the ambient Apple traffic so new signals can be attributed later."),
    dict(key="closed_near", title="Step 2 of 8 - Closed case next to the laptop", secs=60,
         instr="Fetch the reference AirPods. Lay the CLOSED case directly on the laptop palm rest. Do not open it. "
               "Click Start.",
         expect="0x07 packets are not expected from a closed case. Newer AirPods may send Find My (0x12) beacons."),
    dict(key="open", title="Step 3 of 8 - Open the lid, earbuds inside", secs=30,
         instr="Open the lid and keep it open, earbuds inside, case next to the laptop. Your iPhone may show a "
               "battery card - that's fine. Click Start right after opening.",
         expect="0x07 proximity-pairing packets ARE expected here. This is the key detection test."),
    dict(key="buds_out", title="Step 4 of 8 - Take both earbuds out", secs=30,
         instr="Take both earbuds out of the case and hold them (and the open case) next to the laptop. Click Start.",
         expect="0x07 packets from the earbuds are expected."),
    dict(key="closed_after", title="Step 5 of 8 - Earbuds back in, lid CLOSED", secs=60,
         instr="Put both earbuds back and CLOSE the lid, case next to the laptop. Click Start immediately after "
               "closing.",
         expect="Measures how long advertising continues after the lid closes."),
    dict(key="pairing", title="Step 6 of 8 - Pairing mode (do NOT pair)", secs=45, classic=True,
         instr="Open the lid, earbuds inside. Enter pairing mode: press and hold the button on the back of the case "
               "ONLY until the light flashes WHITE (about 3-5 s), then let go. No button? Double-tap the front of "
               "the case. NEVER hold for 15 s - that resets them. If an amber light appears, stop. Dismiss any "
               "'pair' pop-up on Windows or the iPhone. Click Start once the light flashes white. "
               "(Skip this step if unsure.)",
         expect="0x07 packets plus a discoverable Classic Bluetooth device."),
    dict(key="move_open", title="Step 7 of 8 - Distance test, lid OPEN", stages=NEAR_FAR,
         instr="Close the lid briefly to leave pairing mode, then OPEN it again and keep it open for this whole step "
               "(earbuds inside). The laptop stays put; you carry the AirPods. Follow the big prompt - a double "
               "beep means 'next position'; a low chime means the step is done.",
         expect="RSSI should drop with distance and recover when you come back."),
    dict(key="move_closed", title="Step 8 of 8 - Distance test, lid CLOSED", stages=NEAR_FAR,
         instr="Same walk with the lid CLOSED the whole time. Tests whether a closed case can be tracked at all "
               "(via Find My beacons, if the reference model sends them).",
         expect="If any beacon belongs to the reference AirPods, its RSSI follows the walk."),
]
for s in STEPS:
    s["total"] = sum(d for _, d in s["stages"]) if "stages" in s else s["secs"]


class Sender:
    def __init__(self, addr, t):
        self.addr, self.first, self.last, self.n = addr, t, t, 0
        self.samples = collections.deque(maxlen=300)
        self.cls, self.detail, self.raw = "APPLE", "", ""
        self.max, self.max_ts = None, None

    def add(self, t, rssi, cls, detail, raw, ts):
        self.last = t
        self.n += 1
        self.raw, self.detail = raw, detail
        if RANK[cls] >= RANK[self.cls]:
            self.cls = cls
        if valid(rssi):
            self.samples.append((t, rssi))
            if self.max is None or rssi > self.max:
                self.max, self.max_ts = rssi, ts

    def now_rssi(self, now, window=6):
        v = [r for (t, r) in self.samples if now - t <= window][-5:]
        return statistics.median(v) if v else None


def med(vals):
    v = [x for x in vals if valid(x)]
    return round(statistics.median(v), 1) if v else None


# ----------------------------------------------------------------------------- app
def load_capture(path):
    import gzip
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8") as f:
        recs = [json.loads(line) for line in f if line.strip()]
    return sorted((r for r in recs if "t" in r and r.get("eng", "raw") in ("raw", "bleak")), key=lambda r: r["t"])


class App:
    def __init__(self, root, replay=None, replay_from=0.0, mute=False):
        self.root = root
        self.replay = replay
        self.t0 = time.monotonic() - (replay_from if replay else 0)
        self.q = queue.Queue()
        self.eng = Engines(self.q, self.t0)
        self.logf = open(os.devnull if replay else RAW_LOG, "a", encoding="utf-8")
        self.apple_ev, self.bleak_ev, self.classic_ev = [], [], []
        self.senders, self.addrs = {}, {}
        self.raw_feed = collections.deque(maxlen=16)
        self.counts = collections.Counter()
        self.sentinel_t = []
        self.results, self.history = {}, []
        self.cur, self.state = 0, "ready"
        self.t_start = None
        self.stage_idx = -1
        self.muted, self.fm_blips = False, True
        self.snd_lock = threading.Lock()
        self.oneshots = collections.deque()
        self.snd_07 = self.snd_fm = None
        self.quit = False
        self.ever07 = False
        self.last_status = 0.0
        self._build()
        if mute:
            self.toggle_mute()
        if replay:
            self.eng.msg, self.eng.bleak_ok = f"REPLAY of recorded capture {os.path.basename(replay)} (radio unused)", True
            threading.Thread(target=self.feeder, args=(load_capture(replay),), daemon=True).start()
        else:
            threading.Thread(target=self.eng.thread, daemon=True).start()
        threading.Thread(target=self.beeper, daemon=True).start()
        self.show_step()
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        root.after(250, self.tick)

    def rel(self):
        return time.monotonic() - self.t0

    def feeder(self, recs):
        """Replay: push recorded records when the replay clock reaches their capture time."""
        for r in recs:
            while not self.quit and self.rel() < r["t"]:
                time.sleep(0.02)
            if self.quit:
                return
            t = int(r["t"])
            r = dict(r, ts=f"0000-00-00T{t // 3600:02d}:{t // 60 % 60:02d}:{t % 60:02d}.000")
            r.setdefault("sec", [])
            r.setdefault("mfr", [])
            self.q.put(r)

    # ---- UI
    def _build(self):
        r = self.root
        r.title("AirPods DIAGNOSTIC mode - raw Apple BLE, unfiltered")
        r.configure(bg=BG)
        self.status = tk.Label(r, font=("Segoe UI", 10), bg=BG, fg="#aab4c0", anchor="w", justify="left")
        self.status.pack(fill="x", padx=12, pady=(6, 2))
        body = tk.Frame(r, bg=BG)
        body.pack(fill="both", expand=True, padx=12)
        left = tk.Frame(body, bg=BG, width=760)
        left.pack(side="left", fill="both", expand=True)
        right = tk.Frame(body, bg=BG)
        right.pack(side="left", fill="both", expand=True, padx=(12, 0))
        self.l_title = tk.Label(left, font=("Segoe UI", 17, "bold"), bg=BG, fg=FG, anchor="w")
        self.l_title.pack(fill="x")
        self.l_instr = tk.Label(left, font=("Segoe UI", 12), bg=BG, fg=FG, anchor="w", justify="left", wraplength=740)
        self.l_instr.pack(fill="x", pady=(2, 2))
        self.l_expect = tk.Label(left, font=("Segoe UI", 10, "italic"), bg=BG, fg="#99a3ad", anchor="w",
                                 justify="left", wraplength=740)
        self.l_expect.pack(fill="x")
        self.l_count = tk.Label(left, font=("Segoe UI", 26, "bold"), bg=BG, fg=AMBER, anchor="w")
        self.l_count.pack(fill="x", pady=(4, 0))
        self.l_stage = tk.Label(left, font=("Segoe UI", 18, "bold"), bg=BG, fg=BLUE, anchor="w", wraplength=740,
                                justify="left")
        self.l_stage.pack(fill="x")
        btns = tk.Frame(left, bg=BG)
        btns.pack(fill="x", pady=6)
        mk = lambda txt, cmd, bg="#2d333b": tk.Button(btns, text=txt, command=cmd, font=("Segoe UI", 12, "bold"),
                                                      bg=bg, fg="white", activebackground="#444", relief="flat",
                                                      padx=12, pady=4)
        self.b_start = mk("Start step", self.start_step, GREEN)
        self.b_start.pack(side="left")
        mk("Skip step", self.skip_step).pack(side="left", padx=6)
        mk("< Previous", lambda: self.goto(self.cur - 1)).pack(side="left")
        mk("Next >", lambda: self.goto(self.cur + 1)).pack(side="left", padx=6)
        self.t_result = tk.Text(left, font=("Consolas", 10), bg=PANEL, fg=FG, height=13, relief="flat", wrap="word")
        self.t_result.pack(fill="both", expand=True, pady=(2, 4))
        self.l_overview = tk.Label(left, font=("Consolas", 10), bg=BG, fg=FG, anchor="w", justify="left")
        self.l_overview.pack(fill="x")
        # right side
        self.l_track = tk.Label(right, font=("Segoe UI", 13, "bold"), bg=GREY, fg="white", anchor="w", padx=8)
        self.l_track.pack(fill="x")
        row = tk.Frame(right, bg=BG)
        row.pack(fill="x")
        self.l_big = tk.Label(row, text="--", font=("Segoe UI", 60, "bold"), bg=BG, fg="#555", width=4, anchor="e")
        self.l_big.pack(side="left")
        self.l_trackinfo = tk.Label(row, font=("Segoe UI", 11), bg=BG, fg=FG, anchor="w", justify="left",
                                    wraplength=520)
        self.l_trackinfo.pack(side="left", fill="x", padx=10)
        self.canvas = tk.Canvas(right, height=26, bg="#1c2026", highlightthickness=0)
        self.canvas.pack(fill="x", pady=(0, 4))
        tk.Label(right, text="Candidates - every non-NearbyInfo Apple sender + any 0x07 (no model filter)",
                 font=("Segoe UI", 10, "bold"), bg=BG, fg="#99a3ad", anchor="w").pack(fill="x")
        self.t_cand = tk.Text(right, font=("Consolas", 9), bg=PANEL, fg=FG, height=11, relief="flat", wrap="none")
        self.t_cand.pack(fill="x")
        tk.Label(right, text="Raw Apple advertisements (all types, newest first)", font=("Segoe UI", 10, "bold"),
                 bg=BG, fg="#99a3ad", anchor="w").pack(fill="x", pady=(4, 0))
        self.t_raw = tk.Text(right, font=("Consolas", 9), bg=PANEL, fg=FG, height=16, relief="flat", wrap="none")
        self.t_raw.pack(fill="both", expand=True)
        bottom = tk.Frame(r, bg=BG)
        bottom.pack(fill="x", padx=12, pady=6)
        mkb = lambda txt, cmd: tk.Button(bottom, text=txt, command=cmd, font=("Segoe UI", 10), bg="#2d333b",
                                         fg="white", relief="flat", padx=8)
        self.b_mute = mkb("Sound: ON", self.toggle_mute)
        self.b_mute.pack(side="left")
        self.b_fm = mkb("Find My blips: ON", self.toggle_fm)
        self.b_fm.pack(side="left", padx=6)
        self.b_mode = mkb("Raw scan mode: PASSIVE (click for ACTIVE)", self.toggle_mode)
        self.b_mode.pack(side="left")
        self.l_valid = tk.Label(bottom, font=("Segoe UI", 11, "bold"), bg=BG, fg=AMBER, anchor="w")
        self.l_valid.pack(side="left", padx=14)

    def set_text(self, w, s):
        w.config(state="normal")
        w.delete("1.0", "end")
        w.insert("1.0", s)
        w.config(state="disabled")

    def show_step(self):
        s = STEPS[self.cur]
        self.l_title.config(text=s["title"])
        self.l_instr.config(text=s["instr"])
        self.l_expect.config(text="Expected: " + s["expect"])
        self.l_count.config(text=f"Ready - {s['total']} s.  Prepare, then click Start.")
        self.l_stage.config(text="")
        self.b_start.config(state="normal", text="Start step")

    def goto(self, i):
        if self.state == "running":
            return
        self.cur = max(0, min(len(STEPS) - 1, i))
        self.state = "ready"
        self.show_step()

    def toggle_mute(self):
        self.muted = not self.muted
        self.b_mute.config(text=f"Sound: {'OFF' if self.muted else 'ON'}")

    def toggle_fm(self):
        self.fm_blips = not self.fm_blips
        self.b_fm.config(text=f"Find My blips: {'ON' if self.fm_blips else 'OFF'}")

    def toggle_mode(self):
        m = "active" if self.eng.mode == "passive" else "passive"
        self.eng.set_mode(m)
        self.b_mode.config(text=f"Raw scan mode: {m.upper()} (click for {'PASSIVE' if m == 'active' else 'ACTIVE'})")

    def oneshot(self, pattern):
        with self.snd_lock:
            self.oneshots.append(pattern)

    # ---- step control
    def marker(self, **kw):
        self.logf.write(json.dumps({"eng": "marker", "t": round(self.rel(), 3), "ts": al.now_iso(), **kw}) + "\n")

    def start_step(self):
        if self.state == "running":
            return
        s = STEPS[self.cur]
        self.state, self.t_start, self.stage_idx = "running", self.rel(), -1
        self.stage_marks = []
        self.b_start.config(state="disabled", text="Running...")
        self.marker(event="step_start", step=s["key"], mode=self.eng.mode)
        if s.get("classic"):
            self.classic_from = len(self.classic_ev)
            self.eng.start_classic()

    def skip_step(self):
        if self.state == "running":
            return
        s = STEPS[self.cur]
        self.results[s["key"]] = {"step": s["key"], "verdict": "SKIPPED"}
        self.write_results()
        self.steplog(s["key"], "SKIPPED", "skipped by user")
        self.goto(self.cur + 1)

    def finish_step(self):
        s = STEPS[self.cur]
        t1 = self.rel()
        if s.get("classic"):
            self.eng.stop_classic()
        self.marker(event="step_end", step=s["key"])
        res = self.analyze(s, self.t_start, t1)
        self.results[s["key"]] = res
        self.history.append(res)
        self.write_results()
        self.steplog(s["key"], res["verdict"], res["headline"])
        self.set_text(self.t_result, res["text"])
        self.oneshot([(1000, 180), (700, 300)])
        self.state = "done"
        if self.cur < len(STEPS) - 1:
            self.cur += 1
            self.show_step()
            self.l_count.config(text=f"Previous step: {res['verdict']}.  Next: prepare, then click Start.")
        else:
            self.l_count.config(text=f"All steps finished ({res['verdict']} on the last). Results: captures/diag-*-results.json")
            self.b_start.config(state="disabled", text="Done")

    def steplog(self, key, verdict, headline):
        with open(STEPLOG, "a", encoding="utf-8") as f:
            f.write(f"STEP_DONE {dt.datetime.now():%H:%M:%S} {key} {verdict} | {headline}\n")

    def write_results(self):
        try:
            with open(RESULTS, "w", encoding="utf-8") as f:
                json.dump({"started": STAMP, "results": self.results, "history": self.history}, f, indent=1,
                          default=str)
        except OSError:
            traceback.print_exc()

    # ---- analysis
    def analyze(self, s, t0, t1):
        key = s["key"]
        ev = [e for e in self.apple_ev if t0 <= e["t"] <= t1]
        e07 = [e for e in ev if e["c07"]]
        efm = [e for e in ev if e["cfm"]]
        eunk = [e for e in ev if e["unk"]]
        anom = [e for e in ev if e["anom"]]
        bl = [e for e in self.bleak_ev if t0 <= e["t"] <= t1]
        sent = sum(1 for t in self.sentinel_t if t0 <= t <= t1)

        def per_addr(es):
            d = collections.defaultdict(list)
            for e in es:
                d[e["addr"]].append(e)
            return {a: {"n": len(v), "median": med([x["rssi"] for x in v]),
                        "max": max([x["rssi"] for x in v if valid(x["rssi"])], default=None),
                        "raw": v[-1]["raw"][:80], "detail": v[-1]["detail"]} for a, v in d.items()}

        res = {"step": key, "title": s["title"], "start": t0, "end": t1, "mode": self.eng.mode,
               "raw_apple_packets": len(ev), "sentinel_127": sent,
               "airpods07": {"n": len(e07), "median": med([e["rssi"] for e in e07]),
                             "max": max([e["rssi"] for e in e07 if valid(e["rssi"])], default=None),
                             "models": dict(collections.Counter(e["model"] for e in e07)),
                             "lengths": dict(collections.Counter(e["len07"] for e in e07)),
                             "addrs": per_addr(e07),
                             "samples": list(dict.fromkeys(e["raw"] for e in e07))[:3]},
               "findmy": per_addr(efm), "unknown": per_addr(eunk),
               "anomalies": [e["anom"] for e in anom][:5],
               "bleak": {"apple": len(bl), "airpods_format": sum(e["pp"] for e in bl),
                         "other07": sum(e["ppo"] for e in bl),
                         "models": dict(collections.Counter(e["model"] for e in bl if e["model"]))},
               "newcomers": self.newcomers(t0, t1)}
        lines = [f"{s['title']}   ({t1 - t0:.0f} s, raw mode {self.eng.mode})",
                 f"Raw Apple packets: {len(ev)}   RSSI -127 sentinels (all vendors): {sent}"]
        a7 = res["airpods07"]
        lines.append(f"0x07 proximity-pairing: {a7['n']} pkts, median {a7['median']} max {a7['max']} dBm, "
                     f"models {a7['models'] or '-'}, lengths {a7['lengths'] or '-'}")
        for raw in a7["samples"]:
            lines.append(f"   raw: {raw}")
        lines.append(f"bleak pipeline (original monitor): {res['bleak']['airpods_format']} AirPods-format, "
                     f"{res['bleak']['other07']} other-0x07, models {res['bleak']['models'] or '-'}")
        for a, d in sorted(res["findmy"].items(), key=lambda kv: -(kv[1]["median"] or -200))[:5]:
            lines.append(f"Find My {a}: {d['n']} pkts median {d['median']} max {d['max']}  {d['raw'][:24]}")
        for a, d in sorted(res["unknown"].items(), key=lambda kv: -(kv[1]["median"] or -200))[:3]:
            lines.append(f"Unknown {a}: {d['detail']} {d['n']} pkts median {d['median']}")
        if res["anomalies"]:
            lines.append(f"PARSER ANOMALIES: {res['anomalies']}")
        for n in res["newcomers"][:4]:
            lines.append(f"New strong sender this step: {n}")
        verdict, headline = "INFO", ""
        if key in ("open", "buds_out", "pairing"):
            ok = a7["n"] >= 3 and a7["max"] is not None and a7["max"] >= -75
            verdict = "PASS" if ok else "FAIL"
            headline = (f"0x07 x{a7['n']} models {a7['models']} max {a7['max']} dBm; bleak saw "
                        f"{res['bleak']['airpods_format'] + res['bleak']['other07']}")
            if ok and res["bleak"]["airpods_format"] + res["bleak"]["other07"] == 0:
                lines.append("!! raw engine saw 0x07 but the ORIGINAL bleak pipeline did not -> pipeline false negative")
        elif key in ("baseline", "closed_near", "closed_after"):
            last07 = max((e["t"] for e in e07), default=None)
            headline = (f"0x07 x{a7['n']}; FindMy senders {len(res['findmy'])} "
                        f"(strongest median {max([d['median'] for d in res['findmy'].values() if d['median']], default=None)})")
            if key == "closed_after" and last07 is not None:
                lines.append(f"0x07 continued until {last07 - t0:.1f} s after Start (lid closed)")
                headline += f"; 0x07 stopped {last07 - t0:.1f}s after Start"
        if s.get("classic"):
            live = {}
            for c in self.classic_ev[getattr(self, "classic_from", 0):]:
                if c["since_start"] >= 1.0:
                    d = live.setdefault(c["id"], {"name": None, "addr": None, "signal": []})
                    d["name"] = c["name"] or d["name"]
                    d["addr"] = c["props"].get("DeviceAddress") or d["addr"]
                    if c["props"].get("SignalStrength") is not None:
                        d["signal"].append(c["props"]["SignalStrength"])
            res["classic_live"] = list(live.values())
            lines.append(f"Classic discovery (live, >1 s after start): {len(live)} device(s)")
            for d in live.values():
                lines.append(f"   {d['name']}  {d['addr']}  signal {d['signal'][-3:]}")
            headline += f"; classic live {len(live)}"
        if "stages" in s:
            verdict, headline, slines = self.analyze_movement(s, key, t0)
            lines += slines
        res["verdict"], res["headline"] = verdict, headline
        res["text"] = f"RESULT: {verdict}   {headline}\n" + "\n".join(lines)
        return res

    def analyze_movement(self, s, key, t0):
        bounds, t = [], t0
        for label, d in s["stages"]:
            bounds.append((label, t, t + d))
            t += d
        evs = [e for e in self.apple_ev if t0 <= e["t"] <= t]
        if key == "move_open":
            pool = [e for e in evs if e["c07"]]
            cls = "0x07"
        else:
            pool = [e for e in evs if e["cfm"] or e["unk"] or e["c07"]]
            cls = "FindMy/unknown/0x07"
        first = [e for e in pool if bounds[0][1] <= e["t"] <= bounds[0][2]]
        by = collections.defaultdict(list)
        for e in first:
            by[e["addr"]].append(e["rssi"])
        if not by:
            return "FAIL", f"no {cls} packets in the 'next to laptop' stage", [f"No {cls} packets near the laptop."]
        target = max(by, key=lambda a: (med(by[a]) or -200))
        series, lines = [], [f"Tracked {cls} sender: {target}"]
        for label, a, b in bounds:
            m = med([e["rssi"] for e in pool if e["addr"] == target and a <= e["t"] <= b])
            n = sum(1 for e in pool if e["addr"] == target and a <= e["t"] <= b)
            series.append(m)
            lines.append(f"   {label[:44]:<44} median {m} dBm ({n} pkts)")
        near, back = series[0], series[-1]
        far = min([x if x is not None else -100 for x in series[2:4]])
        ok = near is not None and back is not None and near - far >= 10 and back >= near - 8
        lines.append(f"near {near}, farthest {far}, back {back} -> {'RSSI follows distance' if ok else 'RSSI does NOT clearly follow distance'}")
        return ("PASS" if ok else "FAIL"), f"{target} series {series}", lines

    def newcomers(self, t0, t1):
        out = []
        for a, d in self.addrs.items():
            if t0 <= d["first"] <= t1 and d["max"] is not None and d["max"] >= -60:
                out.append(f"{a} max {d['max']} dBm cids {sorted(d['cids'])} types {sorted(d['secs'])[:6]}")
        return out

    # ---- data intake
    def drain(self):
        n = 0
        while n < 4000:
            try:
                rec = self.q.get_nowait()
            except queue.Empty:
                break
            n += 1
            self.logf.write(json.dumps(rec) + "\n")
            eng = rec["eng"]
            if eng == "raw":
                self.intake_raw(rec)
            elif eng == "bleak":
                self.bleak_ev.append(rec)
                self.counts["bleak_apple"] += 1
                if rec["pp"] or rec["ppo"]:
                    self.counts["bleak_07"] += 1
            elif eng == "classic":
                self.classic_ev.append(rec)
        if n:
            self.logf.flush()

    def intake_raw(self, rec):
        self.counts["raw"] += 1
        t, rssi = rec["t"], rec["rssi"]
        if not valid(rssi):
            self.sentinel_t.append(t)
            self.counts["sentinel"] += 1
        d = self.addrs.setdefault(rec["addr"], {"first": t, "max": None, "cids": set(), "secs": set()})
        if valid(rssi) and (d["max"] is None or rssi > d["max"]):
            d["max"] = rssi
        d["cids"].update(c for c, _ in rec["mfr"])
        d["secs"].update(s for s, _ in rec["sec"])
        apple = [h for c, h in rec["mfr"] if c == "004C"]
        if not apple:
            return
        self.counts["apple"] += 1
        tl, an = [], []
        for h in apple:
            a, b = parse_apple(bytes.fromhex(h))
            tl += a
            an += [] if rec.get("anon") else b  # anonymized captures keep only TLV headers
        info = describe(tl)
        cls = ("AIRPODS-07" if info["c07"] else "FINDMY-12" if info["cfm"] else
               "UNKNOWN" if info["unk"] else "APPLE")
        detail = ", ".join(info["detail"]) + (f"  [{len(apple)} Apple sections]" if len(apple) > 1 else "")
        e = {"t": t, "addr": rec["addr"], "rssi": rssi, "c07": info["c07"], "cfm": info["cfm"],
             "unk": info["unk"], "anom": an, "model": info.get("model"), "len07": info.get("len07"),
             "raw": "|".join(apple), "detail": detail}
        self.apple_ev.append(e)
        if info["c07"]:
            self.counts["c07"] += 1
        if info["cfm"]:
            self.counts["fm"] += 1
        if info["unk"]:
            self.counts["unk"] += 1
        if an:
            self.counts["anom"] += 1
        new = rec["addr"] not in self.senders
        sd = self.senders.setdefault(rec["addr"], Sender(rec["addr"], t))
        sd.add(t, rssi, cls, detail, e["raw"], rec["ts"])
        self.raw_feed.appendleft(f"{rec['ts'][11:19]} {rec['addr']} {rssi:>4} {cls:<10} {e['raw'][:58]}")
        if info["c07"] and not self.ever07:
            self.ever07 = True
            self.oneshot([(1200, 120), (1700, 120), (2300, 220)])
        elif cls == "UNKNOWN" and new and valid(rssi) and rssi >= -70:
            self.oneshot([(420, 160)])

    # ---- sound
    def beeper(self):
        try:
            winsound.Beep(880, 150)  # start-up sound check (not a detection)
        except RuntimeError:
            pass
        while not self.quit:
            try:
                if self.muted:
                    time.sleep(0.2)
                    continue
                with self.snd_lock:
                    one = self.oneshots.popleft() if self.oneshots else None
                if one:
                    for f, d in one:
                        winsound.Beep(f, d)
                    time.sleep(0.1)
                    continue
                g, fm = self.snd_07, self.snd_fm
                if g is not None:
                    x = max(0.0, min(1.0, (g + 95) / 55))
                    winsound.Beep(int(1000 + 2000 * x), 45)
                    time.sleep(max(0.05, 1.2 - 1.15 * x))
                elif fm is not None and self.fm_blips:
                    x = max(0.0, min(1.0, (fm + 75) / 45))
                    winsound.Beep(int(450 + 450 * x), 70)
                    time.sleep(max(0.3, 2.0 - 1.6 * x))
                else:
                    time.sleep(0.15)
            except RuntimeError:
                time.sleep(0.5)

    # ---- periodic
    def tick(self):
        try:
            self.drain()
            self.update_ui()
        except Exception:
            traceback.print_exc()
        self.root.after(250, self.tick)

    def update_ui(self):
        now = self.rel()
        s = STEPS[self.cur]
        if self.state == "running":
            el = now - self.t_start
            if "stages" in s:
                acc, idx = 0, len(s["stages"]) - 1
                for i, (_, d) in enumerate(s["stages"]):
                    if el < acc + d:
                        idx = i
                        break
                    acc += d
                if idx != self.stage_idx:
                    self.stage_idx = idx
                    self.marker(event="stage", step=s["key"], stage=idx, label=s["stages"][idx][0])
                    self.oneshot([(1500, 110), (1500, 110)])
                lab, d = s["stages"][self.stage_idx]
                st_left = acc + d - el if el < s["total"] else 0
                self.l_stage.config(text=f"NOW: {lab}   ({st_left:.0f} s)")
            left = s["total"] - el
            self.l_count.config(text=f"RUNNING  {max(0, left):.0f} s left")
            if left <= 0:
                self.finish_step()
        # tracking
        c07 = [x for x in self.senders.values() if x.cls == "AIRPODS-07" and now - x.last <= 5]
        cfm = [x for x in self.senders.values() if x.cls in ("FINDMY-12", "UNKNOWN") and now - x.last <= 8]
        tgt = None
        if c07:
            tgt = max(c07, key=lambda x: x.now_rssi(now) or -200)
            self.l_track.config(text=f"TRACKING  AIRPODS-07   {tgt.detail[:70]}", bg=GREEN)
        elif cfm:
            tgt = max(cfm, key=lambda x: x.now_rssi(now) or -200)
            self.l_track.config(text=f"TRACKING  {tgt.cls}   {tgt.detail[:70]}  (could be any Find My device)",
                                bg=AMBER)
        else:
            self.l_track.config(text="TRACKING  nothing (no 0x07 / Find My / unknown Apple sender right now)", bg=GREY)
        r = tgt.now_rssi(now) if tgt else None
        self.snd_07 = (tgt.now_rssi(now) if c07 else None)
        fm_best = max([x.now_rssi(now) or -200 for x in cfm], default=None)
        self.snd_fm = fm_best if (fm_best is not None and fm_best >= -55) else None
        self.l_big.config(text=f"{r:.0f}" if r is not None else "--",
                          fg=(GREEN if c07 else AMBER) if r is not None else "#555")
        self.l_trackinfo.config(text=(f"{tgt.addr}\n{tgt.n} pkts, max {tgt.max} dBm at "
                                      f"{(tgt.max_ts or '')[11:19]}\nlast {now - tgt.last:.1f} s ago\nraw {tgt.raw[:46]}")
                                if tgt else "")
        c = self.canvas
        c.delete("all")
        w = max(c.winfo_width(), 200)
        if r is not None:
            c.create_rectangle(0, 3, (max(-100, min(-30, r)) + 100) / 70 * w, 23,
                               fill=GREEN if c07 else AMBER, outline="")
        for v in (-85, -75, -65, -55):
            x = (v + 100) / 70 * w
            c.create_line(x, 0, x, 26, fill="#444")
            c.create_text(x + 16, 13, text=str(v), fill="#777", font=("Segoe UI", 8))
        # candidates
        cand = [x for x in self.senders.values() if x.cls != "APPLE"]
        cand.sort(key=lambda x: (-RANK[x.cls], -(x.last)))
        rows = [f"{'address':<17} {'class':<10} {'now':>4} {'max':>4} {'pkts':>5} {'ago':>5}  detail"]
        for x in cand[:10]:
            nr = x.now_rssi(now)
            rows.append(f"{x.addr} {x.cls:<10} {('%.0f' % nr) if nr is not None else '--':>4} "
                        f"{x.max if x.max is not None else '--':>4} {x.n:>5} {now - x.last:>5.0f}  {x.detail[:44]}")
        self.set_text(self.t_cand, "\n".join(rows))
        self.set_text(self.t_raw, "\n".join(self.raw_feed))
        k = self.counts
        self.status.config(text=(
            f"{dt.datetime.now():%H:%M:%S}   engines: {self.eng.msg}   bleak {'OK' if self.eng.bleak_ok else 'NOT running'}"
            f"   raw restarts {self.eng.raw_restarts}\n"
            f"raw adverts {k['raw']:,}   Apple {k['apple']:,}   0x07 {k['c07']}   FindMy {k['fm']}   unknown-type "
            f"{k['unk']}   parser anomalies {k['anom']}   RSSI -127 sentinels {k['sentinel']}   |   bleak Apple "
            f"{k['bleak_apple']:,}  bleak 0x07 {k['bleak_07']}   |   start-up beep = sound check"))
        ov = []
        for st in STEPS:
            rr = self.results.get(st["key"])
            mark = ">" if st is s else " "
            ov.append(f"{mark} {st['title'][:52]:<52} {rr['verdict'] if rr else ('running' if (st is s and self.state == 'running') else '-')}")
        self.l_overview.config(text="\n".join(ov))
        o, b, m = self.results.get("open"), self.results.get("buds_out"), self.results.get("move_open")
        det = any(x and x.get("verdict") == "PASS" for x in (o, b))
        bl = any(x and x.get("bleak", {}).get("airpods_format", 0) + x.get("bleak", {}).get("other07", 0) > 0
                 for x in (o, b))
        mv = bool(m and m.get("verdict") == "PASS")
        self.l_valid.config(text=(f"Validation: reference AirPods detected {'YES' if det else 'not yet'}  |  original "
                                  f"pipeline agrees {'YES' if bl else 'not yet'}  |  RSSI follows distance "
                                  f"{'YES' if mv else 'not yet'}  ->  scanner {'criteria met' if det and bl and mv else 'NOT validated'}"),
                            fg=GREEN if det and bl and mv else AMBER)
        if time.monotonic() - self.last_status >= 2:
            self.last_status = time.monotonic()
            try:
                with open(STATUS, "w", encoding="utf-8") as f:
                    json.dump({"time": dt.datetime.now().isoformat(timespec="seconds"), "pid": os.getpid(),
                               "step": STEPS[self.cur]["key"], "state": self.state, "counts": dict(k),
                               "mode": self.eng.mode, "engines": self.eng.msg, "bleak_ok": self.eng.bleak_ok,
                               "verdicts": {kk: v.get("verdict") for kk, v in self.results.items()},
                               "window": [self.root.winfo_rootx(), self.root.winfo_rooty(),
                                          self.root.winfo_width(), self.root.winfo_height()]}, f)
            except OSError:
                pass

    def on_close(self):
        self.quit = True
        self.eng.stop.set()
        self.write_results()
        self.marker(event="closed")
        self.logf.flush()
        self.root.after(500, self.root.destroy)


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001 | 0x00000002)
    import argparse
    ap = argparse.ArgumentParser(description="Guided AirPods BLE diagnostic (Windows).")
    ap.add_argument("--replay", help="replay a recorded .jsonl/.jsonl.gz capture instead of scanning")
    ap.add_argument("--replay-from", type=float, default=0.0, help="capture second to start the replay at")
    ap.add_argument("--mute", action="store_true")
    a = ap.parse_args()
    root = tk.Tk()
    App(root, replay=a.replay, replay_from=a.replay_from, mute=a.mute)
    try:
        root.state("zoomed")
    except tk.TclError:
        root.geometry("1500x900")
    root.attributes("-topmost", True)
    root.after(2000, lambda: root.attributes("-topmost", False))
    root.mainloop()
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000000)


if __name__ == "__main__":
    main()
