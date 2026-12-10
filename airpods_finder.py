#!/usr/bin/env python3
"""
airpods_finder.py - AirPods proximity finder for Windows (default target: AirPods 2nd gen).

Radio sources (one process, nothing simulated):
  BLE      raw WinRT BluetoothLEAdvertisementWatcher, PASSIVE, extended advertisements allowed,
           no model or length filter.
  Classic  optional (--address): every 90 s an uncached SDP query pages the paired target. Read-only:
           nothing is paired, unpaired, reset or connected for audio. Link status and the audio endpoint
           state are watched passively.

Evidence tiers (never mixed) - see continuity.FinderLogic:
  CONFIRMED   type 0x07 with the target model bytes, >= 2 packets from one address within 15 s;
              or the paired target answered a page / connected over Classic.
  SUSPECTED   a single target packet, target bytes at an odd offset, or 0x07 from an unknown model.
  OTHER       a known AirPods/Beats model that is not the target: proves the scanner hears AirPods.
  UNVERIFIED  Find My (0x12) and undocumented types (e.g. 0x16): displayed only, silent by default.
  CACHED      the Windows paired-device record: history only, never a live signal.
RSSI -127 is a Windows "no reading" sentinel: it counts as presence, never as a distance.

--replay FILE plays a recorded capture (e.g. data/captures/*.jsonl.gz) through the same logic, clearly
labelled as a replay. It never touches the radio.
"""
import argparse
import asyncio
import ctypes
import datetime as dt
import gzip
import json
import os
import queue
import sys
import threading
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import continuity as cty  # noqa: E402

BG, FG, PANEL, DIM = "#101317", "#e8e8e8", "#191d23", "#8a929c"
GREEN, AMBER, GREY, BLUE = "#1db954", "#f0a500", "#3a4048", "#3b82f6"
MONO = ("Consolas", 11)
ENDPOINT_STATES = {1: "ACTIVE (connected)", 2: "DISABLED", 4: "NOT PRESENT", 8: "UNPLUGGED (disconnected)"}


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="AirPods proximity finder (Windows, Bluetooth LE + Classic).")
    p.add_argument("--target-model", default="0F20",
                   help="model bytes from the 0x07 frame, hex (default 0F20 = AirPods 2nd gen)")
    p.add_argument("--address", default=os.environ.get("AIRPODS_ADDRESS"),
                   help="Classic address of the PAIRED target (XX:XX:XX:XX:XX:XX) to enable the page probe; "
                        "see 'python airpods_locator.py classic'. Env: AIRPODS_ADDRESS")
    p.add_argument("--minutes", type=float, default=60, help="session length (default 60)")
    p.add_argument("--page-every", type=float, default=90, help="seconds between Classic page probes")
    p.add_argument("--no-page", action="store_true", help="disable the Classic page probe")
    p.add_argument("--mute", action="store_true", help="start with sound off")
    p.add_argument("--logdir", default=os.path.join(HERE, "captures"), help="where new logs are written")
    p.add_argument("--replay", help="play a recorded .jsonl / .jsonl.gz capture instead of scanning")
    p.add_argument("--replay-from", type=float, default=0, help="start the replay at this capture second")
    p.add_argument("--speed", type=float, default=1.0, help="replay speed factor")
    return p.parse_args(argv)


def parse_addr(s):
    return int(s.replace(":", "").replace("-", ""), 16)


def fmt_addr(a: int) -> str:
    return ":".join(f"{(a >> (8 * i)) & 0xFF:02X}" for i in range(5, -1, -1))


def now_iso():
    return dt.datetime.now().isoformat(timespec="milliseconds")


def load_capture(path):
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8") as f:
        recs = [json.loads(line) for line in f if line.strip()]
    return sorted((r for r in recs if "t" in r), key=lambda r: r["t"])


# ----------------------------------------------------------------------------- live engines
class Engines:
    def __init__(self, q, t0, address, page_every):
        self.q, self.t0, self.address, self.page_every = q, t0, address, page_every
        self.loop, self.watcher, self.dev = None, None, None
        self.raw_last, self.raw_restarts = None, 0
        self.msg = "starting..."
        self.page_enabled = address is not None
        self.page_running, self.page_next = False, None
        self.link, self.dev_name = "?", None
        self.stop = threading.Event()

    def rel(self):
        return round(time.monotonic() - self.t0, 3)

    def thread(self):
        try:
            asyncio.run(self._main())
        except Exception:
            traceback.print_exc()
            self.msg = "ENGINE CRASHED - see err log"

    async def _main(self):
        self.loop = asyncio.get_running_loop()
        self._start_raw()
        pager = asyncio.ensure_future(self._pager()) if self.address is not None else None
        while not self.stop.is_set():
            await asyncio.sleep(0.5)
            if self.raw_last and time.monotonic() - self.raw_last > 30:
                self.raw_restarts += 1
                self.q.put({"eng": "event", "event": "BLE watcher silent 30 s - restarted"})
                self._start_raw()
        if pager:
            pager.cancel()
        try:
            self.watcher.stop()
        except Exception:
            pass
        self.msg = "stopped"

    def _start_raw(self):
        from winrt.windows.devices.bluetooth.advertisement import (BluetoothLEAdvertisementWatcher,
                                                                    BluetoothLEScanningMode)
        if self.watcher is not None:
            try:
                self.watcher.stop()
            except Exception:
                pass
        w = BluetoothLEAdvertisementWatcher()
        w.scanning_mode = BluetoothLEScanningMode.PASSIVE
        try:
            w.allow_extended_advertisements = True
        except Exception:
            pass
        w.add_received(self._on_raw)
        w.start()
        self.watcher, self.raw_last = w, time.monotonic()
        self.msg = "LIVE - BLE raw watcher PASSIVE (unfiltered)"

    def _on_raw(self, sender, a):
        try:
            self.raw_last = time.monotonic()
            adv = a.advertisement
            self.q.put({"eng": "raw", "t": self.rel(), "ts": now_iso(), "addr": fmt_addr(a.bluetooth_address),
                        "rssi": a.raw_signal_strength_in_dbm,
                        "adv": getattr(a.advertisement_type, "name", str(a.advertisement_type)),
                        "mfr": [[f"{m.company_id:04X}", bytes(m.data).hex()] for m in adv.manufacturer_data]})
        except Exception:
            traceback.print_exc()

    async def _pager(self):
        from winrt.windows.devices.bluetooth import BluetoothDevice, BluetoothCacheMode
        try:
            self.dev = await BluetoothDevice.from_bluetooth_address_async(self.address)
        except Exception as e:
            self.q.put({"eng": "event", "event": f"Classic: cannot open the paired record ({e})"})
            return
        if self.dev is None:
            self.q.put({"eng": "event", "event": "Classic: Windows has no record of that address"})
            self.page_enabled = False
            return
        self.dev_name = self.dev.name
        self.link = self.dev.connection_status.name
        self.dev.add_connection_status_changed(
            lambda s, a: self.q.put({"eng": "classic", "kind": "link", "status": s.connection_status.name}))
        self.page_next = time.monotonic() + 15
        while not self.stop.is_set():
            if time.monotonic() < self.page_next:
                await asyncio.sleep(0.5)
                continue
            if self.page_enabled:
                self.page_running = True
                t = time.monotonic()
                try:
                    r = await asyncio.wait_for(_await(self.dev.get_rfcomm_services_async(
                        BluetoothCacheMode.UNCACHED)), 40)
                    err, n = r.error.name, len(list(r.services))
                except asyncio.TimeoutError:
                    err, n = "TIMEOUT", None
                except Exception as e:
                    err, n = f"EXC {type(e).__name__}", None
                self.page_running = False
                self.q.put({"eng": "classic", "kind": "page", "t": self.rel(), "result": err, "services": n,
                            "secs": round(time.monotonic() - t, 1)})
            self.page_next = time.monotonic() + self.page_every


async def _await(op):
    return await op


def endpoint_state(addr):
    """Read-only: DeviceState of the Bluetooth A2DP render endpoint for this address (registry)."""
    import winreg
    a = f"{addr:012x}"
    key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as eps:
        for i in range(winreg.QueryInfoKey(eps)[0]):
            k = winreg.EnumKey(eps, i)
            try:
                with winreg.OpenKey(eps, k + r"\Properties") as pr:
                    parent = str(winreg.QueryValueEx(pr, "{b3f8fa53-0004-438e-9003-51a46e139bfc},2")[0]).lower()
                if "0000110b-0000-1000-8000-00805f9b34fb" in parent and a in parent:
                    with winreg.OpenKey(eps, k) as ep:
                        return winreg.QueryValueEx(ep, "DeviceState")[0]
            except OSError:
                continue
    return None


# ----------------------------------------------------------------------------- app
class App:
    def __init__(self, root, args, test=False):
        import tkinter as tk
        self.tk, self.root, self.args, self.test = tk, root, args, test
        self.replay = load_capture(args.replay) if args.replay else None
        self.target = cty.parse_model(args.target_model)
        self.address = parse_addr(args.address) if args.address else None
        self.logic = cty.FinderLogic(self.target)
        self.t0 = time.monotonic()
        self.end_at = self.t0 + args.minutes * 60
        self.q = queue.Queue()
        self.endpoint, self.endpoint_poll = None, -10.0
        self.sound_on, self.unver_clicks = not args.mute, False
        self.sound_target = None
        self.alarms = []
        self.ended = self.closing = False
        if self.replay is None and not test:
            os.makedirs(args.logdir, exist_ok=True)
            stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
            self.prefix = os.path.join(args.logdir, f"finder-{stamp}-")
            self.rawf = open(self.prefix + "raw.jsonl", "a", encoding="utf-8")
            self.evf = open(self.prefix + "events.log", "a", encoding="utf-8", buffering=1)
        else:
            self.prefix = None
            self.rawf = open(os.devnull, "w")
            self.evf = open(os.devnull, "w")
        self.event(f"START pid {os.getpid()}; target model {self.target:04X}; "
                   f"{'replay ' + os.path.basename(args.replay) if self.replay else 'live'}")
        self.eng = Engines(self.q, self.t0, self.address, args.page_every)
        if args.no_page:
            self.eng.page_enabled = False
        self.replay_i, self.replay_start = 0, time.monotonic()
        if self.replay is not None:
            self.eng.msg = f"REPLAY of recorded capture {os.path.basename(args.replay)} - not live, radio unused"
        self._build()
        if test:
            return
        if self.replay is None:
            threading.Thread(target=self.eng.thread, daemon=True).start()
        threading.Thread(target=self.beeper, daemon=True).start()
        self.root.after(200, self.tick)
        self.root.after(500, self.update_ui)

    def clock(self):
        if self.replay is not None:
            return self.args.replay_from + (time.monotonic() - self.replay_start) * self.args.speed
        return time.monotonic() - self.t0

    def event(self, s):
        self.evf.write(f"{dt.datetime.now():%H:%M:%S} {s}\n")

    # ------------------------------------------------------------------ ui
    def _build(self):
        tk, r = self.tk, self.root
        r.title(("REPLAY - " if self.replay else "") + "AirPods FINDER - unfiltered, nothing simulated")
        r.configure(bg=BG)
        self.hdr = tk.Label(r, bg=BG, fg=DIM, font=("Segoe UI", 11), anchor="w", justify="left")
        self.hdr.pack(fill="x", padx=14, pady=(8, 2))
        self.banner = tk.Label(r, bg=GREY, fg="white", font=("Segoe UI", 26, "bold"), pady=10)
        self.banner.pack(fill="x", padx=14)
        self.otherl = tk.Label(r, bg=BG, fg=BLUE, font=("Segoe UI", 13, "bold"), anchor="w")
        self.otherl.pack(fill="x", padx=14, pady=(4, 0))
        mid = tk.Frame(r, bg=BG)
        mid.pack(fill="x", padx=14, pady=4)
        left = tk.Frame(mid, bg=BG)
        left.pack(side="left", fill="both", expand=True)
        self.big = tk.Label(left, bg=BG, fg=GREY, font=("Segoe UI", 96, "bold"), text="--", anchor="w")
        self.big.pack(anchor="w")
        self.prox = tk.Label(left, bg=BG, fg=FG, font=("Segoe UI", 22, "bold"), anchor="w")
        self.prox.pack(anchor="w")
        self.bar = tk.Canvas(left, bg=PANEL, height=34, highlightthickness=0)
        self.bar.pack(fill="x", pady=6)
        self.tgt = tk.Label(left, bg=BG, fg=DIM, font=("Segoe UI", 12), anchor="w", justify="left")
        self.tgt.pack(anchor="w")
        right = tk.Frame(mid, bg=PANEL, padx=12, pady=8)
        right.pack(side="right", fill="y", padx=(14, 0))
        tk.Label(right, text="Strongest signal so far", bg=PANEL, fg=FG, font=("Segoe UI", 13, "bold")).pack(anchor="w")
        self.strong = tk.Label(right, bg=PANEL, fg=FG, font=("Consolas", 12), justify="left", anchor="w")
        self.strong.pack(anchor="w")
        cols = tk.Frame(r, bg=BG)
        cols.pack(fill="both", expand=True, padx=14, pady=4)
        self.boxes = {}
        for key, title in (("ap", "AirPods packets (0x07) - confirmed / suspected / other model"),
                           ("classic", "Target over Bluetooth Classic - live checks + CACHED record"),
                           ("unver", "UNVERIFIED Apple signals (never confirm the target)")):
            f = tk.Frame(cols, bg=PANEL, padx=8, pady=6)
            f.pack(side="left", fill="both", expand=True, padx=(0, 8))
            tk.Label(f, text=title, bg=PANEL, fg=FG, font=("Segoe UI", 11, "bold"), anchor="w").pack(fill="x")
            t = tk.Text(f, bg=PANEL, fg=FG, font=MONO, relief="flat", height=12, width=44, wrap="none")
            t.pack(fill="both", expand=True)
            self.boxes[key] = t
        bot = tk.Frame(r, bg=BG)
        bot.pack(fill="x", padx=14, pady=(2, 8))
        self.b_sound = tk.Button(bot, command=self.toggle_sound, font=("Segoe UI", 11), width=14)
        self.b_unv = tk.Button(bot, command=self.toggle_unver, font=("Segoe UI", 11), width=26)
        self.b_page = tk.Button(bot, command=self.toggle_page, font=("Segoe UI", 11), width=24)
        self.b_test = tk.Button(bot, text="Test sound", command=lambda: self.alarm("test", force=True),
                                font=("Segoe UI", 11))
        for b in (self.b_sound, self.b_unv, self.b_page, self.b_test):
            b.pack(side="left", padx=(0, 8))
        tk.Label(bot, bg=BG, fg=DIM, font=("Segoe UI", 10), justify="left", anchor="w",
                 text="AirPods 1/2 in a CLOSED, unplugged case are radio-silent (docs/RESEARCH.md).\n"
                      "This finds them if the lid is open/ajar, an earbud is outside, or the case is on power."
                 ).pack(side="left", padx=10)
        self.refresh_buttons()
        r.protocol("WM_DELETE_WINDOW", self.on_close)

    def refresh_buttons(self):
        self.b_sound.config(text=f"Sound: {'ON' if self.sound_on else 'OFF'}")
        self.b_unv.config(text=f"Unverified-signal clicks: {'ON' if self.unver_clicks else 'OFF'}")
        self.b_page.config(text=f"Classic page probe: {'ON' if self.eng.page_enabled else 'OFF'}",
                           state="normal" if self.address is not None and not self.replay else "disabled")

    def toggle_sound(self):
        self.sound_on = not self.sound_on
        self.refresh_buttons()

    def toggle_unver(self):
        self.unver_clicks = not self.unver_clicks
        self.refresh_buttons()

    def toggle_page(self):
        self.eng.page_enabled = not self.eng.page_enabled
        self.refresh_buttons()

    def alarm(self, kind, force=False):
        if kind and (self.sound_on or force):
            self.alarms.append(kind)

    # ------------------------------------------------------------------ intake
    def tick(self):
        try:
            if self.replay is not None:
                now = self.clock()
                while self.replay_i < len(self.replay) and self.replay[self.replay_i]["t"] <= now:
                    self.q.put(self.replay[self.replay_i])
                    self.replay_i += 1
            for _ in range(5000):
                try:
                    rec = self.q.get_nowait()
                except queue.Empty:
                    break
                self.intake(rec)
            now = self.clock()
            if self.address is not None and self.replay is None and now - self.endpoint_poll >= 3 and not self.ended:
                self.endpoint_poll = now
                try:
                    st = endpoint_state(self.address)
                except Exception:
                    st = None
                if st != self.endpoint:
                    self.event(f"ENDPOINT {ENDPOINT_STATES.get(st, st)}")
                    self.endpoint = st
                    if st == 1:
                        self.handle(self.logic.classic(now, "audio endpoint became ACTIVE (connected to this PC)"))
            if not self.ended and time.monotonic() >= self.end_at:
                self.finish(f"{self.args.minutes:g}-minute session complete")
        except Exception:
            traceback.print_exc()
        if not self.closing:
            self.root.after(200, self.tick)

    def handle(self, events):
        for kind, msg, sound in events:
            self.event(f"{kind} {msg}")
            self.alarm(sound)

    def intake(self, rec):
        eng = rec.get("eng", "raw")
        if eng == "event":
            self.event(rec["event"])
        elif eng == "classic":
            self.rawf.write(json.dumps(rec) + "\n")
            if rec.get("kind") == "page":
                self.handle(self.logic.page_result(self.clock(), rec["result"], rec["services"], rec["secs"]))
            elif rec.get("kind") == "link":
                self.eng.link = rec["status"]
                self.event(f"LINK {rec['status']}")
                if rec["status"] == "CONNECTED":
                    self.handle(self.logic.classic(self.clock(), "Bluetooth link CONNECTED"))
        elif eng == "raw":
            if any(str(c).upper() == "004C" for c, _ in rec.get("mfr", [])):
                self.rawf.write(json.dumps(rec) + "\n")
            self.handle(self.logic.feed(rec))

    # ------------------------------------------------------------------ sound
    def beeper(self):
        import winsound
        try:
            winsound.Beep(880, 150)  # start-up sound check, not a detection
        except Exception:
            pass
        patterns = {"confirmed": [(1200, 140), (1800, 140), (2400, 260)] * 2,
                    "suspected": [(700, 120), (500, 160)],
                    "other": [(660, 90), (990, 140)],
                    "test": [(1000, 120), (1500, 120), (2000, 160)]}
        while not self.closing:
            try:
                if self.alarms:
                    for f, d in patterns[self.alarms.pop(0)]:
                        winsound.Beep(f, d)
                    continue
                st = self.sound_target
                if not self.sound_on or st is None:
                    time.sleep(0.1)
                    continue
                tier, r = st
                x = 0.35 if r is None else max(0.0, min(1.0, (r + 95) / 60))
                if tier == "CONFIRMED":
                    winsound.Beep(int(1000 + 2000 * x), 45)
                    gap = 1.4 - 1.32 * x
                elif tier == "SUSPECTED":
                    winsound.Beep(int(450 + 450 * x), 80)
                    gap = 2.2 - 1.8 * x
                elif tier == "CLASSIC":
                    winsound.Beep(1500, 110)
                    gap = 1.2
                else:  # unverified clicks (opt-in)
                    winsound.Beep(300, 35)
                    gap = 2.0
                end = time.monotonic() + gap
                while time.monotonic() < end and not self.alarms and not self.closing:
                    time.sleep(0.02)
            except Exception:
                traceback.print_exc()
                time.sleep(0.5)

    # ------------------------------------------------------------------ render
    def update_ui(self):
        try:
            self.render()
        except Exception:
            traceback.print_exc()
        if not self.closing:
            self.root.after(500, self.update_ui)

    def render(self):
        lg, now = self.logic, self.clock()
        left = max(0, self.end_at - time.monotonic())
        el = int(now)
        self.hdr.config(text=(
            f"{'capture time' if self.replay else dt.datetime.now().strftime('%H:%M:%S') + '   elapsed'} "
            f"{el // 60:02d}:{el % 60:02d}   "
            f"{'SESSION ENDED' if self.ended else 'time left %02d:%02d' % (left // 60, left % 60)}   |   "
            f"{self.eng.msg}   |   target model {self.target >> 8:02X} {self.target & 0xFF:02X}   |   packets "
            f"{lg.n_raw}  Apple {lg.n_apple}  (-127 no-reading {lg.n_sentinel})   |   restarts {self.eng.raw_restarts}"))
        tier, tr = (None, None) if self.ended else lg.target_now(now)
        if tier in ("CONFIRMED", "SUSPECTED"):
            col = GREEN if tier == "CONFIRMED" else AMBER
            txt = (f"CONFIRMED  {cty.model_label(self.target)} signal" if tier == "CONFIRMED"
                   else f"SUSPECTED  {tr.label}  - not confirmed")
            r = tr.ema
            self.banner.config(bg=col, fg="black", text=txt)
            self.big.config(fg=col, text=f"{r:.0f} dBm" if r is not None else "no RSSI")
            self.prox.config(text=cty.proximity(r) if r is not None else "presence only (no valid RSSI)")
            self.tgt.config(text=f"{tr.addr}   last packet {now - tr.last:.1f} s ago   packets {tr.n}   "
                                 f"max {tr.max} dBm\nraw {tr.raw}")
            self.draw_bar(r, col)
            self.sound_target = (tier, r) if now - tr.last <= 6 else None
        elif tier == "CLASSIC":
            self.banner.config(bg=GREEN, fg="black", text=f"CONFIRMED  target {lg.classic_hit[1]}")
            self.big.config(fg=GREEN, text="IN RANGE")
            self.prox.config(text="Classic Bluetooth gives no distance - within ~10 m of this spot")
            self.tgt.config(text="Move slowly; a 0x07 packet would add a distance reading.")
            self.draw_bar(None, GREEN)
            self.sound_target = ("CLASSIC", None)
        else:
            self.banner.config(bg=GREY, fg="white", text="SESSION ENDED" if self.ended else
                               f"NO {cty.model_label(self.target).upper()} SIGNAL  -  move slowly, pause ~10 s per spot")
            self.big.config(fg=GREY, text="--")
            self.prox.config(text="")
            self.tgt.config(text="")
            self.draw_bar(None, GREY)
            self.sound_target = None
            if self.unver_clicks and not self.ended:
                strong = [u for u in lg.unver.values() if now - u.last <= 3 and u.ema is not None and u.ema >= -60]
                if strong:
                    self.sound_target = ("UNVERIFIED", max(u.ema for u in strong))
        others = [x for x in lg.tracks.values() if x.kind == "OTHER"]
        if others:
            o = max(others, key=lambda x: x.last)
            rs = "%.0f dBm" % o.ema if o.ema is not None else "no RSSI"
            self.otherl.config(text=f"Scanner check OK: {o.label.split(' - ')[0]} heard {now - o.last:.0f} s ago "
                                    f"({rs}) - this PC is receiving AirPods packets.")
        else:
            self.otherl.config(text="Scanner check (optional): open the lid of ANY other AirPods near the laptop for "
                                    "~5 s - a two-note chime and a blue line here prove the scanner works.")
        lines = []
        for k in ("CONFIRMED", "SUSPECTED", "OTHER"):
            b = lg.best[k]
            lines.append(f"{k:<10} " + (f"{b[0]} dBm at {self.fmt_t(b[1])}" if b else "none"))
        lines.append(f"{'CLASSIC':<10} " + (f"{lg.classic_hit[1][:30]}" if lg.classic_hit else
                                            "not configured" if self.address is None else "no answer yet"))
        self.strong.config(text="\n".join(lines))
        self.fill("ap", self.ap_lines(now))
        self.fill("classic", self.classic_lines())
        self.fill("unver", self.unver_lines(now))

    def fmt_t(self, t):
        if self.replay is not None:
            return f"t+{int(t) // 60:02d}:{int(t) % 60:02d}"
        return (dt.datetime.now() - dt.timedelta(seconds=self.clock() - t)).strftime("%H:%M:%S")

    def draw_bar(self, r, col):
        c = self.bar
        c.delete("all")
        w = max(c.winfo_width(), 200)
        for x in (-90, -80, -70, -60, -50, -40):
            px = int((x + 100) / 65 * w)
            c.create_line(px, 0, px, 34, fill="#2a3038")
            c.create_text(px + 3, 4, text=str(x), anchor="nw", fill="#5a626c", font=("Segoe UI", 8))
        if r is not None:
            c.create_rectangle(0, 8, int(max(0.0, min(1.0, (r + 100) / 65)) * w), 34, fill=col, width=0)

    def fill(self, key, lines):
        t = self.boxes[key]
        t.delete("1.0", "end")
        t.insert("end", "\n".join(lines))

    def ap_lines(self, now):
        lg = self.logic
        if not lg.tracks:
            return ["No type-0x07 packet of any model yet.", "",
                    "CONFIRMED needs the target model bytes",
                    "twice from one address within 15 s."]
        out = [f"{'tier':<10}{'address':<18}{'now':>5}{'max':>5}{'pkts':>6}{'ago':>6}  model"]
        for tr in sorted(lg.tracks.values(), key=lambda x: -x.last)[:14]:
            nowr = f"{tr.ema:.0f}" if tr.ema is not None and now - tr.last <= 6 else "--"
            out.append(f"{lg.tier_of(tr):<10}{tr.addr:<18}{nowr:>5}{str(tr.max or '--'):>5}{tr.n:>6}"
                       f"{now - tr.last:>6.0f}  {tr.label.split(' - ')[0]}")
        return out

    def classic_lines(self):
        if self.replay is not None:
            hist = self.logic.page_hist
            out = ["Replay: no radio is used.", f"Recorded page probes: {len(hist)}, "
                   f"answered {sum(1 for p in hist if p[1] == 'ANSWERED')}"]
            return out + [f"   {self.fmt_t(t)}  {v}  ({s} s)" for t, v, s in hist[-4:][::-1]]
        if self.address is None:
            return ["Not configured.", "", "Pass --address XX:XX:XX:XX:XX:XX (the PAIRED",
                    "target, see 'airpods_locator.py classic')", "to page it every 90 s and watch its",
                    "link and audio endpoint. BLE scanning", "works without it."]
        e, hist = self.eng, self.logic.page_hist
        nxt = ("running now (~5 s)" if e.page_running else
               f"in {max(0, e.page_next - time.monotonic()):.0f} s" if e.page_next and e.page_enabled else
               "off" if not e.page_enabled else "starting")
        out = [f"LIVE  page probe: {len(hist)} tries, {sum(1 for p in hist if p[1] == 'ANSWERED')} answered",
               f"      next {nxt}"]
        out += [f"      {self.fmt_t(t)}  {v}  ({s} s)" for t, v, s in hist[-3:][::-1]]
        out += [f"LIVE  link status: {e.link}", f"LIVE  audio endpoint: {ENDPOINT_STATES.get(self.endpoint, self.endpoint)}",
                "", f"CACHED  Windows record: '{e.dev_name or '?'}'", "CACHED  values are history, never a live signal."]
        return out

    def unver_lines(self, now):
        out = ["Find My (0x12) / undocumented (0x16 ...).",
               "AirPods 1/2 have no Find My support.",
               f"{'address':<18}{'now':>5}{'max':>5}{'pkts':>6}{'ago':>6}  type"]
        for u in sorted(self.logic.unver.values(), key=lambda x: -x.last)[:10]:
            nowr = f"{u.ema:.0f}" if u.ema is not None and now - u.last <= 6 else "--"
            out.append(f"{u.addr:<18}{nowr:>5}{str(u.max or '--'):>5}{u.n:>6}{now - u.last:>6.0f}  {u.label}")
        return out

    # ------------------------------------------------------------------ end
    def summary(self, reason):
        if self.prefix is None:
            return
        lg = self.logic
        conf = [x for x in lg.tracks.values() if x.confirmed_at is not None]
        lines = [f"AirPods finder session: {reason}; target model {self.target:04X}",
                 f"Duration {self.clock() / 60:.1f} min; packets {lg.n_raw}; Apple {lg.n_apple}; "
                 f"-127 no-reading {lg.n_sentinel}",
                 f"CONFIRMED over BLE: {len(conf)}"] + [f"   {x.addr} pkts {x.n} max {x.max}" for x in conf]
        lines.append(f"CONFIRMED over Classic: {lg.classic_hit[1] if lg.classic_hit else 'none'}")
        lines.append(f"Page probes: {len(lg.page_hist)}, answered {sum(1 for p in lg.page_hist if p[1] == 'ANSWERED')}")
        lines.append("Other 0x07 senders:")
        lines += [f"   {lg.tier_of(x)} {x.addr} {x.label} pkts {x.n} max {x.max}"
                  for x in lg.tracks.values() if x.confirmed_at is None] or ["   none"]
        lines.append(f"UNVERIFIED senders: {len(lg.unver)}")
        lines += [f"   {u.addr} {u.label} pkts {u.n} max {u.max}" for u in lg.unver.values()]
        with open(self.prefix + "summary.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def finish(self, reason):
        if self.ended:
            return
        self.ended = True
        self.eng.stop.set()
        self.sound_target = None
        self.event(f"END {reason}")
        self.summary(reason)
        self.rawf.flush()

    def on_close(self):
        self.finish("window closed")
        self.closing = True
        for f in (self.rawf, self.evf):
            try:
                f.close()
            except Exception:
                pass
        self.root.after(300, self.root.destroy)


def main(argv=None):
    args = parse_args(argv)
    if sys.stderr is None or os.path.basename(sys.executable).lower() == "pythonw.exe":
        os.makedirs(args.logdir, exist_ok=True)
        sys.stderr = open(os.path.join(args.logdir, "finder-err.txt"), "a", encoding="utf-8", buffering=1)
        sys.stdout = sys.stderr
    if sys.platform != "win32":
        sys.exit("airpods_finder.py needs Windows 10/11 (WinRT Bluetooth APIs and winsound).")
    import tkinter as tk
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    if not args.replay:
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001 | 0x00000002)  # keep awake
    root = tk.Tk()
    try:
        root.state("zoomed")
    except tk.TclError:
        root.geometry("1400x900")
    App(root, args)
    root.mainloop()
    ctypes.windll.kernel32.SetThreadExecutionState(0x80000000)  # restore normal power behaviour


if __name__ == "__main__":
    main()
