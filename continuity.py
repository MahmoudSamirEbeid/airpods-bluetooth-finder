"""
continuity.py - pure-Python Apple Continuity (BLE manufacturer data) parsing plus the evidence-tier
logic used by airpods_finder.py.

No Bluetooth, GUI or operating-system dependencies, so everything here is unit-testable on any machine.

Apple manufacturer data (company ID 0x004C; Windows strips the ID) is a sequence of TLVs:
    type (1 byte) | length (1 byte) | body (length bytes)
Type 0x07 "Proximity Pairing" is what AirPods broadcast while the lid is open or an earbud is out:
    07 19 | prefix | model hi | model lo | status | battery | charge/case | lid | colour | ... encrypted
The model bytes are written big-endian in the payload (AirPods 2 = 0F 20), while Windows shows the
USB-style product ID byte-swapped (PID 0x200F).
"""
import collections
import statistics

APPLE = 0x004C
AIRPODS2 = 0x0F20

# key = (payload[3] << 8) | payload[4].  Sources: public reverse-engineering tables (Wireshark
# packet-bluetooth.c, furiousMAC/continuity, AirPodsTray, librepods) - see docs/COMPATIBILITY.md.
MODELS = {
    0x0220: "AirPods (1st gen)", 0x0F20: "AirPods (2nd gen)", 0x1320: "AirPods (3rd gen)",
    0x3620: "AirPods 5", 0x0E20: "AirPods Pro", 0x1420: "AirPods Pro 2", 0x2420: "AirPods Pro 2 (USB-C)",
    0x2720: "AirPods Pro 3", 0x0A20: "AirPods Max", 0x1F20: "AirPods Max (USB-C)",
    0x0520: "BeatsX", 0x0620: "Beats Solo3", 0x0B20: "Powerbeats Pro",
}
CONTINUITY = {
    0x03: "AirPrint", 0x05: "AirDrop", 0x06: "HomeKit", 0x07: "ProximityPairing",
    0x08: "HeySiri", 0x09: "AirPlayTarget", 0x0A: "AirPlaySource", 0x0B: "MagicSwitch",
    0x0C: "Handoff", 0x0D: "TetheringTarget", 0x0E: "TetheringSource", 0x0F: "NearbyAction",
    0x10: "NearbyInfo", 0x12: "FindMy",
}
COMPANIES = {0x004C: "Apple", 0x0006: "Microsoft", 0x0075: "Samsung", 0x00E0: "Google"}


def valid_rssi(r):
    """Windows reports -127 dBm when it has no valid reading; treat it as presence without distance."""
    return isinstance(r, (int, float)) and not isinstance(r, bool) and -126 <= r < 0


def parse_model(s):
    """'0F20', '0x0f20', '0F 20' -> 0x0F20"""
    return int(str(s).replace(" ", "").lower().replace("0x", ""), 16)


def model_label(mid):
    if mid is None:
        return "no model bytes"
    return MODELS.get(mid) or f"unknown model {mid >> 8:02X} {mid & 0xFF:02X}"


def parse_tlvs(payload: bytes):
    """-> ([(type, declared_length, body_bytes)], [anomaly strings]). Never raises."""
    out, anomalies, i = [], [], 0
    while i < len(payload):
        if i + 2 > len(payload):
            anomalies.append(f"dangling byte at offset {i}")
            break
        t, ln = payload[i], payload[i + 1]
        body = payload[i + 2:i + 2 + ln]
        if len(body) < ln:
            anomalies.append(f"type 0x{t:02X} declares {ln} B but carries {len(body)}")
        out.append((t, ln, body))
        i += 2 + ln
    return out, anomalies


def decode_proximity_pairing(tlv: bytes):
    """Decode a full AirPods-style 0x07 TLV (type 0x07, length 0x19). Returns None for other shapes.
    Battery nibbles: 0-10 = 0-100 %, 15 = unknown / not visible."""
    if len(tlv) < 11 or tlv[0] != 0x07 or tlv[1] != 0x19:
        return None
    model = (tlv[3] << 8) | tlv[4]
    status = tlv[5]
    sender_left = bool(status & 0x20)
    s_nib, o_nib = tlv[6] >> 4, tlv[6] & 0x0F
    left, right = (s_nib, o_nib) if sender_left else (o_nib, s_nib)

    def pct(n):
        return n * 10 if n <= 10 else None

    return {"model_id": model, "model": model_label(model), "status": status,
            "left": pct(left), "right": pct(right), "case": pct(tlv[7] & 0x0F),
            "case_charging": bool((tlv[7] >> 4) & 0x4), "lid_byte": tlv[8], "color": tlv[9]}


def classify07(body: bytes, target=AIRPODS2):
    """Classify the BODY of a type-0x07 TLV. -> (kind, model_id, label)
    TARGET  model bytes equal the target model
    OTHER   a known AirPods/Beats model that is not the target (proves the scanner hears AirPods)
    SUSPECT unknown model, short frame, or the target bytes at an unexpected offset"""
    mid = (body[1] << 8) | body[2] if len(body) >= 3 else None
    if mid == target:
        return "TARGET", mid, f"{model_label(target)} ({target >> 8:02X} {target & 0xFF:02X})"
    tb = bytes([target >> 8, target & 0xFF])
    if tb in body[:8]:
        return "SUSPECT", mid, f"target bytes {tb.hex(' ').upper()} at an unusual offset"
    if mid is None:
        return "SUSPECT", None, f"short 0x07 frame ({len(body)} B)"
    if mid in MODELS:
        return "OTHER", mid, f"{MODELS[mid]} ({mid >> 8:02X} {mid & 0xFF:02X}) - not the target"
    return "SUSPECT", mid, model_label(mid)


class Track:
    """Per-address packet history with a smoothed RSSI (median of the last 4 s, then EMA)."""

    def __init__(self, addr, kind, label, t):
        self.addr, self.kind, self.label = addr, kind, label
        self.pk = collections.deque(maxlen=600)
        self.first = self.last = t
        self.n, self.max, self.max_t, self.ema, self.raw = 0, None, None, None, ""
        self.confirmed_at = None

    def add(self, t, rssi, raw=""):
        r = rssi if valid_rssi(rssi) else None
        self.pk.append((t, r))
        self.n += 1
        self.last, self.raw = t, raw
        if r is not None and (self.max is None or r > self.max):
            self.max, self.max_t = r, t
        recent = [x for (tt, x) in self.pk if x is not None and t - tt <= 4]
        if recent:
            m = statistics.median(recent)
            self.ema = m if self.ema is None else 0.45 * m + 0.55 * self.ema

    def count(self, now, window):
        return sum(1 for tt, _ in self.pk if now - tt <= window)


class FinderLogic:
    """Evidence tiers for one target model. Feed it raw advertisement records
    {"t": seconds, "addr": str, "rssi": int, "mfr": [[company_hex, payload_hex], ...]}.
    feed() returns a list of (event_kind, message, sound) tuples; sound is None or one of
    'confirmed' | 'suspected' | 'other'.  Nothing is ever confirmed from Find My, unknown types,
    cached records or a single packet."""

    def __init__(self, target=AIRPODS2, confirm_window=15.0, confirm_packets=2, other_every=60.0):
        self.target = target
        self.confirm_window, self.confirm_packets, self.other_every = confirm_window, confirm_packets, other_every
        self.tracks, self.unver = {}, {}
        self.best = {"CONFIRMED": None, "SUSPECTED": None, "OTHER": None}
        self.n_raw = self.n_apple = self.n_sentinel = 0
        self.classic_hit = None
        self.page_hist = []
        self._other_alert = -1e9

    def feed(self, rec):
        self.n_raw += 1
        apple = [bytes.fromhex(h) for c, h in rec.get("mfr", []) if str(c).upper() == "004C"]
        if not apple:
            return []
        self.n_apple += 1
        t, addr, rssi = rec["t"], rec["addr"], rec["rssi"]
        if not valid_rssi(rssi):
            self.n_sentinel += 1
        events = []
        for p in apple:
            for typ, ln, body in parse_tlvs(p)[0]:
                if typ == 0x07:
                    events += self._on07(addr, body, p.hex(), rssi, t)
                elif typ == 0x12 or typ not in CONTINUITY:
                    if typ == 0x12:
                        label = "Find My " + ("short" if ln == 2 else "full" if ln == 0x19 else f"len {ln}")
                    else:
                        label = f"undocumented type 0x{typ:02X}"
                    u = self.unver.get(addr) or self.unver.setdefault(addr, Track(addr, "UNVERIFIED", label, t))
                    u.add(t, rssi, p.hex())
        return events

    def _on07(self, addr, body, raw, rssi, t):
        kind, mid, label = classify07(body, self.target)
        tr = self.tracks.get(addr)
        new = tr is None
        if new:
            tr = self.tracks[addr] = Track(addr, kind, label, t)
        prev_last = tr.last
        tr.add(t, rssi, raw)
        ev = []
        if kind == "TARGET" and tr.confirmed_at is None and tr.count(t, self.confirm_window) >= self.confirm_packets:
            tr.confirmed_at = t
            ev.append(("CONFIRMED", f"{label} {addr}: {tr.count(t, self.confirm_window)} packets within "
                                    f"{self.confirm_window:.0f} s, rssi {rssi}", "confirmed"))
        elif new and kind == "TARGET":
            ev.append(("SUSPECTED", f"first {label} packet from {addr}, rssi {rssi} (waiting for a second)",
                       "suspected"))
        elif new and kind == "SUSPECT":
            ev.append(("SUSPECTED", f"0x07 {label} from {addr}, rssi {rssi}", "suspected"))
        elif kind == "OTHER" and (new or t - prev_last > 60) and t - self._other_alert >= self.other_every:
            self._other_alert = t
            ev.append(("OTHER", f"{label} heard from {addr}, rssi {rssi}", "other"))
        tier = self.tier_of(tr)
        if valid_rssi(rssi) and (self.best[tier] is None or rssi > self.best[tier][0]):
            self.best[tier] = (rssi, t, addr, label)
        return ev

    @staticmethod
    def tier_of(tr):
        if tr.confirmed_at is not None:
            return "CONFIRMED"
        return "OTHER" if tr.kind == "OTHER" else "SUSPECTED"

    def classic(self, now, how):
        """Classic Bluetooth evidence for the paired target (page answered / link connected)."""
        self.classic_hit = (now, how)
        return [("CONFIRMED", f"target over Bluetooth Classic: {how}", "confirmed")]

    def page_result(self, now, result, services, secs):
        answered = result == "SUCCESS" and bool(services)
        verdict = ("ANSWERED" if answered else
                   "no answer (page timeout)" if 4.8 <= secs <= 5.6 else f"no answer ({result})")
        self.page_hist.append((now, verdict, secs))
        ev = [("PAGE", f"{verdict} result={result} services={services} {secs}s", None)]
        if answered:
            ev += self.classic(now, f"answered a Bluetooth page ({services} services)")
        return ev

    def target_now(self, now, live_window=10.0):
        """-> (tier, track) to display: CONFIRMED > SUSPECTED > CLASSIC > (None, None).
        OTHER models are never displayed as the target."""
        live = [tr for tr in self.tracks.values() if now - tr.last <= live_window and tr.kind != "OTHER"]
        conf = [tr for tr in live if tr.confirmed_at is not None]
        pool = conf or live
        if pool:
            tr = max(pool, key=lambda x: x.ema if x.ema is not None else -200)
            return ("CONFIRMED" if tr.confirmed_at is not None else "SUSPECTED"), tr
        if self.classic_hit and now - self.classic_hit[0] <= 180:
            return "CLASSIC", None
        return None, None


def proximity(r):
    """Rough indoor distance words for an RSSI in dBm (2.4 GHz, body and walls make this very noisy)."""
    if r >= -55:
        return "VERY CLOSE (< ~1 m)"
    if r >= -65:
        return "CLOSE (~1-3 m, same room)"
    if r >= -75:
        return "NEAR (same / next room)"
    if r >= -85:
        return "FAR (another room)"
    return "VERY FAR / through walls"
