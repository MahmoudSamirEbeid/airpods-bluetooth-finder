#!/usr/bin/env python3
"""
anonymize_captures.py - turn a private capture (written by airpods_locator.py, airpods_diag.py or
airpods_finder.py) into a shareable, anonymized .jsonl.gz.

What is removed or replaced
  * Bluetooth addresses      -> per-file pseudonyms 00:00:00:00:00:01, 00:00:00:00:00:02 ... (first-seen order;
                                no mapping is stored anywhere)
  * wall-clock timestamps    -> dropped; only seconds since the capture started ("t") are kept
  * device names, service UUIDs, TX power, scan-response flags -> dropped
  * non-Apple manufacturer data -> company ID and payload dropped ("other")
  * other AD sections        -> only the AD type is kept (contents dropped); "flags" records whether a
                                Flags AD (type 0x01) was present
  * Apple Continuity payloads -> only each TLV header (type, declared length) plus the non-identifying
                                leading bytes listed in KEEP; every hash, auth tag, key, counter, battery
                                and encrypted byte is dropped
Kept: relative time, pseudonymous address, RSSI, advertisement PDU type, address type, Apple TLV structure.

Usage: python tools/anonymize_captures.py INPUT.jsonl OUTPUT.jsonl.gz
"""
import gzip
import io
import json
import sys

KEEP = {0x07: 3,   # prefix + model bytes (e.g. 01 0F 20)
        0x12: 1,   # Find My status byte
        0x16: 1}   # first byte of the undocumented 0x16 body (constant 0x00 in every capture)


def truncate_apple(hexstr):
    b, out, i = bytes.fromhex(hexstr), bytearray(), 0
    while i + 2 <= len(b):
        t, ln = b[i], b[i + 1]
        out += bytes([t, ln]) + b[i + 2:i + 2 + min(ln, KEEP.get(t, 0))]
        i += 2 + ln
    return out.hex()


def norm_mfr(m):
    pairs = list(m.items()) if isinstance(m, dict) else [tuple(x) for x in (m or [])]
    return [["004C", truncate_apple(h)] if str(c).upper() == "004C" else ["other", ""] for c, h in pairs]


def iso_seconds(ts):
    h, m, s = ts[11:13], ts[14:16], ts[17:]
    return int(h) * 3600 + int(m) * 60 + float(s)


def anonymize(lines):
    recs = [json.loads(x) for x in lines if x.strip()]
    pseudo = {}

    def p(addr):
        if addr not in pseudo:
            n = len(pseudo) + 1
            pseudo[addr] = f"00:00:00:00:{n >> 8:02X}:{n & 0xFF:02X}"
        return pseudo[addr]

    # time origin for records without "t" (finder Classic records): first record with both t and ts
    origin = next((iso_seconds(r["ts"]) - float(r["t"]) for r in recs if "t" in r and "ts" in r), None)
    out = []
    for r in recs:
        eng = r.get("eng")
        t = r.get("t")
        if t is None and origin is not None and "ts" in r:
            t = iso_seconds(r["ts"]) - origin
        if t is None:
            continue
        t = round(float(t), 3)
        if eng == "marker":
            o = {"eng": "marker", "t": t, "event": r.get("event")}
            for k in ("step", "stage", "label", "mode", "error"):
                if k in r:
                    o[k] = r[k]
        elif eng == "classic":
            if r.get("kind") != "page":
                continue  # AEP/link records can carry device names and addresses: not exported
            o = {"eng": "classic", "kind": "page", "t": t, "result": r.get("result"),
                 "services": r.get("services"), "secs": r.get("secs")}
        elif eng == "bleak":
            o = {"eng": "bleak", "t": t, "addr": p(r["addr"]), "rssi": r["rssi"], "pp": bool(r.get("pp")),
                 "ppo": bool(r.get("ppo")), "model": r.get("model")}
        elif eng in ("raw", None):
            o = {"eng": "raw", "t": t, "addr": p(r["addr"]), "rssi": r["rssi"],
                 "adv": r.get("adv_type") or r.get("adv"),
                 "addr_type": r.get("bluetooth_address_type") or r.get("addr_type"),
                 "mfr": norm_mfr(r.get("mfr")), "anon": True}
            if "sec" in r:
                o["sec"] = [[s[0], ""] for s in r["sec"]]
                o["flags"] = any(s[0] == "01" for s in r["sec"])
            else:
                o["flags"] = None  # not recorded by the bleak-based capture
            if eng is None:
                o["via"] = "bleak"
        else:
            continue
        out.append(o)
    return out


def write_gz(recs, path):
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as g:  # no name / time in the header
        for o in recs:
            g.write((json.dumps(o, separators=(",", ":")) + "\n").encode("utf-8"))
    with open(path, "wb") as f:
        f.write(buf.getvalue())


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as f:
        recs = anonymize(f)
    write_gz(recs, sys.argv[2])
    print(f"{len(recs)} records -> {sys.argv[2]}")


if __name__ == "__main__":
    main()
