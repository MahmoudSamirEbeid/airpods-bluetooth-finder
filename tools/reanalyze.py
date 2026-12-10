#!/usr/bin/env python3
"""
reanalyze.py - reproduce every number in docs/EXPERIMENTS.md from the anonymized captures.

Usage:  python tools/reanalyze.py [data/captures] [--json]
Pure standard library; runs on any OS.
"""
import collections
import glob
import gzip
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import continuity as cty  # noqa: E402

TYPE_NAMES = {0x07: "0x07 ProximityPairing", 0x10: "0x10 NearbyInfo", 0x12: "0x12 FindMy", 0x16: "0x16 undocumented",
              0x0C: "0x0C Handoff"}


def load(path):
    with gzip.open(path, "rt", encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def apple_tlvs(r):
    out = []
    for c, h in r.get("mfr", []):
        if c == "004C":
            out += cty.parse_tlvs(bytes.fromhex(h))[0]
    return out


def med(v):
    v = [x for x in v if cty.valid_rssi(x)]
    return round(statistics.median(v), 1) if v else None


def pearson(xs, ys):
    if len(xs) < 5:
        return None
    mx, my = statistics.mean(xs), statistics.mean(ys)
    num = sum((a - mx) * (b - my) for a, b in zip(xs, ys))
    den = (sum((a - mx) ** 2 for a in xs) * sum((b - my) ** 2 for b in ys)) ** 0.5
    return round(num / den, 2) if den else None


def file_stats(recs):
    raw = [r for r in recs if r["eng"] == "raw"]
    apple = [r for r in raw if any(c == "004C" for c, _ in r["mfr"])]
    types = collections.Counter(t for r in apple for t, _, _ in apple_tlvs(r))
    c07 = collections.defaultdict(list)
    flags = collections.defaultdict(collections.Counter)
    advs = collections.defaultdict(collections.Counter)
    for r in apple:
        for t, ln, body in apple_tlvs(r):
            if t == 0x07:
                mid = (body[1] << 8) | body[2] if len(body) >= 3 else None
                c07[(ln, mid)].append(r)
            if r.get("flags") is not None:
                flags[t]["with Flags AD" if r["flags"] else "no Flags AD"] += 1
            advs[t][r.get("adv")] += 1
    s = {"records": len(recs), "raw_adverts": len(raw), "apple_adverts": len(apple),
         "addresses": len({r["addr"] for r in raw}),
         "rssi_minus127": sum(1 for r in raw if not cty.valid_rssi(r["rssi"])),
         "duration_s": round(max(r["t"] for r in recs) - min(r["t"] for r in recs), 1) if recs else 0,
         "apple_types": {f"0x{t:02X}": n for t, n in sorted(types.items())},
         "type07": [], "airpods2_0F20_packets": 0,
         "flags_by_type": {f"0x{t:02X}": dict(v) for t, v in sorted(flags.items())},
         "adv_by_type": {f"0x{t:02X}": dict(v) for t, v in sorted(advs.items())}}
    for (ln, mid), rs in sorted(c07.items(), key=lambda kv: -len(kv[1])):
        v = [r["rssi"] for r in rs if cty.valid_rssi(r["rssi"])]
        s["type07"].append({"declared_len": ln, "model": f"{mid:04X}" if mid is not None else None,
                            "model_name": cty.model_label(mid), "packets": len(rs),
                            "addresses": len({r["addr"] for r in rs}), "t_first": rs[0]["t"], "t_last": rs[-1]["t"],
                            "rssi_max": max(v) if v else None, "rssi_min": min(v) if v else None})
        if mid == cty.AIRPODS2:
            s["airpods2_0F20_packets"] += len(rs)
    return s


def bins(raw, key_of, width=10.0):
    """strongest valid RSSI per (series, time bin)"""
    out = collections.defaultdict(dict)
    for r in raw:
        if not cty.valid_rssi(r["rssi"]):
            continue
        for k in key_of(r):
            b = int(r["t"] // width)
            out[k][b] = max(out[k].get(b, -999), r["rssi"])
    return out


def diag_stats(recs):
    raw = [r for r in recs if r["eng"] == "raw"]
    bl = [r for r in recs if r["eng"] == "bleak"]
    marks = [r for r in recs if r["eng"] == "marker"]
    steps = {}
    for m in marks:
        if m["event"] in ("step_start", "step_end"):
            steps.setdefault(m["step"], {})[m["event"]] = m["t"]

    def kinds(r):
        ks = []
        for t, _, _ in apple_tlvs(r):
            if t == 0x07:
                ks.append("0x07")
            elif t == 0x16:
                ks.append("0x16")
            elif t == 0x12:
                ks.append("FindMy")
            elif t == 0x10:
                ks.append("Nearby:" + r["addr"])
        return ks

    b = bins(raw, kinds)
    nearby = sorted([k for k in b if k.startswith("Nearby:")], key=lambda k: -len(b[k]))[:2]
    corr = {}
    for a in ("0x16", "FindMy"):
        for c in ["0x07"] + nearby:
            shared = sorted(set(b[a]) & set(b[c]))
            corr[f"{a} vs {'NearbyInfo #%d' % (nearby.index(c) + 1) if c in nearby else c}"] = {
                "r": pearson([b[a][i] for i in shared], [b[c][i] for i in shared]), "bins": len(shared)}
    shared = sorted(set(b["0x16"]) & set(b["FindMy"]))
    corr["0x16 vs FindMy"] = {"r": pearson([b["0x16"][i] for i in shared], [b["FindMy"][i] for i in shared]),
                              "bins": len(shared)}
    life = collections.OrderedDict()
    for r in raw:
        for t, ln, body in apple_tlvs(r):
            name = TYPE_NAMES.get(t, f"0x{t:02X}") + (f" status {body[0]:02X}" if t == 0x12 and body else "")
            k = (r["addr"], name)
            x = life.setdefault(k, [r["t"], r["t"], 0])
            x[1], x[2] = r["t"], x[2] + 1
    lifetimes = [{"addr": a, "type": n, "t_first": round(f, 1), "t_last": round(la, 1), "packets": c}
                 for (a, n), (f, la, c) in life.items() if c >= 3 and not n.startswith("0x10")]
    per_step = {}
    for key, se in steps.items():
        t0, t1 = se.get("step_start"), se.get("step_end")
        if t0 is None or t1 is None:
            continue
        w = [r for r in raw if t0 <= r["t"] <= t1]
        fm, x16 = collections.defaultdict(list), []
        n07 = 0
        for r in w:
            for t, _, _ in apple_tlvs(r):
                n07 += t == 0x07
                if t == 0x12:
                    fm[r["addr"]].append(r["rssi"])
                if t == 0x16:
                    x16.append(r["rssi"])
        per_step[key] = {"seconds": round(t1 - t0, 1), "type07_packets": n07,
                         "findmy_senders": {a: {"packets": len(v), "median": med(v)} for a, v in fm.items()},
                         "type16_median": med(x16), "type16_packets": len(x16)}
    drop = {}
    bs = steps.get("baseline", {})
    if "step_start" in bs and "step_end" in bs:
        t0, t1 = bs["step_start"], bs["step_end"]
        top = nearby[0].split(":", 1)[1] if nearby else None
        for label, pred in (("0x10 NearbyInfo #1 (phone)", lambda r, t: t == 0x10 and r["addr"] == top),
                            ("0x12 FindMy (all)", lambda r, t: t == 0x12), ("0x16 (all)", lambda r, t: t == 0x16)):
            before = [r["rssi"] for r in raw if t0 - 300 <= r["t"] < t0 - 5 for t, _, _ in apple_tlvs(r) if pred(r, t)]
            during = [r["rssi"] for r in raw if t0 <= r["t"] <= t1 for t, _, _ in apple_tlvs(r) if pred(r, t)]
            drop[label] = {"median_before": med(before), "median_during_baseline": med(during)}
    raw07 = sum(1 for r in raw for t, _, _ in apple_tlvs(r) if t == 0x07)
    return {"raw_type07": raw07, "bleak_type07": sum(1 for r in bl if r["pp"] or r["ppo"]),
            "bleak_models": dict(collections.Counter(r["model"] for r in bl if r["model"])),
            "steps": steps, "per_step": per_step, "baseline_walk_away": drop, "correlation_10s_bins": corr, "lifetimes": lifetimes}


def finder_stats(recs):
    pages = [r for r in recs if r["eng"] == "classic"]
    secs = [p["secs"] for p in pages]
    return {"page_probes": len(pages),
            "answered": sum(1 for p in pages if p["result"] == "SUCCESS" and p["services"]),
            "page_seconds_min": min(secs) if secs else None, "page_seconds_max": max(secs) if secs else None}


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    d = args[0] if args else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "captures")
    out = {}
    for f in sorted(glob.glob(os.path.join(d, "*.jsonl.gz"))):
        recs = load(f)
        name = os.path.basename(f)
        s = file_stats(recs)
        if any(r["eng"] == "bleak" for r in recs):
            s["diagnostic"] = diag_stats(recs)
        if any(r["eng"] == "classic" for r in recs):
            s["finder"] = finder_stats(recs)
        out[name] = s
    tot = {"files": len(out), "raw_adverts": sum(s["raw_adverts"] for s in out.values()),
           "apple_adverts": sum(s["apple_adverts"] for s in out.values()),
           "airpods2_0F20_packets": sum(s["airpods2_0F20_packets"] for s in out.values())}
    out["_total"] = tot
    if "--json" in sys.argv:
        print(json.dumps(out, indent=1))
        return
    for name, s in out.items():
        if name == "_total":
            continue
        print(f"\n=== {name}: {s['raw_adverts']} adverts ({s['apple_adverts']} Apple) from {s['addresses']} addresses "
              f"in {s['duration_s']} s; RSSI -127 sentinel {s['rssi_minus127']}")
        print(f"    Apple types: {s['apple_types']}")
        print(f"    type 0x07: " + ("none" if not s["type07"] else ""))
        for x in s["type07"]:
            print(f"       len 0x{x['declared_len']:02X} model {x['model']} ({x['model_name']}): {x['packets']} pkts from "
                  f"{x['addresses']} addresses, t {x['t_first']}-{x['t_last']} s, RSSI {x['rssi_max']}..{x['rssi_min']}")
        print(f"    AirPods 2 (0F 20) packets: {s['airpods2_0F20_packets']}")
        if s["flags_by_type"] and any("with" in str(v) or "no" in str(v) for v in s["flags_by_type"].values()):
            print(f"    Flags AD by type: {s['flags_by_type']}")
        if "diagnostic" in s:
            dg = s["diagnostic"]
            print(f"    raw engine 0x07 {dg['raw_type07']} vs original bleak pipeline 0x07 {dg['bleak_type07']} "
                  f"{dg['bleak_models']}")
            for k, v in dg["per_step"].items():
                print(f"    step {k}: {v}")
            for k, v in dg["baseline_walk_away"].items():
                print(f"    baseline walk-away {k}: {v}")
            for k, v in dg["correlation_10s_bins"].items():
                print(f"    corr {k}: r={v['r']} (bins {v['bins']})")
            for x in dg["lifetimes"]:
                print(f"    lifetime {x['addr']} {x['type']:<26} t {x['t_first']:>7}-{x['t_last']:>7}  n={x['packets']}")
        if "finder" in s:
            print(f"    Classic page probes: {s['finder']}")
    print(f"\nTOTAL {tot}")


if __name__ == "__main__":
    main()
