"""Reproducibility tests: the published numbers in docs/EXPERIMENTS.md must follow from the anonymized
captures in data/captures. Pure Python, any OS."""
import gzip
import json
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
import continuity as cty  # noqa: E402
import reanalyze  # noqa: E402

DATA = os.path.join(ROOT, "data", "captures")


def load(name):
    return reanalyze.load(os.path.join(DATA, name))


class TestDataset(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = {n: load(n) for n in sorted(os.listdir(DATA)) if n.endswith(".jsonl.gz")}
        cls.stats = {n: reanalyze.file_stats(r) for n, r in cls.files.items()}

    def test_totals(self):
        self.assertEqual(len(self.files), 5)
        self.assertEqual(sum(s["raw_adverts"] for s in self.stats.values()), 14716)
        self.assertEqual(sum(s["apple_adverts"] for s in self.stats.values()), 5513)

    def test_no_airpods2_anywhere(self):
        self.assertEqual(sum(s["airpods2_0F20_packets"] for s in self.stats.values()), 0)

    def test_only_proximity_pairing_is_the_reference_pair(self):
        models = {x["model"] for s in self.stats.values() for x in s["type07"]}
        self.assertEqual(models, {"3620"})
        s4 = self.stats["04-diagnostic-session.jsonl.gz"]
        self.assertEqual(s4["type07"][0]["packets"], 444)
        self.assertEqual(s4["type07"][0]["declared_len"], 0x19)

    def test_long_capture_has_no_proximity_pairing(self):
        s2 = self.stats["02-long-passive-25min.jsonl.gz"]
        self.assertEqual(s2["type07"], [])
        self.assertEqual(s2["raw_adverts"], 7291)
        self.assertEqual(s2["rssi_minus127"], 99)

    def test_raw_and_bleak_pipelines_agree(self):
        d = reanalyze.diag_stats(self.files["04-diagnostic-session.jsonl.gz"])
        self.assertEqual(d["raw_type07"], d["bleak_type07"])
        self.assertEqual(d["raw_type07"], 444)

    def test_closed_case_steps_have_no_0x07(self):
        d = reanalyze.diag_stats(self.files["04-diagnostic-session.jsonl.gz"])
        self.assertEqual(d["per_step"]["baseline"]["type07_packets"], 0)
        self.assertEqual(d["per_step"]["closed_near"]["type07_packets"], 0)

    def test_0x16_looks_like_a_phone_not_airpods(self):
        s4 = self.stats["04-diagnostic-session.jsonl.gz"]
        self.assertEqual(s4["flags_by_type"]["0x16"], {"with Flags AD": 105})
        self.assertEqual(s4["flags_by_type"]["0x07"], {"no Flags AD": 444})
        d = reanalyze.diag_stats(self.files["04-diagnostic-session.jsonl.gz"])
        self.assertGreaterEqual(d["correlation_10s_bins"]["0x16 vs NearbyInfo #1"]["r"], 0.9)

    def test_classic_page_probes_unanswered(self):
        f = reanalyze.finder_stats(self.files["05-finder-session.jsonl.gz"])
        self.assertEqual((f["page_probes"], f["answered"]), (7, 0))
        self.assertEqual((f["page_seconds_min"], f["page_seconds_max"]), (5.1, 5.1))

    def test_replay_through_finder_logic(self):
        """AirPods 2 target: nothing confirmed. Reference model as target: confirmed. Same real data."""
        recs = [r for r in self.files["04-diagnostic-session.jsonl.gz"] if r["eng"] == "raw"]
        for target, expect in ((0x0F20, 0), (0x3620, 2)):
            lg = cty.FinderLogic(target)
            for r in recs:
                lg.feed(r)
            confirmed = [t for t in lg.tracks.values() if t.confirmed_at is not None]
            self.assertEqual(len(confirmed), expect, f"target {target:04X}")

    def test_files_are_valid_gzip_without_name(self):
        for n in self.files:
            with open(os.path.join(DATA, n), "rb") as f:
                head = f.read(10)
            self.assertEqual(head[:2], b"\x1f\x8b")
            self.assertEqual(head[3] & 0x08, 0, f"{n}: gzip header stores a file name")
            with gzip.open(os.path.join(DATA, n), "rt", encoding="utf-8") as g:
                for line in g:
                    json.loads(line)


if __name__ == "__main__":
    unittest.main()
