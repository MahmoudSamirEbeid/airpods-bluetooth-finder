"""Unit tests for continuity.py (pure Python, any OS). Test vectors are synthetic, built from the
documented 0x07 layout; no real device payloads are used."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import continuity as cty  # noqa: E402


def frame07(model=0x0F20, prefix=0x01, status=0x2B, batt=0xA9, case=0x35, lid=0x31, color=0x00, ln=0x19):
    body = bytes([prefix, model >> 8, model & 0xFF, status, batt, case, lid, color]) + bytes(ln - 8)
    return bytes([0x07, ln]) + body


def rec(t, addr, payload, rssi=-60):
    return {"t": t, "addr": addr, "rssi": rssi, "mfr": [["004C", payload.hex()]]}


class TestParsing(unittest.TestCase):
    def test_tlv_split(self):
        p = bytes.fromhex("1005031c112233") + bytes.fromhex("1202000a")
        tl, an = cty.parse_tlvs(p)
        self.assertEqual([(t, ln) for t, ln, _ in tl], [(0x10, 5), (0x12, 2)])
        self.assertEqual(an, [])

    def test_truncated_and_dangling(self):
        tl, an = cty.parse_tlvs(bytes.fromhex("071901"))
        self.assertEqual(tl[0][0], 0x07)
        self.assertTrue(an and "declares 25" in an[0])
        self.assertIn("dangling", cty.parse_tlvs(bytes.fromhex("100100ff"))[1][0])

    def test_decode_airpods2(self):
        d = cty.decode_proximity_pairing(frame07())
        self.assertEqual(d["model_id"], 0x0F20)
        self.assertEqual(d["model"], "AirPods (2nd gen)")
        self.assertEqual((d["left"], d["right"], d["case"]), (100, 90, 50))  # status bit 0x20 -> sender is left
        self.assertIsNone(cty.decode_proximity_pairing(frame07(ln=0x10)))

    def test_model_parsing(self):
        for s in ("0F20", "0x0f20", "0F 20"):
            self.assertEqual(cty.parse_model(s), 0x0F20)
        self.assertEqual(cty.model_label(0x3620), "AirPods 5")
        self.assertIn("unknown model 99 20", cty.model_label(0x9920))

    def test_valid_rssi(self):
        self.assertTrue(cty.valid_rssi(-50))
        for bad in (-127, 0, None, True, -200):
            self.assertFalse(cty.valid_rssi(bad))


class TestClassify(unittest.TestCase):
    def body(self, **kw):
        return frame07(**kw)[2:]

    def test_kinds(self):
        self.assertEqual(cty.classify07(self.body())[0], "TARGET")
        self.assertEqual(cty.classify07(self.body(model=0x3620))[0], "OTHER")
        self.assertEqual(cty.classify07(self.body(model=0x9920))[0], "SUSPECT")
        self.assertEqual(cty.classify07(bytes([0x01, 0x0F]))[0], "SUSPECT")          # short frame
        odd = bytes([0x05, 0x99, 0x99, 0x0F, 0x20, 0, 0, 0])                          # 0F 20 at offset 3
        self.assertEqual(cty.classify07(odd)[0], "SUSPECT")

    def test_other_target(self):
        self.assertEqual(cty.classify07(self.body(model=0x3620), target=0x3620)[0], "TARGET")
        self.assertEqual(cty.classify07(self.body(), target=0x3620)[0], "OTHER")


class TestFinderLogic(unittest.TestCase):
    def test_single_packet_is_only_suspected(self):
        lg = cty.FinderLogic()
        ev = lg.feed(rec(0, "A", frame07()))
        self.assertEqual([e[0] for e in ev], ["SUSPECTED"])
        self.assertEqual(lg.target_now(1)[0], "SUSPECTED")

    def test_two_packets_within_window_confirm_even_with_sentinel(self):
        lg = cty.FinderLogic()
        lg.feed(rec(0, "A", frame07(), -61))
        ev = lg.feed(rec(3, "A", frame07(), -127))
        self.assertEqual([e[0] for e in ev], ["CONFIRMED"])
        self.assertEqual(lg.target_now(4)[0], "CONFIRMED")
        self.assertEqual(lg.n_sentinel, 1)
        self.assertEqual(lg.best["CONFIRMED"], None)  # -127 is never a strength reading

    def test_packets_too_far_apart_do_not_confirm(self):
        lg = cty.FinderLogic()
        lg.feed(rec(0, "A", frame07()))
        lg.feed(rec(26, "A", frame07()))
        self.assertIsNone(lg.tracks["A"].confirmed_at)

    def test_other_model_never_targets_and_is_rate_limited(self):
        lg = cty.FinderLogic()
        kinds = [e[0] for i in range(10) for e in lg.feed(rec(i, f"B{i}", frame07(model=0x3620)))]
        self.assertEqual(kinds, ["OTHER"])
        self.assertEqual(lg.target_now(10), (None, None))

    def test_findmy_and_unknown_types_never_confirm(self):
        lg = cty.FinderLogic()
        for i in range(50):
            self.assertEqual(lg.feed(rec(i, "C", bytes.fromhex("1202000a"), -35)), [])
            self.assertEqual(lg.feed(rec(i, "D", bytes.fromhex("16080011223344556677"), -35)), [])
        self.assertEqual(lg.target_now(50), (None, None))
        self.assertEqual({u.label for u in lg.unver.values()}, {"Find My short", "undocumented type 0x16"})

    def test_page_results(self):
        lg = cty.FinderLogic()
        self.assertEqual([e[0] for e in lg.page_result(0, "SUCCESS", 0, 5.1)], ["PAGE"])
        self.assertIn("page timeout", lg.page_hist[-1][1])
        self.assertEqual([e[0] for e in lg.page_result(1, "SUCCESS", 3, 1.2)], ["PAGE", "CONFIRMED"])
        self.assertEqual(lg.target_now(2)[0], "CLASSIC")

    def test_non_apple_ignored(self):
        lg = cty.FinderLogic()
        self.assertEqual(lg.feed({"t": 0, "addr": "E", "rssi": -40, "mfr": [["0006", "0109"]]}), [])
        self.assertEqual(lg.n_apple, 0)


if __name__ == "__main__":
    unittest.main()
