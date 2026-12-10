"""Windows-only smoke test: build the finder GUI in replay mode (no radio, no sound) and render real,
anonymized data. Skipped on other platforms or without a display."""
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
CAP = os.path.join(ROOT, "data", "captures", "04-diagnostic-session.jsonl.gz")


@unittest.skipUnless(sys.platform == "win32", "Windows only")
class TestFinderReplay(unittest.TestCase):
    def test_render_reference_pair(self):
        try:
            import tkinter as tk
            root = tk.Tk()
        except Exception as e:  # no display
            self.skipTest(f"no Tk display: {e}")
        root.withdraw()
        import airpods_finder as af
        args = af.parse_args(["--replay", CAP, "--replay-from", "700", "--mute"])
        app = af.App(root, args, test=True)
        for r in app.replay:
            if r["t"] > 700:
                break
            app.intake(r)
        app.render()
        self.assertIn("NO AIRPODS (2ND GEN) SIGNAL", app.banner.cget("text"))
        self.assertIn("Scanner check OK: AirPods 5", app.otherl.cget("text"))
        self.assertEqual([t for t in app.logic.tracks.values() if t.confirmed_at is not None], [])
        root.destroy()


if __name__ == "__main__":
    unittest.main()
