"""Privacy guard: fails if any published file contains a real-looking Bluetooth address, a local user path,
an e-mail address, long identifying hex payloads or device names. Runs on any OS."""
import gzip
import os
import re
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
import anonymize_captures as an  # noqa: E402

MAC = re.compile(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}(?![0-9A-Fa-f:])")
ALLOWED_MAC = re.compile(r"^(00:00:00:00:[0-9A-F]{2}:[0-9A-F]{2}|XX:XX:XX:XX:XX:XX)$", re.I)
USER_PATH = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+(?!<|you|USER|\.\.\.)[^\\/\s\"'`]+", re.I)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LONG_HEX = re.compile(r"(?<![0-9a-fA-F-])[0-9a-fA-F]{24,}(?![0-9a-fA-F-])")
TEXT_EXT = {".py", ".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".cfg", ".gitignore", ".gitattributes", ""}


def published_files():
    for d, dirs, files in os.walk(ROOT):
        dirs[:] = [x for x in dirs if x not in (".git", "__pycache__", "captures")]
        for f in files:
            yield os.path.join(d, f)


def read_text(path):
    if path.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8") as g:
            return g.read()
    ext = os.path.splitext(path)[1].lower()
    if ext not in TEXT_EXT:
        return None
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


class TestPrivacy(unittest.TestCase):
    def test_no_identifiers_in_published_files(self):
        problems = []
        for p in published_files():
            txt = read_text(p)
            if txt is None:
                continue
            rel = os.path.relpath(p, ROOT)
            for m in MAC.findall(txt):
                if not ALLOWED_MAC.match(m):
                    problems.append(f"{rel}: Bluetooth address {m}")
            for m in USER_PATH.findall(txt):
                problems.append(f"{rel}: local user path {m}")
            for m in EMAIL.findall(txt):
                if not m.endswith("@users.noreply.github.com"):
                    problems.append(f"{rel}: e-mail {m}")
            if p.endswith(".gz"):
                for m in LONG_HEX.findall(txt):
                    problems.append(f"{rel}: long hex payload {m[:12]}...")
        self.assertEqual(problems, [])

    def test_anonymizer_strips_identifiers(self):
        fake = ":".join(["12", "34", "56", "78", "9A", "BC"])  # built at run time so this file stays clean
        line = ('{"eng": "raw", "t": 1.0, "ts": "2026-01-01T10:00:01.000", "addr": "' + fake + '", '
                '"rssi": -40, "adv_type": "SCANNABLE_UNDIRECTED", "name": "Someone\'s AirPods", '
                '"mfr": [["004C", "0719010f202ba9353100000123456789abcdef0123456789abcdef"], ["0006", "0109aabbcc"]], '
                '"sec": [["01", "1a"], ["09", "4a6f686e"]]}')
        out = an.anonymize([line])
        self.assertEqual(len(out), 1)
        o = out[0]
        self.assertEqual(o["addr"], "00:00:00:00:00:01")
        self.assertEqual(o["mfr"], [["004C", "0719010f20"], ["other", ""]])
        self.assertEqual(o["sec"], [["01", ""], ["09", ""]])
        self.assertTrue(o["flags"])
        flat = str(o)
        for bad in ("12:34:56", "Someone", "2026-01-01", "4a6f686e", "aabbcc"):
            self.assertNotIn(bad, flat)


if __name__ == "__main__":
    unittest.main()
