import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
J = ROOT / "examples/second.json"
L = J.with_suffix(".jsonl")
X = ROOT / "examples/first.xml"


def run(*args):
    return subprocess.run([sys.executable, ROOT / "nmor.py", "--report", *args],
                          capture_output=True, timeout=10)


class Reports(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "test"
        self.doc = json.loads(J.read_text())
        self.summary = self.doc["summary"]

    def reject(self, data):
        self.path.write_text(data)
        result = run(self.path)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_exports(self):
        for fmt in ["text", "json", "csv", "html"]:
            for path in (J, L, X):
                args = [path, "--format", fmt]
                expected = subprocess.check_output([ROOT / "nmor-offline", "--report", *args])
                result = run(*args)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(result.stdout, expected)
                for private in (b"private-fixture", b"192.0.2.", b"test-b"):
                    self.assertNotIn(private, result.stdout)

    def test_mixed(self):
        result = json.loads(run(X, "--compare", L, "--format", "json").stdout)
        self.assertEqual(result["first"]["total"], 4)
        self.assertEqual(result["second"]["total"], 5)
        self.assertIsNone(result["second"]["up"])
        self.assertEqual(result["second"]["assumed_up"], 0)

    def test_forged_totals(self):
        for key in self.summary.keys() - {"event", "elapsed_ms"}:
            old = self.summary[key]
            self.summary[key] = 999
            self.reject(json.dumps(self.doc))
            self.summary[key] = old

    def test_nonzero(self):
        ports = [dict(state=s) for s in ["open", "closed", "filtered", "error"]]
        ports[0]["service"] = dict(confidence="observed", tls=dict(error="sample"))
        self.doc["hosts"][0].update(scanned=True, ports=ports)
        self.summary.update(scanned=1, open=1, closed=1, filtered=1, errors=1,
                            services_observed=1, tls_errors=1)
        self.path.write_text(json.dumps(self.doc))
        self.assertEqual(run(self.path).returncode, 0)
        self.summary["tls_errors"] = 0
        self.reject(json.dumps(self.doc))

    def test_boolean(self):
        self.summary["open"] = False
        self.reject(json.dumps(self.doc))

    def test_duplicate(self):
        self.reject(J.read_text().replace('"open":0', '"open":999,"open":0'))

    def test_unscanned(self):
        self.doc["hosts"][0]["ports"].append({"state":"open"})
        self.summary["open"] = 1
        self.reject(json.dumps(self.doc))

    def test_truncated(self):
        self.reject(J.read_text()[:-4])
        self.reject(L.read_text().splitlines()[0])
        self.reject(X.read_text()[:-15])

    def test_jsonl(self):
        self.reject(L.read_text().replace('"open":0', '"open":999'))
        self.reject(L.read_text().replace("alpha.4", "alpha.3", 1))
        self.reject(L.read_text() + "\n" + L.read_text())

    def test_output(self):
        out = self.path.with_suffix(".html")
        self.path.write_text(J.read_text().replace('"open":0', '"open":999'))
        self.assertEqual(run(X, "--compare", self.path, "-o", out).returncode, 2)
        self.assertFalse(out.exists())
        self.assertEqual(run(J, "--format", "html", "-o", out).returncode, 0)
        saved = out.read_bytes()
        self.assertIn(b"<html", saved)
        self.assertEqual(run(X, "-o", out).returncode, 2)
        self.assertEqual(saved, out.read_bytes())

    def test_size(self):
        with self.path.open("wb") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
        self.assertEqual(run(self.path).returncode, 2)

    def test_symlink(self):
        self.path.symlink_to(J)
        self.assertEqual(run(self.path).returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
