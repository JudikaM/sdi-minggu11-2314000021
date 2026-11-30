from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import security_lab as lab
from test_policy import report, finding


class ScanStateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.state, self.evidence = root / "state", root / "evidence"
        self.state.mkdir()
        self.evidence.mkdir()
        for attr, value in [("STATE", self.state), ("EVIDENCE", self.evidence)]:
            scope = patch.object(lab, attr, value)
            scope.start()
            self.addCleanup(scope.stop)
        (self.state / "image.tar").write_bytes(b"training archive")
        self.image = {"image_id": "training", "archive_sha256": lab.sha(self.state / "image.tar")}
        lab.save(self.state / "image.json", self.image)
        self.make_scan(report([]))

    def make_scan(self, data):
        lab.save(self.evidence / "vulnerabilities.json", data)
        lab.save(self.evidence / "sbom.cdx.json", {"bomFormat": "CycloneDX", "components": [{"name": "demo"}]})
        lab.save(self.evidence / "scan-manifest.json", {"status": "COMPLETE", **self.image,
                 "report_sha256": lab.sha(self.evidence / "vulnerabilities.json"),
                 "sbom_sha256": lab.sha(self.evidence / "sbom.cdx.json")})

    def test_linked_scan_passes(self):
        self.assertEqual(lab.gate(), 0)

    def test_linked_critical_scan_blocks(self):
        self.make_scan(report([finding("CRITICAL")]))
        self.assertEqual(lab.gate(), 1)

    def test_changed_report_invalidates_prior_pass(self):
        lab.gate()
        (self.evidence / "vulnerabilities.json").write_text("{}")
        with self.assertRaises(ValueError):
            lab.gate()
        self.assertEqual(lab.load(self.evidence / "gate.json")["decision"], "ERROR")

    def test_incomplete_scan_cannot_pass(self):
        lab.save(self.evidence / "scan-manifest.json", {"status": "ERROR"})
        with self.assertRaises(ValueError):
            lab.gate()


if __name__ == "__main__":
    unittest.main()
