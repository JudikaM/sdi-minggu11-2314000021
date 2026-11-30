from copy import deepcopy
import unittest
from policy import evaluate


def report(items):
    return {"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": {"ImageID": "training"},
            "Results": [{"Target": "training-os", "Class": "os-pkgs", "Vulnerabilities": items}]}


def finding(severity, fixed=""):
    return {"VulnerabilityID": "TRAINING-001", "PkgName": "demo", "InstalledVersion": "1.0",
            "Severity": severity, "FixedVersion": fixed}


class PolicyTests(unittest.TestCase):
    def test_no_high_or_critical_passes(self):
        self.assertEqual(evaluate(report([finding("MEDIUM")]))["decision"], "PASS")

    def test_unfixed_critical_is_blocked(self):
        self.assertEqual(evaluate(report([finding("CRITICAL")]))["decision"], "BLOCK")

    def test_fixed_high_is_blocked_until_updated(self):
        self.assertEqual(evaluate(report([finding("HIGH", "1.1")]))["decision"], "BLOCK")

    def test_incomplete_or_invalid_scan_is_error(self):
        for value in [{}, report([]) | {"Results": []}, report([]) | {"ArtifactType": "filesystem"}]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                evaluate(value)

    def test_unknown_severity_and_broken_items_are_error(self):
        for item in [finding("TYPO"), {}, None]:
            with self.subTest(item=item), self.assertRaises(ValueError):
                evaluate(report([item]))


if __name__ == "__main__":
    unittest.main()
