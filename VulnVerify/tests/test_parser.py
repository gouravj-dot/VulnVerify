import json
import tempfile
import unittest
from pathlib import Path

from core.parser import load_findings, FindingInputError


class ParserTests(unittest.TestCase):
    def write_json(self, data):
        temp = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
        json.dump(data, temp)
        temp.close()
        self.addCleanup(Path(temp.name).unlink, missing_ok=True)
        return temp.name

    def test_loads_and_normalises_finding(self):
        path = self.write_json({"findings": [{
            "id": "A1", "type": "XSS", "severity": "high", "url": "https://example.com"
        }]})
        findings = load_findings(path)
        self.assertEqual(findings[0]["severity"], "High")
        self.assertEqual(findings[0]["status"], "Needs Validation")

    def test_rejects_duplicate_ids(self):
        item = {"id": "A1", "type": "XSS", "severity": "high", "url": "https://example.com"}
        path = self.write_json({"findings": [item, item]})
        with self.assertRaises(FindingInputError):
            load_findings(path)

    def test_rejects_invalid_severity(self):
        path = self.write_json({"findings": [{
            "id": "A1", "type": "XSS", "severity": "urgent", "url": "https://example.com"
        }]})
        with self.assertRaises(FindingInputError):
            load_findings(path)


if __name__ == "__main__":
    unittest.main()
