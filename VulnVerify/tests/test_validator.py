import unittest
from validators.headers import inspect_headers


class HeaderValidatorTests(unittest.TestCase):
    def test_detects_missing_headers(self):
        observations = inspect_headers({}, "https")
        results = {item["check"]: item["result"] for item in observations}
        self.assertEqual(results["content-security-policy"], "Missing")
        self.assertEqual(results["strict-transport-security"], "Missing")
        self.assertEqual(results["clickjacking-protection"], "Missing")

    def test_accepts_frame_ancestors_as_clickjacking_control(self):
        observations = inspect_headers(
            {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"},
            "https",
        )
        clickjacking = next(
            item for item in observations if item["check"] == "clickjacking-protection"
        )
        self.assertEqual(clickjacking["result"], "Present")


if __name__ == "__main__":
    unittest.main()
