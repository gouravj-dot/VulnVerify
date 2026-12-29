import json
import tempfile
import unittest
from pathlib import Path

from core.scope import load_scope, ensure_in_scope, ScopeError


class ScopeTests(unittest.TestCase):
    def test_exact_host_allowlist(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as temp:
            json.dump({"allowed_hosts": ["example.com"], "timeout_seconds": 5}, temp)
            name = temp.name
        self.addCleanup(Path(name).unlink, missing_ok=True)
        hosts, timeout = load_scope(name)
        self.assertEqual(timeout, 5)
        self.assertEqual(ensure_in_scope("https://example.com/path", hosts), "example.com")

    def test_rejects_subdomain_not_explicitly_listed(self):
        with self.assertRaises(ScopeError):
            ensure_in_scope("https://sub.example.com/", {"example.com"})

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(ScopeError):
            ensure_in_scope("file:///etc/passwd", {"example.com"})


if __name__ == "__main__":
    unittest.main()
