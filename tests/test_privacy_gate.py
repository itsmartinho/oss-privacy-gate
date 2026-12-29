"""Unit tests for oss-privacy-gate."""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

import privacy_gate


class PrivacyGateTests(unittest.TestCase):
    def test_blocks_secrets_private_ips_emails_and_local_paths(self) -> None:
        samples = [
            ("token = '" + "ghp_" + "1234567890abcdefghij1234567890abcd" + "'", "secret.github_token"),
            ("key = '" + "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz123456" + "'", "secret.anthropic_key"),
            ("host = '192.168.1.42'", "network.lan_ipv4"),
            ("tailscale = '100.100.50.12'", "network.tailscale_ip"),
            ("fqdn = 'box.tail1234a.ts.net'", "network.tailscale_fqdn"),
            ("email = 'real.person@gmail.com'", "personal.email"),
            (r"win = 'C:\Users\johndoe\Projects\secret'", "personal.home_path"),
            ("win_json = 'C:\\\\Users\\\\johndoe\\\\Projects\\\\secret'", "personal.home_path"),
            ("mac = '/Users/johndoe/workspace/app'", "personal.home_path"),
            ("linux = '/home/deploybot/secrets'", "personal.home_path"),
        ]
        for text, expected in samples:
            with self.subTest(expected=expected):
                ids = {f.rule_id for f in privacy_gate.scan_text(text, "sample.txt")}
                self.assertIn(expected, ids, f"Expected {expected} in {ids}")

    def test_allows_rfc5737_rfc2606_and_placeholder_paths(self) -> None:
        clean = "\n".join([
            "endpoint: http://192.0.2.10:8080",
            "contact: maintainer@example.com",
            "mac: AA:BB:CC:DD:EE:FF",
            "path: /home/user/project",
            "win: C:\\Users\\example\\Documents",
        ])
        self.assertEqual(privacy_gate.scan_text(clean, "README.md"), [])

    def test_custom_terms_and_json_config_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            terms = root / "terms.txt"
            terms.write_text("# comment\nAcmeCorp\ninternal.local\n", encoding="utf-8")
            cfg = root / "config.json"
            cfg.write_text(json.dumps({
                "terms": ["SecretProjectX"],
                "rules": [{"id": "custom.ticket", "pattern": r"\bCORP-\d{4}\b", "description": "Internal ticket ID"}],
            }), encoding="utf-8")

            extra = [*privacy_gate.load_terms_file(terms), *privacy_gate.load_config_rules(cfg)]
            findings = privacy_gate.scan_text("Deploying AcmeCorp SecretProjectX for CORP-1234", "notes.md", extra)
            ids = {f.rule_id for f in findings}
            self.assertIn("custom.term_1", ids)
            self.assertIn("custom.config_term_1", ids)
            self.assertIn("custom.ticket", ids)

    def test_inline_allow_skips_line(self) -> None:
        self.assertEqual(
            privacy_gate.scan_text("lan = '192.168.1.10'  # privacy-gate: allow", "doc.py"),
            [],
        )


if __name__ == "__main__":
    unittest.main()
