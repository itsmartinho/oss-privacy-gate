"""Unit tests for oss-privacy-gate."""
from __future__ import annotations

import contextlib
import io
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import privacy_gate


class PrivacyGateTests(unittest.TestCase):
    def test_blocks_secrets_private_ips_emails_and_local_paths(self) -> None:
        samples = [
            ("token = '" + "ghp_" + "1234567890abcdefghij1234567890abcd" + "'", "secret.github_token"),
            ("key = '" + "sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz123456" + "'", "secret.anthropic_key"),
            (".".join(map(str, (192, 168, 1, 42))), "network.lan_ipv4"),
            (".".join(map(str, (100, 100, 50, 12))), "network.tailscale_ip"),
            (".".join(("box", "tail1234a", "ts", "net")), "network.tailscale_fqdn"),
            ("fixture@" + "mail.invalid", "personal.email"),
            (r"C:\Users" + r"\fixture\project", "personal.home_path"),
            (json.dumps(r"C:\Users" + r"\fixture\project"), "personal.home_path"),
            ("/Users/" + "fixture/workspace", "personal.home_path"),
            ("/home/" + "fixture/workspace", "personal.home_path"),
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
            privacy_gate.scan_text("fixture@" + "mail.invalid  # privacy-gate: allow", "doc.py"),
            [],
        )

    def test_scanner_can_scan_its_own_sources_and_fixtures(self) -> None:
        root = pathlib.Path(__file__).resolve().parents[1]
        for path in (root / "privacy_gate.py", pathlib.Path(__file__)):
            self.assertEqual(privacy_gate.scan_file(path), [])

    def test_missing_inputs_and_invalid_config_never_report_clean(self) -> None:
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {}, clear=True):
            root = pathlib.Path(td)
            missing = str(root / "absent")
            bad = root / "bad.json"
            bad.write_text('{"rules": [{"id": "test", "pattern": "["}]}', encoding="utf-8")
            for args in ([missing], [td, missing], [td, "--terms-file", missing],
                         [td, "--config", missing], [td, "--config", str(bad)]):
                with self.subTest(args=args), contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(privacy_gate.main([*args, "--json"]), 1)
                    self.assertFalse(json.loads(out.getvalue())["clean"])
                    self.assertNotIn(td, out.getvalue())
            for rule in ({"id": [], "pattern": "x"}, {"id": "personal.email", "pattern": "x"}):
                bad.write_text(json.dumps({"rules": [rule]}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    privacy_gate.load_config_rules(bad)

    def test_sensitive_filename_is_blocked_and_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {}, clear=True):
            file = pathlib.Path(td) / ("fixture@" + "mail.invalid.txt")
            file.write_text("ordinary text", encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(privacy_gate.main([td, "--json"]), 2)
            self.assertNotIn(file.name, out.getvalue())
            self.assertTrue(json.loads(out.getvalue())["findings"])

    def test_utf16_text_and_case_insensitive_windows_home(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = pathlib.Path(td) / "notes.txt"
            path.write_text("first\nc:/users/" + "fixture/app", encoding="utf-16")
            self.assertEqual([(f.line, f.rule_id) for f in privacy_gate.scan_file(path)],
                             [(2, "personal.home_path")])

    def test_malformed_utf16_binary_short_circuit_and_backref_rules(self) -> None:
        self.assertIn("A", privacy_gate._decode(b"\xff\xfe\x41\x00\xd8"))
        backref_rule = privacy_gate.Rule("custom.dup", "custom", re.compile(r"\b(secret)\s+\1\b", re.I), "Duplicate token")
        hits = privacy_gate.scan_text("secret secret", "doc.txt", (backref_rule,))
        self.assertEqual([h.rule_id for h in hits], ["custom.dup"])

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            clean_bin = root / "asset.bin"
            clean_bin.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00" + ("fixture@" + "mail.invalid").encode() * 400)
            self.assertEqual(privacy_gate.scan_file(clean_bin), [])

            bad_name_bin = root / ("fixture@" + "mail.invalid.bin")
            bad_name_bin.write_bytes(b"\x00\x01\x02binary")
            findings = privacy_gate.scan_file(bad_name_bin)
            self.assertEqual([(f.path, f.rule_id) for f in findings], [("<redacted path>", "personal.email")])


class GitGateTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        self.path = self.root / "sample file.txt"
        env = patch.dict(os.environ, {
            "GIT_AUTHOR_NAME": "Demo", "GIT_COMMITTER_NAME": "Demo",
            "GIT_AUTHOR_EMAIL": "demo@example.org", "GIT_COMMITTER_EMAIL": "demo@example.org",
            "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
        })
        env.start()
        self.addCleanup(env.stop)
        self.git("init", "-q")
        self.git("commit", "--allow-empty", "-qm", "base")

    def git(self, *args: str) -> None:
        subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True)

    def test_staged_scans_added_plus_lines_and_ignores_worktree(self) -> None:
        self.path.write_text("ok\n++ b/fixture@" + "mail.invalid\n", encoding="utf-8")
        self.git("add", "--", self.path.name)
        self.path.write_text("clean\n", encoding="utf-8")
        hits = privacy_gate.scan_git_diff(self.root, ["--cached"])
        self.assertEqual([(f.path, f.line, f.rule_id) for f in hits],
                         [(self.path.name, 2, "personal.email")])

    def test_outgoing_history_checks_identity_message_and_reverted_content(self) -> None:
        private_email = "fixture@" + "mail.invalid"
        self.path.write_text(private_email, encoding="utf-8")
        self.git("add", "--", self.path.name)
        with patch.dict(os.environ, {"GIT_AUTHOR_EMAIL": private_email,
                                    "GIT_COMMITTER_EMAIL": private_email}):
            self.git("commit", "-qm", "Message " + private_email)
        self.path.write_text("ok", encoding="utf-8")
        self.git("commit", "-qm", "remove fixture", "--", self.path.name)
        hits = privacy_gate.scan_git_diff(self.root, ["HEAD~2..HEAD"])
        self.assertEqual([f.rule_id for f in hits].count("personal.email"), 4)
        self.assertNotIn(private_email, repr(hits))
        self.assertEqual(privacy_gate.scan_git_diff(self.root, ["HEAD~1..HEAD"]), [])

    def test_empty_and_deletion_commits_still_have_metadata(self) -> None:
        self.path.write_text("ok", encoding="utf-8")
        self.git("add", "--", self.path.name)
        self.git("commit", "-qm", "add file")
        self.git("commit", "--allow-empty", "-qm", "fixture@" + "mail.invalid")
        self.path.unlink()
        self.git("commit", "-qm", "fixture@" + "mail.invalid", "--", self.path.name)
        hits = privacy_gate.scan_git_diff(self.root, ["HEAD~2..HEAD"])
        self.assertEqual([f.rule_id for f in hits], ["personal.email", "personal.email"])

    def test_root_metadata_and_staged_identity(self) -> None:
        with patch.dict(os.environ, {"GIT_COMMITTER_EMAIL": "demo@" + "mail.invalid"}):
            hits = privacy_gate.scan_git_diff(self.root, ["--cached"])
            self.assertEqual([f.rule_id for f in hits], ["personal.email"])
        self.git("commit", "--allow-empty", "-qm", "fixture@" + "mail.invalid")
        hits = privacy_gate.scan_git_diff(self.root, ["--history"])
        self.assertEqual([f.rule_id for f in hits], ["personal.email"])

    def test_large_binary_blob_empty_range_and_reused_clean_blob_filename(self) -> None:
        private_email = "fixture@" + "mail.invalid"
        (self.root / "blob.bin").write_bytes(b"\x00\x01\x02" + private_email.encode() * 400)
        (self.root / "clean.txt").write_text("clean content\n", encoding="utf-8")
        self.git("add", "--", "blob.bin", "clean.txt")
        self.git("commit", "-qm", "add binary and clean text")
        self.assertEqual(privacy_gate.scan_git_diff(self.root, ["--history"]), [])
        self.assertEqual(privacy_gate.scan_git_diff(self.root, ["HEAD..HEAD"]), [])

        (self.root / (private_email + ".txt")).write_text("clean content\n", encoding="utf-8")
        self.git("add", "--", private_email + ".txt")
        self.git("commit", "-qm", "reuse clean blob with sensitive name")
        hits = privacy_gate.scan_git_diff(self.root, ["--history"])
        self.assertEqual([(f.path, f.rule_id) for f in hits], [("<redacted path>", "personal.email")])


if __name__ == "__main__":
    unittest.main()
