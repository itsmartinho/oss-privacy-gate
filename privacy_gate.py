#!/usr/bin/env python3
"""Zero-dependency pre-publish and pre-PR privacy firewall.

Scans files, directories, staged git diffs, git ranges (`upstream/main..HEAD`),
or stdin draft PR/issue bodies for secrets, private network addresses, local user
home paths, emails, and user-supplied private denylist terms (employers, clients,
personal domains, hostnames). Never prints raw matched secrets — reports only
file path, line number, rule ID, severity, and description.

Usage:
    python3 privacy_gate.py <path> [<path> ...]
    python3 privacy_gate.py --staged [--repo <dir>]
    python3 privacy_gate.py --git-range upstream/main..HEAD [--repo <dir>]
    python3 privacy_gate.py --text   (reads draft PR/issue body from stdin)

Exit codes:
    0  Clean (safe to publish / submit)
    2  Blocked (one or more privacy/secret violations found)
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import pathlib
import re
import subprocess
import sys
from typing import Iterable

SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}
BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".woff", ".woff2",
    ".ttf", ".otf", ".onnx", ".sqlite", ".db", ".zip", ".tgz", ".gz",
    ".pdf", ".psd", ".ai", ".indd", ".exe", ".dll", ".pyd", ".so",
}

# Documentation-safe RFC 2606 / RFC 5737 / placeholder values allowed in public docs & tests
SAFE_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "users.noreply.github.com")
SAFE_IPS = ("192.0.2.", "198.51.100.", "203.0.113.", "127.0.0.1", "0.0.0.0")
SAFE_HOME_USERS = {"user", "username", "example", "demo", "runner", "vscode", "app", "alice", "bob"}


@dataclasses.dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str  # "secret" | "network" | "personal" | "custom"
    pattern: re.Pattern[str]
    description: str


BUILTIN_RULES: tuple[Rule, ...] = (
    # --- Secrets & API credentials ---
    Rule("secret.private_key", "secret", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
         "Private cryptographic key block"),
    Rule("secret.github_token", "secret", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
         "GitHub personal/OAuth access token"),
    Rule("secret.google_api_key", "secret", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
         "Google API key"),
    Rule("secret.anthropic_key", "secret", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b"),
         "Anthropic API key"),
    Rule("secret.openai_key", "secret", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{24,}\b"),
         "OpenAI-format API key"),
    Rule("secret.aws_access_key", "secret", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
         "AWS access key ID"),
    Rule("secret.slack_token", "secret", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{15,}\b"),
         "Slack API token"),
    Rule("secret.jwt_token", "secret", re.compile(r"\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}\b"),
         "JWT / long-lived bearer token"),
    Rule("secret.discord_webhook", "secret", re.compile(r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
         "Discord webhook URL"),
    Rule("secret.rtsp_creds", "secret", re.compile(r"\brtsps?://[^/\s:@]+:[^/\s@]+@"),
         "RTSP URL containing embedded credentials"),
    Rule("secret.basic_auth_url", "secret", re.compile(r"\bhttps?://[^/\s:@]+:[^/\s@]+@(?!(?:example\.com|localhost|127\.0\.0\.1))"),
         "HTTP(S) URL containing embedded credentials"),

    # --- Private network & host identity ---
    Rule("network.lan_ipv4", "network", re.compile(r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"),
         "RFC 1918 private LAN IPv4 address (use RFC 5737 192.0.2.x in public examples)"),
    Rule("network.tailscale_ip", "network", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"),
         "Tailscale / RFC 6598 CGNAT IP address"),
    Rule("network.tailscale_fqdn", "network", re.compile(r"\b[a-z0-9-]+\.tail[a-z0-9]+\.ts\.net\b", re.I),
         "Tailscale MagicDNS hostname"),
    Rule("network.mac_address", "network", re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
         "Hardware MAC address"),

    # --- Personal identity & local workstation paths ---
    Rule("personal.email", "personal", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
         "Email address (use @example.com or GitHub noreply in public docs)"),
    Rule("personal.home_path", "personal", re.compile(r"(?:[A-Za-z]:[\\/]+Users[\\/]+([A-Za-z0-9._-]+)|/(?:Users|home)/([A-Za-z0-9._-]+)(?=/|\b))"),
         "Local workstation/server home directory path"),
)


@dataclasses.dataclass
class Finding:
    path: str
    line: int
    rule_id: str
    severity: str
    description: str


def load_terms_file(path: pathlib.Path, *, prefix: str = "custom.term") -> list[Rule]:
    """Load newline-separated literal private terms (employers, clients, domains, hosts)."""
    if not path.is_file():
        return []
    out: list[Rule] = []
    seen: set[str] = set()
    idx = 0
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        term = raw.strip()
        if not term or term.startswith("#") or term.lower() in seen:
            continue
        seen.add(term.lower())
        idx += 1
        out.append(
            Rule(
                f"{prefix}_{idx}",
                "custom",
                re.compile(re.escape(term), re.I),
                "Matched private term from local denylist",
            )
        )
    return out


def load_config_rules(path: pathlib.Path) -> list[Rule]:
    """Load custom regex rules and literal terms from a local JSON config file."""
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    rules: list[Rule] = []
    for idx, term in enumerate(data.get("terms", []), start=1):
        term = str(term).strip()
        if term:
            rules.append(Rule(f"custom.config_term_{idx}", "custom", re.compile(re.escape(term), re.I), "Matched configured private term"))
    for item in data.get("rules", []):
        flags = re.I if item.get("ignore_case", True) else 0
        rules.append(
            Rule(
                str(item["id"]),
                str(item.get("severity", "custom")),
                re.compile(str(item["pattern"]), flags),
                str(item.get("description", "Matched custom privacy rule")),
            )
        )
    return rules


def _is_safe_match(rule: Rule, match: re.Match[str]) -> bool:
    matched = match.group(0)
    if rule.rule_id == "personal.email":
        low = matched.lower()
        return any(low.endswith("@" + d) or low.endswith("." + d) for d in SAFE_EMAIL_DOMAINS)
    if rule.rule_id == "network.lan_ipv4":
        return any(matched.startswith(prefix) for prefix in SAFE_IPS)
    if rule.rule_id == "network.mac_address":
        up = matched.upper().replace("-", ":")
        return up in {"AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55"} or up.startswith("00:00:5E:00:53:")
    if rule.rule_id == "personal.home_path":
        user = (match.group(1) or match.group(2) or "").lower()
        return user in SAFE_HOME_USERS
    return False


def scan_text(text: str, source_name: str = "<stdin>", extra_rules: Iterable[Rule] = ()) -> list[Finding]:
    all_rules = (*BUILTIN_RULES, *extra_rules)
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "privacy-gate: allow" in line:
            continue
        for rule in all_rules:
            for m in rule.pattern.finditer(line):
                if _is_safe_match(rule, m):
                    continue
                findings.append(
                    Finding(
                        path=source_name,
                        line=lineno,
                        rule_id=rule.rule_id,
                        severity=rule.severity,
                        description=rule.description,
                    )
                )
                break  # one hit per rule per line
    return findings


def scan_file(path: pathlib.Path, extra_rules: Iterable[Rule] = ()) -> list[Finding]:
    if path.suffix.lower() in BINARY_EXTS:
        return []
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    if b"\x00" in raw[:4096]:
        return []
    text = raw.decode("utf-8", errors="ignore")
    return scan_text(text, str(path), extra_rules)


def iter_files(targets: list[pathlib.Path]) -> Iterable[pathlib.Path]:
    for t in targets:
        if t.is_file():
            yield t
        elif t.is_dir():
            for root, dirs, files in os.walk(t):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fn in sorted(files):
                    yield pathlib.Path(root) / fn


def scan_git_diff(repo: pathlib.Path, args: list[str], extra_rules: Iterable[Rule] = ()) -> list[Finding]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "diff", "--unified=0", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git diff exited {proc.returncode}")
    findings: list[Finding] = []
    cur_file = "<diff>"
    cur_line = 0
    for raw in proc.stdout.splitlines():
        if raw.startswith("+++ b/"):
            cur_file = raw[6:]
            continue
        if raw.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw)
            cur_line = int(m.group(1)) if m else 0
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            added = raw[1:]
            for f in scan_text(added, cur_file, extra_rules):
                findings.append(
                    Finding(
                        path=cur_file,
                        line=cur_line,
                        rule_id=f.rule_id,
                        severity=f.severity,
                        description=f.description,
                    )
                )
            cur_line += 1
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="Files or directories to scan")
    ap.add_argument("--staged", action="store_true", help="Scan staged git diff additions")
    ap.add_argument("--git-range", metavar="RANGE", help="Scan git diff additions for RANGE (e.g. upstream/main..HEAD)")
    ap.add_argument("--repo", default=".", help="Repository path for --staged / --git-range")
    ap.add_argument("--text", action="store_true", help="Scan text from stdin (e.g. draft PR or issue body)")
    ap.add_argument("--terms-file", type=pathlib.Path, help="Newline-separated private terms denylist (or OSS_PRIVACY_TERMS)")
    ap.add_argument("--config", type=pathlib.Path, help="JSON config file with custom rules/terms (or OSS_PRIVACY_CONFIG)")
    ap.add_argument("--json", action="store_true", help="Output JSON report")
    args = ap.parse_args(argv)

    extra: list[Rule] = []
    terms_path = args.terms_file or (pathlib.Path(os.environ["OSS_PRIVACY_TERMS"]) if os.environ.get("OSS_PRIVACY_TERMS") else None)
    if terms_path:
        extra.extend(load_terms_file(terms_path))
    cfg_path = args.config or (pathlib.Path(os.environ["OSS_PRIVACY_CONFIG"]) if os.environ.get("OSS_PRIVACY_CONFIG") else None)
    if cfg_path:
        extra.extend(load_config_rules(cfg_path))

    findings: list[Finding] = []
    if args.text:
        findings.extend(scan_text(sys.stdin.read(), "<stdin>", extra))
    elif args.staged:
        findings.extend(scan_git_diff(pathlib.Path(args.repo), ["--cached"], extra))
    elif args.git_range:
        findings.extend(scan_git_diff(pathlib.Path(args.repo), [args.git_range], extra))
    elif args.paths:
        targets = [pathlib.Path(p) for p in args.paths]
        for fp in iter_files(targets):
            findings.extend(scan_file(fp, extra))
    else:
        ap.error("Provide paths, --staged, --git-range, or --text")

    if args.json:
        print(json.dumps({
            "clean": len(findings) == 0,
            "count": len(findings),
            "findings": [dataclasses.asdict(f) for f in findings],
        }, indent=2))
    else:
        if not findings:
            print("PRIVACY GATE: PASS (0 violations)")
        else:
            print(f"PRIVACY GATE: BLOCKED ({len(findings)} violation(s))")
            for f in findings:
                print(f"  [{f.severity.upper()}] {f.path}:{f.line}  {f.rule_id} — {f.description}")

    return 0 if not findings else 2


if __name__ == "__main__":
    raise SystemExit(main())
