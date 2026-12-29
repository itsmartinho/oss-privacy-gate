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
    python3 privacy_gate.py --history [--repo <dir>]
    python3 privacy_gate.py --git-range upstream/main..HEAD [--repo <dir>]
    python3 privacy_gate.py --text   (reads draft PR/issue body from stdin)

Exit codes:
    0  Completed with no matches
    1  Incomplete scan (input, config, or Git error)
    2  Blocked (one or more privacy/secret violations found)
"""
from __future__ import annotations

import argparse
import codecs
import dataclasses
import difflib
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

# Documentation-safe RFC 2606 / RFC 5737 / placeholder values allowed in public docs & tests
SAFE_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "users.noreply.github.com")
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
    Rule("personal.home_path", "personal", re.compile(r"(?:[A-Za-z]:[\\/]+Users[\\/]+([A-Za-z0-9._-]+)|/(?:Users|home)/([A-Za-z0-9._-]+)(?=/|\b))", re.I),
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
    out: list[Rule] = []
    seen: set[str] = set()
    idx = 0
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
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
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or not all(isinstance(data.get(k, []), list) for k in ("terms", "rules")):
        raise ValueError("Invalid rule config")
    rules: list[Rule] = []
    for idx, term in enumerate(data.get("terms", []), start=1):
        if not isinstance(term, str):
            raise ValueError("Expected a text term")
        term = term.strip()
        if term:
            rules.append(Rule(f"custom.config_term_{idx}", "custom", re.compile(re.escape(term), re.I), "Matched configured private term"))
    for item in data.get("rules", []):
        if (not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"].strip()
                or not isinstance(item.get("pattern"), str) or not item["pattern"]):
            raise ValueError("Invalid custom rule")
        if item["id"] in {r.rule_id for r in BUILTIN_RULES}:
            raise ValueError("Custom rules cannot reuse builtin identifiers")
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
    if rule.rule_id in ("network.lan_ipv4", "network.tailscale_ip"):
        return any(int(part) > 255 for part in matched.split("."))
    if rule.rule_id == "network.mac_address":
        up = matched.upper().replace("-", ":")
        return up in {"AA:BB:CC:DD:EE:FF", "00:11:22:33:44:55"} or up.startswith("00:00:5E:00:53:")
    if rule.rule_id == "personal.home_path":
        user = (match.group(1) or match.group(2) or "").lower()
        return user in SAFE_HOME_USERS
    return False


def scan_text(text: str, source_name: str = "<stdin>", extra_rules: Iterable[Rule] = (),
              *, allow_inline: bool = True) -> list[Finding]:
    all_rules = (*BUILTIN_RULES, *extra_rules)
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if allow_inline and "privacy-gate: allow" in line:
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


def _decode(raw: bytes) -> str:
    if raw.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return raw.decode("utf-32")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16")
    if b"\x00" in raw[:4096]:
        return ""  # binary data
    return raw.decode("utf-8-sig", errors="replace")


def _scan_path(name: str, rules: tuple[Rule, ...]) -> tuple[str, list[Finding]]:
    hits = scan_text(name, "<redacted path>", rules, allow_inline=False)
    return ("<redacted path>" if hits else name), hits


def scan_file(path: pathlib.Path, extra_rules: Iterable[Rule] = (), *, name: str | None = None) -> list[Finding]:
    rules = tuple(extra_rules)
    label, hits = _scan_path(name or path.name, rules)
    if path.is_symlink():
        text = os.readlink(path)
    elif not path.is_file():
        raise OSError("Expected a regular file")
    else:
        text = _decode(path.read_bytes())
    return hits + scan_text(text, label, rules)


def _walk_error(exc: OSError) -> None:
    raise exc


def iter_files(targets: list[pathlib.Path]) -> Iterable[pathlib.Path]:
    for target in targets:
        if target.is_symlink() or target.is_file():
            yield target
        elif target.is_dir():
            for root, dirs, files in os.walk(target, onerror=_walk_error):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for d in dirs[:]:
                    child = pathlib.Path(root) / d
                    if child.is_symlink():
                        dirs.remove(d)
                        yield child
                for filename in sorted(files):
                    yield pathlib.Path(root) / filename
        else:
            raise OSError("Missing or unsupported scan target")


def _git(repo: pathlib.Path, *args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, check=True,
    ).stdout


def _scan_changes(repo: pathlib.Path, raw: bytes, rules: tuple[Rule, ...]) -> list[Finding]:
    """Use NUL-separated paths and exact blob IDs, independent of diff display options."""
    results: list[Finding] = []
    fields = raw.strip(b"\0").split(b"\0") if raw else []
    if len(fields) % 2:
        raise ValueError("Incomplete Git output")
    for pos in range(0, len(fields), 2):
        _, mode, before, after, _ = fields[pos].decode("ascii").split()
        if mode == "000000":  # deletion
            continue
        name, hits = _scan_path(fields[pos + 1].decode("utf-8", "replace"), rules)
        results.extend(hits)
        if mode == "160000":  # submodule, no file content in this repository
            continue
        new = _decode(_git(repo, "cat-file", "blob", after))
        additions = scan_text(new, name, rules)
        if additions and before.strip("0"):
            old = _decode(_git(repo, "cat-file", "blob", before))
            matcher = difflib.SequenceMatcher(None, old.splitlines(), new.splitlines())
            unchanged = {n for _, start, size in matcher.get_matching_blocks()
                         for n in range(start + 1, start + size + 1)}
            additions = [f for f in additions if f.line not in unchanged]
        results.extend(additions)
    return results


def scan_git_diff(repo: pathlib.Path, args: list[str], extra_rules: Iterable[Rule] = ()) -> list[Finding]:
    rules = tuple(extra_rules)
    options = ("--raw", "-z", "--no-abbrev", "--no-renames",
               "--no-ext-diff", "--no-textconv", "--no-color")
    results: list[Finding] = []
    if args == ["--cached"]:
        for role in ("AUTHOR", "COMMITTER"):
            identity = _git(repo, "var", f"GIT_{role}_IDENT").decode("utf-8", "replace")
            results.extend(scan_text(identity, f"<{role.lower()}>", rules, allow_inline=False))
        raw = _git(repo, "diff", "--cached", *options, "--")
        return results + _scan_changes(repo, raw, rules)

    if args == ["--history"]:
        if _git(repo, "rev-parse", "--is-shallow-repository").strip() != b"false":
            raise ValueError("Full history unavailable")
        revision = "HEAD"
    elif len(args) == 1 and re.fullmatch(r"(?!-)\S+(?<!\.)\.\.(?![.-])\S+", args[0]):
        revision = args[0]
    else:
        raise ValueError("Expected a two-dot commit range")
    commits = _git(repo, "rev-list", "--end-of-options", revision, "--").decode("ascii").splitlines()
    for commit in commits:
        # A net diff would miss both metadata and secrets removed in later commits.
        record = _git(repo, "show", "--format=%an%n%ae%n%cn%n%ce%n%B%x00", "--no-show-signature",
                      "--root", "--diff-merges=first-parent", *options, commit, "--")
        metadata, raw = record.split(b"\0", 1)
        results.extend(scan_text(metadata.decode("utf-8", "replace"), f"<commit {commit[:12]}>",
                                 rules, allow_inline=False))
        results.extend(_scan_changes(repo, raw.lstrip(b"\0\n"), rules))
    return results


def _scan_inputs(args: argparse.Namespace, rules: list[Rule]) -> list[Finding]:
    if args.text:
        return scan_text(sys.stdin.read(), "<stdin>", rules, allow_inline=False)
    if args.git_range is not None and args.git_range.startswith("-"):
        raise ValueError("Invalid commit range")
    if args.staged or args.history or args.git_range is not None:
        revision = "--cached" if args.staged else "--history" if args.history else args.git_range
        return scan_git_diff(pathlib.Path(args.repo), [revision], rules)
    findings: list[Finding] = []
    for value in args.paths:
        root = pathlib.Path(value)
        for path in iter_files([root]):
            name = path.name if path == root else path.relative_to(root).as_posix()
            findings.extend(scan_file(path, rules, name=name))
    return findings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="Files or directories to scan")
    ap.add_argument("--staged", action="store_true", help="Scan staged additions and current Git identities")
    ap.add_argument("--git-range", metavar="BASE..TIP", help="Scan each outgoing commit, including metadata")
    ap.add_argument("--history", action="store_true", help="Scan every commit reachable from HEAD before a first push")
    ap.add_argument("--repo", default=".", help="Repository path for Git scans")
    ap.add_argument("--text", action="store_true", help="Scan text from stdin (e.g. draft PR or issue body)")
    ap.add_argument("--terms-file", type=pathlib.Path, help="Newline-separated private terms denylist (or OSS_PRIVACY_TERMS)")
    ap.add_argument("--config", type=pathlib.Path, help="JSON config file with custom rules/terms (or OSS_PRIVACY_CONFIG)")
    ap.add_argument("--json", action="store_true", help="Output JSON report")
    args = ap.parse_args(argv)

    if sum((bool(args.paths), args.text, args.staged, args.history, args.git_range is not None)) != 1:
        ap.error("Choose one of paths, --staged, --history, --git-range, or --text")

    try:
        extra: list[Rule] = []
        terms_path = args.terms_file or os.environ.get("OSS_PRIVACY_TERMS")
        if terms_path:
            extra.extend(load_terms_file(pathlib.Path(terms_path)))
        cfg_path = args.config or os.environ.get("OSS_PRIVACY_CONFIG")
        if cfg_path:
            extra.extend(load_config_rules(pathlib.Path(cfg_path)))
        findings = _scan_inputs(args, extra)
    except (OSError, ValueError, re.error, subprocess.CalledProcessError) as exc:
        # Exception messages can contain a sensitive path, argument or expression.
        error = f"Incomplete scan ({type(exc).__name__}). Check inputs, Git history and configuration."
        if args.json:
            print(json.dumps({"clean": False, "error": error, "findings": []}))
        else:
            print(f"PRIVACY GATE: ERROR — {error}", file=sys.stderr)
        return 1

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
