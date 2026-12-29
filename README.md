# oss-privacy-gate

Zero-dependency Python **pre-publish & pre-PR privacy firewall** for developers and AI coding agents.

Check your files, Git history and draft messages for credentials and private identifiers before sharing them. Findings include the rule and location. The scanner omits matched text and redacts paths that trigger a rule.

## What It Blocks Out of the Box
- **Secrets & tokens:** Private key headers, GitHub/Google/Anthropic/OpenAI/AWS/Slack tokens, JWTs, Discord webhooks, RTSP/HTTP embedded credentials.
- **Private networks:** RFC 1918 LAN IPs (`192.168.x.x`, `10.x.x.x`, `172.16–31.x.x`), Tailscale CGNAT (`100.64–127.x.x`) & `*.ts.net` hostnames, hardware MAC addresses. *(RFC 5737 documentation IPs like `192.0.2.x` are allowed.)*
- **Personal identity & paths:** Non-placeholder email addresses (`@example.com` & GitHub `noreply` allowed) and workstation home paths (`C:\Users\<name>`, `/Users/<name>`, `/home/<name>`).
- **Your local private denylist:** Pass `--terms-file` (or `OSS_PRIVACY_TERMS`) and/or `--config` JSON (or `OSS_PRIVACY_CONFIG`) kept outside Git to block employer names, client brands, personal domains, or custom regexes.

## Usage

```bash
# Scan a clean-room repository directory before `git init` or publishing
python3 privacy_gate.py ./my-public-repo

# Check staged additions and the effective Git author and committer
python3 privacy_gate.py --staged --repo .

# Check a new repository before its first push (requires full history)
python3 privacy_gate.py --history --repo .

# Check every outgoing commit on a fork before pushing
python3 privacy_gate.py --git-range upstream/main..HEAD --repo ./my-fork

# Scan a draft GitHub PR or issue body from stdin
cat pr-body.md | python3 privacy_gate.py --text

# Add your local private terms denylist (kept outside the repo)
python3 privacy_gate.py --terms-file ~/.config/privacy-terms.txt --staged
```

Proceed only on exit code `0`. Code `1` means the scan could not finish, for example because a path, requested denylist or Git revision was unavailable. Code `2` indicates findings or a usage error. Use `--json` for machine-readable findings.

## What each scan covers

- Directory scans check relative filenames and text files, including UTF-16 and UTF-32 with a byte order mark. The scanner skips common build and cache directories, checks symlink targets as text and skips binary content. Review binary assets separately.
- `--staged` reads the Git index. Run a history check after committing to cover the actual author, committer and message, including any overrides.
- `--git-range BASE..TIP` checks commits reachable from `TIP` but absent from `BASE`. It checks each commit's metadata and added lines against its first parent, including content removed later. Use `--history` only when all history reachable from `HEAD` is yours to check.
- `# privacy-gate: allow` exempts a source line containing a deliberate fixture. It has no effect on filenames, commit metadata or `--text`. Review exemptions before publishing.

## Testing

```bash
python3 -m unittest discover -s tests -v
python3 privacy_gate.py .
```

## License

MIT — see [LICENSE](LICENSE).
