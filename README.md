# oss-privacy-gate

Zero-dependency Python **pre-publish & pre-PR privacy firewall** for developers and AI coding agents.

Unlike secret-only scanners, `oss-privacy-gate` blocks both leaked credentials **and** personal/employer/client/network identifiers across directories, staged Git commits, PR diff ranges (`upstream/main..HEAD`), and draft PR/issue bodies (`--text`) — while **never printing raw matched secrets**.

## What It Blocks Out of the Box
- **Secrets & tokens:** Private key headers, GitHub/Google/Anthropic/OpenAI/AWS/Slack tokens, JWTs, Discord webhooks, RTSP/HTTP embedded credentials.
- **Private networks:** RFC 1918 LAN IPs (`192.168.x.x`, `10.x.x.x`, `172.16–31.x.x`), Tailscale CGNAT (`100.64–127.x.x`) & `*.ts.net` hostnames, hardware MAC addresses. *(RFC 5737 documentation IPs like `192.0.2.x` are allowed.)*
- **Personal identity & paths:** Non-placeholder email addresses (`@example.com` & GitHub `noreply` allowed) and workstation home paths (`C:\Users\<name>`, `/Users/<name>`, `/home/<name>`).
- **Your local private denylist:** Pass `--terms-file` (or `OSS_PRIVACY_TERMS`) and/or `--config` JSON (or `OSS_PRIVACY_CONFIG`) kept outside Git to block employer names, client brands, personal domains, or custom regexes.

## Usage

```bash
# Scan a clean-room repository directory before `git init` or publishing
python3 privacy_gate.py ./my-public-repo

# Scan staged Git additions before committing
python3 privacy_gate.py --staged --repo .

# Scan an upstream fork PR diff before pushing
python3 privacy_gate.py --git-range upstream/main..HEAD --repo ./my-fork

# Scan a draft GitHub PR or issue body from stdin
cat pr-body.md | python3 privacy_gate.py --text

# Add your local private terms denylist (kept outside the repo)
python3 privacy_gate.py --terms-file ~/.config/privacy-terms.txt --staged
```

Exit code `0` = clean (`PRIVACY GATE: PASS`), exit code `2` = blocked. Add `# privacy-gate: allow` on a line to explicitly exempt an intentional synthetic fixture.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
