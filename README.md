# Hermes Security Watchdog

A **silent-by-default nightly security probe** for [Hermes Agent](https://github.com/NousResearch/hermes-agent). Runs as a zero-token cron job — you hear nothing on a clean tick, and get a single grouped message when something changes or fails a posture check.

```
🔒 Nightly security check — 2 change(s), all clear

Routine operational drift only — likely safe.

1 cron jobs (1 new), 1 skills (1 new)

Cron jobs
  ➕ a4edbb259498 Bumblebee catalog refresh (weekly) [active]

Skills
  ➕ devops/bumblebee-scan/SKILL.md
```

## What it watches

| Category | Probes |
|----------|--------|
| **Static config** | `.env` permissions (must be 600), YOLO mode, `approvals.mode`, uncommitted Hermes source, git author audit |
| **Skill integrity** | SHA-256 hash of every `SKILL.md` — diffed nightly, catches injection/tamper |
| **Secret leakage** | Regex scan for API keys/tokens across skills, scripts, MEMORY.md, USER.md |
| **macOS posture** | FileVault, application firewall, SIP, LaunchAgent drift |
| **Identity** | [Have I Been Pwned](https://haveibeenpwned.com/API/v3) breach check on your emails (requires `HIBP_API_KEY`) |
| **SSH** | `authorized_keys` hash diff, `known_hosts` hash diff (catches MITM acceptance) |
| **Network** | SSL certificate expiry on your domains (alerts at <14 days), DNS MX record drift |
| **Hermes runtime** | Cron jobs, webhooks, MCP servers, skills, gateway platforms, Telegram allowed-users hash, config key changes |
| **Supply chain** | [Bumblebee](https://github.com/perplexityai/bumblebee) scan integration — auto-detected, silent if not installed |

## Privacy

SSH keys, Telegram allowlists, and other secrets are SHA-256-hashed before persisting to the snapshot. Raw values are **never written to disk**.

## Requirements

- [Hermes Agent](https://github.com/NousResearch/hermes-agent) installed at `~/.hermes/`
- macOS or Linux (macOS probes auto-skip on Linux)
- Python 3.11+
- `dig` for MX lookups (optional — probe skips silently if missing)

## Quick start

```bash
# 1. Copy the script
cp nightly_security_check.py ~/.hermes/scripts/

# 2. Configure (edit the top of the script, or use env vars)
export WATCHDOG_HIBP_EMAILS="you@gmail.com,work@domain.com"
export WATCHDOG_DOMAINS="yourdomain.com,otherdomain.com"
export WATCHDOG_GIT_AUTHORS="you,nousresearch,teknum"

# 3. Run once to establish baseline (will be silent)
python3 ~/.hermes/scripts/nightly_security_check.py

# 4. Register as a Hermes cron job
hermes cron create \
    --name "Nightly security check" \
    --schedule "0 3 * * *" \
    --script nightly_security_check.py \
    --no-agent \
    --deliver origin
```

The first run saves a baseline snapshot and prints nothing. From the second night onward, it diffs against the previous snapshot and only outputs findings when something changed.

## Configuration

All user-specific settings live at the top of the script, overridable via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `WATCHDOG_HIBP_EMAILS` | `user@example.com` | Comma-separated emails for HIBP breach lookup |
| `WATCHDOG_DOMAINS` | `example.com` | Comma-separated domains for SSL + MX monitoring |
| `WATCHDOG_GIT_AUTHORS` | `you,teknum,...` | Comma-separated git authors considered legitimate (lowercase match) |

The HIBP probe requires a paid API key (`$3.95/month`). Set it in `~/.hermes/.env`:

```
HIBP_API_KEY=your_hibp_key_here
```

Without the key, the probe silently skips.

## Bumblebee integration

If you run the [hermes-bumblebee-bridge](https://github.com/Deconstruct2021/hermes-bumblebee-bridge), the watchdog automatically picks up scan results from `~/.local/state/hermes-bumblebee-bridge/bumblebee-summary.json`. It flags:

- **New findings** against threat-intel catalogs
- **Stale scans** (>26 hours since last run — cron may be down)

No additional configuration needed. The probe is silent if Bumblebee isn't installed.

## Output

Clean ticks produce zero stdout — the cron job delivers nothing, costing no tokens.

When findings exist, output is a single message structured for readability:

1. **Header** — counts (X changes, Y warnings) + one-line interpretation
2. **Headline** — severity classification (critical / high / medium / low)
3. **Summary line** — e.g. "2 cron jobs (1 new, 1 removed), 3 skills (3 changed)"
4. **Detail sections** — grouped by category with ➕/➖ indicators

Severity classification:
- **Critical** — API key leakage, HIBP breach alerts, critical Bumblebee findings
- **High** — FileVault/firewall/SIP off, YOLO mode, approvals disabled, new LaunchAgents, high Bumblebee findings
- **Medium** — SSL expiry, DNS changes, uncommitted source
- **Low** — cron/skill/webhook drift (normal operational churn)

## Architecture

```
03:00 cron tick
    ↓
nightly_security_check.py  (no_agent=True)
    ↓
Probes (each isolated, fail-silent if data unavailable)
    ↓
Compare current snapshot to ~/.hermes/state/security/snapshot.json
    ↓
findings → format → print (if any)
    ↓              ↓
Save snapshot    Cron delivers to origin channel
(and YYYY-MM-DD.json backup)
```

Snapshots maintain a stable shape — new probes add keys, old keys are never removed, so adding probes never triggers mass "REMOVED" false positives.

## What this isn't

- **Not real-time intrusion detection** — use an EDR/SIEM for that
- **Not active threat hunting** — use LuLu, Little Snitch, etc.
- **Not a replacement for good hygiene** — keep your system updated, use strong passwords, enable 2FA

## Related

- [Hermes Agent](https://github.com/NousResearch/hermes-agent) — the platform this was built for
- [hermes-bumblebee-bridge](https://github.com/Deconstruct2021/hermes-bumblebee-bridge) — supply-chain scanner integration
- [Bumblebee](https://github.com/perplexityai/bumblebee) — the scanner itself, by Perplexity Security
- [Have I Been Pwned API](https://haveibeenpwned.com/API/v3) — breach data

## License

MIT
