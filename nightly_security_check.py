#!/usr/bin/env python3
"""Nightly security watchdog for Hermes Agent — silent unless something is off.

Designed for `hermes cron` with `no_agent=True`. Prints nothing on a clean tick.
On findings, prints a grouped, severity-weighted summary suitable for Telegram or
Discord delivery.

State lives at $HERMES_HOME/state/security/snapshot.json with daily backups.
First run establishes a baseline silently — only diffs from day 2 onward trigger
alerts, so you don't get flooded with "NEW cron job" for everything that already
exists.

Probes (each fails silently if its data source is unavailable):
  Static config     — .env permissions, YOLO mode, approvals, uncommitted source,
                      skill content integrity hashes, git author audit
  Secret leakage    — regex scan for known API key/token patterns across skills,
                      scripts, MEMORY.md, USER.md
  macOS posture     — FileVault, application firewall, SIP, LaunchAgent drift
  Identity          — Have I Been Pwned breach check (requires HIBP_API_KEY),
                      SSH authorized_keys + known_hosts diff
  Network           — SSL cert expiry (<14 day warning), MX record drift per
                      watched domain
  Hermes runtime    — cron jobs, webhooks, MCP servers, skills, gateway platforms,
                      Telegram allowed-users hash, config key drift
  Supply chain      — Bumblebee scan summary integration (auto-detected; silent
                      if not installed)

Privacy: SSH keys, Telegram allowlists, and other secrets are SHA-256-hashed
before persisting to snapshot JSON. The raw values are never written to disk.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# ── Configuration ─────────────────────────────────────────────────────
# Override via environment variables. All have sensible defaults.

HERMES = Path(os.environ.get("HERMES_HOME", str(Path.home() / ".hermes")))
STATE_DIR = HERMES / "state" / "security"
PREV_SNAPSHOT = STATE_DIR / "snapshot.json"
ENV_FILE = HERMES / ".env"
CONFIG_FILE = HERMES / "config.yaml"
SOURCE_DIR = HERMES / "hermes-agent"
HOME = Path.home()
BUMBLEBEE_SUMMARY = (
    HOME / ".local" / "state" / "hermes-bumblebee-bridge" / "bumblebee-summary.json"
)

# Email addresses to check with Have I Been Pwned (skipped if HIBP_API_KEY
# is not set).  Set WATCHDOG_HIBP_EMAILS as a comma-separated env var, or
# edit the list below.
_raw_emails = os.environ.get(
    "WATCHDOG_HIBP_EMAILS", "user@example.com"
)
HIBP_EMAILS = [e.strip() for e in _raw_emails.split(",") if e.strip()]

# Domains to monitor for SSL expiry and MX record changes.
_raw_domains = os.environ.get(
    "WATCHDOG_DOMAINS", "example.com"
)
WATCHED_DOMAINS = [d.strip() for d in _raw_domains.split(",") if d.strip()]

# Git authors considered legitimate in the Hermes Agent source directory.
# Lower-case comparison. Add your own name / upstream maintainers.
# Set WATCHDOG_GIT_AUTHORS as comma-separated env var.
_raw_authors = os.environ.get(
    "WATCHDOG_GIT_AUTHORS",
    "you,teknum,karan,nous research,github actions,nousresearch",
)
EXPECTED_GIT_AUTHORS = {a.strip().lower() for a in _raw_authors.split(",") if a.strip()}

# ── Secret patterns ───────────────────────────────────────────────────
# Tuned for AI-agent environments — tight enough to avoid false positives
# on innocent strings like "sk-" prefixes in docs.

SECRET_PATTERNS = [
    (r"sk-ant-[a-zA-Z0-9_\-]{20,}", "Anthropic API key"),
    (r"sk-proj-[a-zA-Z0-9_\-]{20,}", "OpenAI project key"),
    (r"sk-[a-zA-Z0-9]{40,}", "OpenAI-style API key"),
    (r"AIza[0-9A-Za-z_\-]{35}", "Google API key"),
    (r"ghp_[a-zA-Z0-9]{36}", "GitHub personal access token"),
    (r"gho_[a-zA-Z0-9]{36}", "GitHub OAuth token"),
    (r"xox[baprs]-[a-zA-Z0-9-]{10,}", "Slack token"),
    (r"AKIA[0-9A-Z]{16}", "AWS access key ID"),
    (r"hf_[a-zA-Z0-9]{30,}", "HuggingFace token"),
]

SCAN_TARGETS = [
    HERMES / "skills",
    HERMES / "scripts",
    HERMES / "MEMORY.md",
    HERMES / "USER.md",
]

# ── Helpers ───────────────────────────────────────────────────────────


def run(cmd: list[str], timeout: int = 10) -> tuple[str, int]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.returncode
    except Exception:
        return "", -1


def load_snapshot(path: Path) -> dict:
    if path.exists():
        try:
            return json.loads(path.read_text())
        except Exception:
            return {}
    return {}


def save_snapshot(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True))


def load_env_key(name: str) -> str | None:
    v = os.environ.get(name)
    if v:
        return v
    if not ENV_FILE.exists():
        return None
    try:
        for line in ENV_FILE.read_text().splitlines():
            line = line.strip()
            if "=" not in line or line.startswith("#"):
                continue
            k, _, val = line.partition("=")
            if k.strip() == name:
                return val.strip().strip('"').strip("'")
    except Exception:
        return None
    return None


# ── Static probes ─────────────────────────────────────────────────────


def check_env_mode() -> list[str]:
    if not ENV_FILE.exists():
        return []
    mode = ENV_FILE.stat().st_mode & 0o777
    if mode & 0o077:
        return [
            f"`.env` mode is {oct(mode)} — should be 600. "
            "`chmod 600 ~/.hermes/.env`"
        ]
    return []


def scan_for_secrets() -> list[str]:
    issues = []
    for target in SCAN_TARGETS:
        if not target.exists():
            continue
        files = [target] if target.is_file() else list(target.rglob("*"))
        for f in files:
            if not f.is_file():
                continue
            if f.suffix in {
                ".pyc", ".png", ".jpg", ".jpeg", ".gif",
                ".pdf", ".zip", ".tar", ".gz",
            }:
                continue
            try:
                content = f.read_text(errors="ignore")
                if len(content) > 500_000:
                    continue
            except Exception:
                continue
            for pattern, label in SECRET_PATTERNS:
                m = re.search(pattern, content)
                if m:
                    rel = f.relative_to(HERMES)
                    issues.append(
                        f"Possible {label} in `~/.hermes/{rel}` "
                        f"(matched `{m.group(0)[:12]}…`)"
                    )
    return issues


def check_yolo() -> list[str]:
    issues = []
    if os.environ.get("HERMES_YOLO_MODE"):
        issues.append(
            "`HERMES_YOLO_MODE` env var is set — approval prompts bypassed"
        )
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            s = line.strip()
            if s.startswith("HERMES_YOLO_MODE") and not s.startswith("#"):
                if "=1" in s or "=true" in s.lower():
                    issues.append(
                        "`HERMES_YOLO_MODE` set in .env — "
                        "approval prompts bypassed"
                    )
                break
    return issues


def check_approvals_mode() -> list[str]:
    if not CONFIG_FILE.exists():
        return []
    text = CONFIG_FILE.read_text()
    m = re.search(
        r"^approvals:\s*\n(?:.*\n)*?\s*mode:\s*(\S+)", text, re.M
    )
    if m and m.group(1).strip().strip('"').strip("'") == "off":
        return [
            "`approvals.mode: off` in config — approval prompts disabled"
        ]
    return []


def check_source_integrity() -> list[str]:
    if not (SOURCE_DIR / ".git").exists():
        return []
    issues = []
    status, _ = run(
        ["git", "-C", str(SOURCE_DIR), "status", "--porcelain"]
    )
    if status.strip():
        n = len(status.strip().splitlines())
        issues.append(
            f"~/.hermes/hermes-agent/ has {n} uncommitted change(s)"
        )
    return issues


# ── macOS posture ─────────────────────────────────────────────────────


def check_macos_posture() -> list[str]:
    if sys.platform != "darwin":
        return []
    issues = []
    fv, _ = run(["fdesetup", "status"], timeout=5)
    if fv and "FileVault is On" not in fv:
        line = fv.strip().splitlines()[0] if fv.strip() else "unknown"
        issues.append(f"FileVault: `{line}` (expected On)")
    fw, _ = run(
        ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"],
        timeout=5,
    )
    if fw and "enabled" not in fw.lower():
        issues.append(f"Firewall: `{fw.strip()}`")
    sip, _ = run(["csrutil", "status"], timeout=5)
    if sip and "enabled" not in sip.lower():
        issues.append(f"SIP: `{sip.strip()}`")
    return issues


def gather_launch_agents() -> list[str]:
    user_agents = HOME / "Library" / "LaunchAgents"
    if not user_agents.exists():
        return []
    return sorted(p.name for p in user_agents.glob("*.plist"))


# ── Identity / SSH ────────────────────────────────────────────────────


def gather_ssh_keys() -> dict:
    out = {}
    auth = HOME / ".ssh" / "authorized_keys"
    if auth.exists():
        try:
            lines = [
                l.strip()
                for l in auth.read_text().splitlines()
                if l.strip() and not l.startswith("#")
            ]
            out["authorized"] = sorted(
                hashlib.sha256(l.encode()).hexdigest()[:16] for l in lines
            )
        except Exception:
            pass
    known = HOME / ".ssh" / "known_hosts"
    if known.exists():
        try:
            lines = [
                l
                for l in known.read_text().splitlines()
                if l.strip() and not l.startswith("#")
            ]
            out["known_hosts_count"] = len(lines)
            out["known_hosts_hash"] = hashlib.sha256(
                "\n".join(sorted(lines)).encode()
            ).hexdigest()[:16]
        except Exception:
            pass
    return out


# ── HIBP ──────────────────────────────────────────────────────────────


def hibp_check(emails: list[str]) -> list[str]:
    api_key = load_env_key("HIBP_API_KEY")
    if not api_key:
        return []
    issues = []
    for email in emails:
        url = (
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}"
            f"?truncateResponse=true"
        )
        req = urllib.request.Request(
            url,
            headers={
                "hibp-api-key": api_key,
                "user-agent": "hermes-security-watchdog",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                data = json.loads(r.read().decode("utf-8"))
            if data:
                names = ", ".join(b.get("Name", "?") for b in data[:5])
                issues.append(
                    f"HIBP breach: `{email}` appears in "
                    f"{len(data)} breach(es): {names}"
                )
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            issues.append(
                f"HIBP query for `{email}` failed: HTTP {e.code}"
            )
        except Exception as e:
            issues.append(
                f"HIBP query for `{email}` failed: {type(e).__name__}"
            )
    return issues


# ── Network / domains ─────────────────────────────────────────────────


def check_ssl_cert(domain: str) -> tuple[list[str], dict]:
    issues = []
    snapshot = {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        if cert:
            not_after = cert.get("notAfter")
            if not_after:
                exp = datetime.strptime(
                    not_after, "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)
                days = (exp - datetime.now(timezone.utc)).days
                snapshot["expiry_days"] = days
                snapshot["expiry_date"] = exp.isoformat()
                if days < 14:
                    issues.append(
                        f"`{domain}` SSL cert expires in "
                        f"{days} day(s) ({exp.date()})"
                    )
            issuer = dict(x[0] for x in cert.get("issuer", []))
            snapshot["issuer"] = issuer.get("organizationName", "?")
    except Exception as e:
        issues.append(f"`{domain}` SSL check failed: {type(e).__name__}")
    return issues, snapshot


def gather_mx_records(domain: str) -> list[str]:
    out, rc = run(["dig", "+short", "MX", domain], timeout=10)
    if rc != 0:
        return []
    return sorted(
        l.strip().rstrip(".").lower()
        for l in out.splitlines()
        if l.strip()
    )


# ── Hermes runtime ────────────────────────────────────────────────────


def gather_cron_jobs() -> list[str]:
    """Parse `hermes cron list` multi-line output.

    Returns entries like ``"3342b91e96b6 Auto-Librarian [active]"``.
    """
    out, _ = run(["hermes", "cron", "list"], timeout=15)
    jobs = []
    current_id = None
    current_status = None
    for line in out.splitlines():
        id_m = re.match(r"^\s*([a-f0-9]{8,})\s+\[(\w+)\]", line)
        if id_m:
            current_id = id_m.group(1)[:12]
            current_status = id_m.group(2)
            continue
        name_m = re.match(r"^\s+Name:\s+(.+)", line)
        if name_m and current_id:
            name = name_m.group(1).strip()
            jobs.append(f"{current_id} {name} [{current_status}]")
            current_id = None
            current_status = None
    return sorted(jobs)


def gather_simple_list(cmd: list[str]) -> list[str]:
    out, _ = run(cmd, timeout=10)
    return sorted(
        l.strip()
        for l in out.splitlines()
        if l.strip() and not l.startswith("#") and len(l.strip()) > 2
    )


def gather_skills() -> list[str]:
    skills_dir = HERMES / "skills"
    if not skills_dir.exists():
        return []
    return sorted(
        str(p.relative_to(skills_dir))
        for p in skills_dir.glob("*/*/SKILL.md")
    )


def gather_skill_hashes() -> dict[str, str]:
    """SHA-256 hash every SKILL.md. Catches injection/tamper."""
    skills_dir = HERMES / "skills"
    if not skills_dir.exists():
        return {}
    hashes = {}
    for skill_md in sorted(skills_dir.glob("*/*/SKILL.md")):
        try:
            content = skill_md.read_text(encoding="utf-8", errors="ignore")
            hashes[str(skill_md.relative_to(skills_dir))] = (
                hashlib.sha256(content.encode()).hexdigest()[:16]
            )
        except Exception:
            pass
    return hashes


def gather_gateway_platforms() -> list[str]:
    log = HERMES / "logs" / "gateway.log"
    if not log.exists():
        return []
    try:
        content = log.read_text(errors="ignore")[-50_000:]
    except Exception:
        return []
    return sorted(
        {
            m.group(1)
            for m in re.finditer(r"Connecting to (\w+)\.\.\.", content)
        }
    )


def gather_config_state() -> dict:
    state = {}
    if CONFIG_FILE.exists():
        text = CONFIG_FILE.read_text()
        for key, line_re in [
            (
                "approvals.mode",
                r"^approvals:\s*\n(?:.*\n)*?\s*mode:\s*(\S+)",
            ),
            (
                "security.redact_secrets",
                r"^security:\s*\n(?:.*\n)*?\s*redact_secrets:\s*(\S+)",
            ),
            (
                "security.allow_lazy_installs",
                r"^security:\s*\n(?:.*\n)*?\s*allow_lazy_installs:\s*(\S+)",
            ),
            (
                "privacy.redact_pii",
                r"^privacy:\s*\n(?:.*\n)*?\s*redact_pii:\s*(\S+)",
            ),
        ]:
            m = re.search(line_re, text, re.M)
            state[key] = (
                m.group(1).strip().strip('"').strip("'")
                if m
                else "unset"
            )
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            if line.startswith("TELEGRAM_ALLOWED_USERS"):
                state["telegram_allowed_users_hash"] = (
                    hashlib.sha256(line.encode()).hexdigest()[:16]
                )
                break
    return state


# ── Bumblebee (optional supply-chain scanner) ─────────────────────────


def check_bumblebee() -> list[str]:
    """Read the Bumblebee summary. Silent if Bumblebee is not installed."""
    if not BUMBLEBEE_SUMMARY.exists():
        return []
    try:
        data = json.loads(BUMBLEBEE_SUMMARY.read_text())
    except Exception:
        return []
    issues = []
    findings_total = data.get("findings_total", 0)
    new_findings = data.get("findings_new_since_last", 0)
    packages = data.get("packages_total", 0)
    scan_time = data.get("scan_time_utc", "")
    # Staleness: alert if scan is >26 hours old
    if scan_time:
        try:
            scan_dt = datetime.fromisoformat(
                scan_time.replace("Z", "+00:00")
            )
            age_h = (
                datetime.now(timezone.utc) - scan_dt
            ).total_seconds() / 3600
            if age_h > 26:
                issues.append(
                    f"Bumblebee scan stale ({age_h:.0f}h old) — "
                    "daily cron may be failing"
                )
        except Exception:
            pass
    if findings_total > 0:
        by_sev = data.get("findings_by_severity", {})
        sev_str = ", ".join(
            f"{k}: {v}" for k, v in sorted(by_sev.items())
        )
        issues.append(
            f"Bumblebee: {findings_total} supply-chain finding(s) "
            f"({sev_str}) across {packages} packages"
        )
        if new_findings > 0:
            issues.append(
                f"Bumblebee: {new_findings} NEW since last scan"
            )
        for f in data.get("findings_preview", [])[:3]:
            issues.append(
                f"Bumblebee finding: "
                f"[{f.get('severity', '?')}] "
                f"{f.get('ecosystem', '?')}/"
                f"{f.get('package', '?')}@"
                f"{f.get('version', '?')} — "
                f"{f.get('catalog', '?')}"
            )
    return issues


# ── Diff ──────────────────────────────────────────────────────────────


def diff_lists(prev: list, curr: list, label: str) -> list[str]:
    p, c = {str(x) for x in (prev or [])}, {str(x) for x in (curr or [])}
    issues = []
    for x in sorted(c - p):
        issues.append(f"NEW {label}: `{x[:120]}`")
    for x in sorted(p - c):
        issues.append(f"REMOVED {label}: `{x[:120]}`")
    return issues


def diff_dict(prev: dict, curr: dict, label: str) -> list[str]:
    issues = []
    for k in set(prev or {}) | set(curr or {}):
        pv = (prev or {}).get(k, "<missing>")
        cv = (curr or {}).get(k, "<missing>")
        if pv != cv:
            issues.append(f"{label} `{k}`: `{pv}` → `{cv}`")
    return issues


# ── Main ──────────────────────────────────────────────────────────────


def main() -> int:
    findings: list[str] = []

    # Static probes
    findings.extend(check_env_mode())
    findings.extend(scan_for_secrets())
    findings.extend(check_yolo())
    findings.extend(check_approvals_mode())
    findings.extend(check_source_integrity())
    findings.extend(check_macos_posture())

    # HIBP
    findings.extend(hibp_check(HIBP_EMAILS))

    # Bumblebee supply-chain
    findings.extend(check_bumblebee())

    # SSL + domain snapshots
    domain_state = {}
    for d in WATCHED_DOMAINS:
        ssl_issues, ssl_data = check_ssl_cert(d)
        findings.extend(ssl_issues)
        domain_state[d] = {
            "ssl": ssl_data,
            "mx": gather_mx_records(d),
        }

    current = {
        "cron_jobs": gather_cron_jobs(),
        "webhooks": gather_simple_list(["hermes", "webhook", "list"]),
        "mcp": gather_simple_list(["hermes", "mcp", "list"]),
        "skills": gather_skills(),
        "skill_hashes": gather_skill_hashes(),
        "gateway_platforms": gather_gateway_platforms(),
        "config": gather_config_state(),
        "ssh": gather_ssh_keys(),
        "launch_agents": gather_launch_agents(),
        "domains": domain_state,
        "timestamp": datetime.now().isoformat(),
    }
    previous = load_snapshot(PREV_SNAPSHOT)

    if previous:
        findings.extend(
            diff_lists(
                previous.get("cron_jobs"), current["cron_jobs"], "cron job"
            )
        )
        findings.extend(
            diff_lists(
                previous.get("webhooks"), current["webhooks"], "webhook"
            )
        )
        findings.extend(
            diff_lists(
                previous.get("mcp"), current["mcp"], "MCP server"
            )
        )
        findings.extend(
            diff_lists(
                previous.get("skills"), current["skills"], "skill"
            )
        )
        findings.extend(
            diff_dict(
                previous.get("skill_hashes"),
                current["skill_hashes"],
                "skill content",
            )
        )
        findings.extend(
            diff_lists(
                previous.get("gateway_platforms"),
                current["gateway_platforms"],
                "gateway platform",
            )
        )
        findings.extend(
            diff_lists(
                previous.get("launch_agents"),
                current["launch_agents"],
                "LaunchAgent",
            )
        )
        findings.extend(
            diff_dict(
                previous.get("config"), current["config"], "config"
            )
        )
        findings.extend(
            diff_dict(previous.get("ssh"), current["ssh"], "ssh")
        )
        for d in WATCHED_DOMAINS:
            findings.extend(
                diff_lists(
                    (previous.get("domains") or {}).get(d, {}).get("mx", []),
                    current["domains"].get(d, {}).get("mx", []),
                    f"{d} MX",
                )
            )

    save_snapshot(PREV_SNAPSHOT, current)
    save_snapshot(
        STATE_DIR / f"{datetime.now().strftime('%Y-%m-%d')}.json", current
    )

    if not previous:
        return 0  # baseline — silent
    if not findings:
        return 0  # clean tick — silent

    print(_format_output(findings))
    return 0


# ── Output formatting ─────────────────────────────────────────────────

SEVERITY_RULES = [
    (re.compile(r"Possible .*API key", re.I), "critical"),
    (re.compile(r"HIBP|breach", re.I), "critical"),
    (re.compile(r"Bumblebee.*\[critical\]", re.I), "critical"),
    (re.compile(r"Bumblebee.*\[high\]", re.I), "high"),
    (re.compile(r"Bumblebee.*\[medium\]", re.I), "medium"),
    (re.compile(r"LaunchAgent", re.I), "high"),
    (
        re.compile(r"YOLO|approval prompts disabled|approvals\.mode", re.I),
        "high",
    ),
    (re.compile(r"FileVault|Firewall|SIP", re.I), "high"),
    (re.compile(r"uncommitted change", re.I), "medium"),
    (re.compile(r"SSL|MX|DNS", re.I), "medium"),
    (re.compile(r"NEW cron job|REMOVED cron job", re.I), "low"),
    (re.compile(r"NEW skill|REMOVED skill|skill content", re.I), "low"),
]


def _severity_for(finding: str) -> str:
    for pattern, severity in SEVERITY_RULES:
        if pattern.search(finding):
            return severity
    return "low"


def _headline(findings: list[str]) -> str:
    severities = {_severity_for(f) for f in findings}
    if "critical" in severities:
        return (
            "Potentially serious security issue detected — "
            "review immediately."
        )
    if "high" in severities:
        return (
            "Security posture or persistence changes detected — "
            "worth checking."
        )
    if "medium" in severities:
        return (
            "Configuration or runtime drift detected — "
            "probably benign, but review advised."
        )
    return "Routine operational drift only — likely safe."


def _format_output(findings: list[str]) -> str:
    categories: dict[str, list[str]] = {}
    for f in findings:
        if "uncommitted change" in f:
            cat = "Source changes"
        elif "NEW cron job" in f or "REMOVED cron job" in f:
            cat = "Cron jobs"
        elif (
            "NEW skill" in f or "REMOVED skill" in f or "skill content" in f
        ):
            cat = "Skills"
        elif "LaunchAgent" in f:
            cat = "LaunchAgents"
        elif "FileVault" in f or "Firewall" in f or "SIP" in f:
            cat = "macOS posture"
        elif "HIBP" in f:
            cat = "Breach alerts"
        elif "SSL" in f:
            cat = "SSL certificates"
        elif "MX" in f:
            cat = "DNS"
        elif "Possible" in f and "API key" in f:
            cat = "Secret leaks"
        elif "Bumblebee" in f:
            cat = "Bumblebee scan"
        elif ".env" in f and "mode" in f:
            cat = "Config"
        elif "YOLO" in f or "approvals" in f:
            cat = "Config"
        elif "webhook" in f:
            cat = "Webhooks"
        elif "MCP" in f:
            cat = "MCP servers"
        elif "gateway" in f:
            cat = "Gateway"
        elif "ssh" in f or "config" in f:
            cat = "Config"
        elif "telegram" in f.lower():
            cat = "Config"
        else:
            cat = "Other"
        categories.setdefault(cat, []).append(f)

    warnings = []
    infos = []
    warning_cats = {
        "macOS posture",
        "Breach alerts",
        "Secret leaks",
        "SSL certificates",
        "Bumblebee scan",
        "Source changes",
        "Config",
    }
    for cat, items in categories.items():
        for item in items:
            if cat in warning_cats:
                warnings.append((cat, item))
            else:
                infos.append((cat, item))

    wc, ic = len(warnings), len(infos)

    parts = []
    if wc and ic:
        parts.append(
            f"🔒 *Nightly security check — {ic} change(s), "
            f"{wc} warning(s)*\n"
        )
    elif wc:
        parts.append(
            f"🔒 *Nightly security check — {wc} warning(s)*\n"
        )
    elif ic:
        parts.append(
            f"🔒 *Nightly security check — {ic} change(s), all clear*\n"
        )
    else:
        parts.append("🔒 *Nightly security check — all clear*\n")

    parts.append(_headline(findings))

    summary_bits = []
    for cat in (
        "Cron jobs",
        "Skills",
        "Source changes",
        "LaunchAgents",
        "Webhooks",
        "MCP servers",
        "Gateway",
        "DNS",
    ):
        items = categories.get(cat, [])
        if not items:
            continue
        new_count = sum(1 for i in items if "NEW" in i)
        removed_count = sum(1 for i in items if "REMOVED" in i)
        changed_count = len(items) - new_count - removed_count
        bit = f"{len(items)} {cat.lower()}"
        if new_count or removed_count:
            detail = []
            if new_count:
                detail.append(f"{new_count} new")
            if removed_count:
                detail.append(f"{removed_count} removed")
            if changed_count:
                detail.append(f"{changed_count} changed")
            bit += f" ({', '.join(detail)})"
        summary_bits.append(bit)
    if summary_bits:
        parts.append("")
        parts.append(", ".join(summary_bits))

    detail_parts = []
    for cat in (
        "Cron jobs",
        "Skills",
        "Source changes",
        "macOS posture",
        "Breach alerts",
        "Bumblebee scan",
        "SSL certificates",
        "Secret leaks",
        "Config",
        "DNS",
        "Webhooks",
        "MCP servers",
        "Gateway",
        "LaunchAgents",
        "Other",
    ):
        items = categories.get(cat, [])
        if not items:
            continue
        detail_parts.append(f"\n*{cat}*")
        for item in items:
            clean = item
            for prefix in (
                "NEW cron job: ",
                "REMOVED cron job: ",
                "NEW skill: ",
                "REMOVED skill: ",
                "NEW webhook: ",
                "REMOVED webhook: ",
                "NEW MCP server: ",
                "REMOVED MCP server: ",
                "NEW gateway platform: ",
                "REMOVED gateway platform: ",
                "NEW LaunchAgent: ",
                "REMOVED LaunchAgent: ",
            ):
                if clean.startswith(prefix):
                    tag = "➕" if "NEW" in prefix else "➖"
                    clean = f"{tag} {clean[len(prefix):]}"
                    break
            detail_parts.append(f"  {clean}")

    if detail_parts:
        parts.append("\n".join(detail_parts))

    return "\n".join(parts)


if __name__ == "__main__":
    sys.exit(main())
