import os
import shutil
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def _finding(check, severity, title, evidence, recommendation):
    return {
        "check": check,
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _run(command, timeout=10):
    try:
        return subprocess.run(
            command, capture_output=True, text=True,
            timeout=timeout, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def calculate_risk_score(findings):
    """Explainable score: high=25, medium=10, low=3, info=0."""
    weights = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}
    unique = {
        (item["check"], item["title"], item["evidence"]): item
        for item in findings
    }
    score = min(
        100,
        sum(weights.get(item["severity"], 0) for item in unique.values())
    )
    return score


def analyze_ssh_config(config):
    findings = []

    root_login = config.get("permitrootlogin")
    if root_login == "yes":
        findings.append(_finding(
            "ssh", "medium", "Root SSH login is fully permitted",
            f"permitrootlogin {root_login}",
            "Consider PermitRootLogin no. If root key access is necessary, document and restrict it."
        ))
    elif root_login == "prohibit-password":
        findings.append(_finding(
            "ssh", "info", "Root SSH password login is disabled",
            "permitrootlogin prohibit-password",
            "Root key-based login may still be permitted; use PermitRootLogin no if all root SSH access must be blocked."
        ))
    elif root_login == "without-password":
        findings.append(_finding(
            "ssh", "info", "Root SSH password login is disabled",
            "permitrootlogin without-password",
            "This setting permits key-based root login; review whether it is required."
        ))

    password_auth = config.get("passwordauthentication")
    if password_auth == "yes":
        findings.append(_finding(
            "ssh", "medium", "SSH password authentication is enabled",
            "passwordauthentication yes",
            "Consider key-based authentication where operationally appropriate."
        ))

    if config.get("pubkeyauthentication") == "no":
        findings.append(_finding(
            "ssh", "low", "SSH public-key authentication is disabled",
            "pubkeyauthentication no",
            "Enable public-key authentication if required by your access policy."
        ))

    try:
        max_tries = int(config.get("maxauthtries", "0"))
        if max_tries > 4:
            findings.append(_finding(
                "ssh", "low", "SSH permits many authentication attempts",
                f"MaxAuthTries is {max_tries}.",
                "Consider a lower MaxAuthTries value based on operational requirements."
            ))
    except ValueError:
        pass

    return findings


def audit_suid():
    findings = []
    directories = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")
    scanned = set()
    dpkg_query = shutil.which("dpkg-query")

    for directory in directories:
        root = Path(directory)
        if not root.is_dir():
            continue

        for current, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [
                d for d in dirs
                if not (Path(current) / d).is_symlink()
            ]

            for name in files:
                path = Path(current) / name
                try:
                    if path.is_symlink():
                        continue

                    resolved = path.resolve()
                    if resolved in scanned:
                        continue
                    scanned.add(resolved)

                    info = path.lstat()
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    if not info.st_mode & stat.S_ISUID:
                        continue

                    mode = stat.S_IMODE(info.st_mode)
                    package = None

                    if dpkg_query:
                        ownership = _run(
                            [dpkg_query, "-S", "--", str(path)],
                            timeout=5
                        )
                        if ownership and ownership.returncode == 0:
                            package = ownership.stdout.strip()

                    if mode & stat.S_IWOTH:
                        severity = "high"
                        reason = "SUID executable is world-writable"
                    elif mode & stat.S_IWGRP:
                        severity = "medium"
                        reason = "SUID executable is group-writable"
                    elif info.st_uid != 0:
                        severity = "low"
                        reason = "SUID executable is not owned by root"
                    elif not package:
                        severity = "low"
                        reason = "No Debian package ownership was identified"
                    else:
                        severity = "info"
                        reason = "Root-owned, package-managed SUID binary"

                    findings.append(_finding(
                        "suid",
                        severity,
                        f"SUID binary: {path}",
                        f"{reason}; owner UID={info.st_uid}; mode={oct(mode)}; package={package or 'unknown'}",
                        "Verify business necessity, package integrity and ownership. Do not remove SUID solely because it exists."
                    ))

                except OSError:
                    continue

    return findings


def audit_capabilities():
    findings = []
    getcap = shutil.which("getcap")

    if not getcap:
        return [_finding(
            "capabilities", "info", "getcap unavailable",
            "The getcap utility is not installed.",
            "Install libcap utilities if capability inspection is required."
        )]

    result = _run([getcap, "-r", "/usr/bin", "/usr/sbin"], timeout=20)

    if result is None or result.returncode not in (0, 1):
        return [_finding(
            "capabilities", "info", "Capability scan incomplete",
            "getcap could not complete the scan.",
            "Review the local getcap utility and permissions."
        )]

    high_risk = {
        "cap_setuid", "cap_setgid", "cap_sys_admin",
        "cap_dac_override", "cap_dac_read_search",
        "cap_sys_ptrace",
    }

    for line in result.stdout.splitlines():
        capability_text = line.lower().split(" ", 1)[-1]
        dangerous = any(cap in capability_text for cap in high_risk)

        findings.append(_finding(
            "capabilities",
            "high" if dangerous else "info",
            "High-risk file capability detected" if dangerous else "File capability detected",
            line,
            "Review whether this capability is necessary and restrict it to the minimum required executable."
        ))

    return findings


def audit_ssh():
    sshd = shutil.which("sshd")

    if not sshd:
        return [_finding(
            "ssh", "info", "OpenSSH server unavailable",
            "sshd executable was not found.",
            "Install or locate OpenSSH server if SSH auditing is required."
        )]

    result = _run(["sudo", "-n", sshd, "-T"], timeout=10)
    if result is None or result.returncode != 0:
        result = _run([sshd, "-T"], timeout=10)

    if result is None or result.returncode != 0:
        detail = result.stderr.strip() if result else "Command could not execute."
        return [_finding(
            "ssh", "info", "SSH configuration unavailable",
            detail[:500],
            "Run sshd -T manually and inspect the effective SSH configuration."
        )]

    config = {}
    for line in result.stdout.splitlines():
        parts = line.split(None, 1)
        if len(parts) == 2:
            config[parts[0].lower()] = parts[1].strip().lower()

    return analyze_ssh_config(config)


def audit_cron():
    findings = []
    paths = [
        Path("/etc/crontab"),
        Path("/etc/cron.d"),
        Path("/etc/cron.hourly"),
        Path("/etc/cron.daily"),
        Path("/etc/cron.weekly"),
        Path("/etc/cron.monthly"),
    ]

    for root in paths:
        if not root.exists():
            continue

        targets = [root]
        if root.is_dir():
            try:
                targets.extend(root.iterdir())
            except OSError:
                continue

        for path in targets:
            try:
                info = path.lstat()
                mode = info.st_mode

                if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                    continue

                if mode & stat.S_IWOTH:
                    findings.append(_finding(
                        "cron", "high", "World-writable cron path",
                        f"{path} permissions: {oct(stat.S_IMODE(mode))}",
                        "Restrict write permissions and verify ownership."
                    ))
                elif mode & stat.S_IWGRP:
                    findings.append(_finding(
                        "cron", "medium", "Group-writable cron path",
                        f"{path} permissions: {oct(stat.S_IMODE(mode))}",
                        "Verify that only trusted administrators can modify this path."
                    ))
            except OSError:
                continue

    return findings


def audit_linux():
    findings = []
    checks = (
        ("suid", audit_suid),
        ("capabilities", audit_capabilities),
        ("ssh", audit_ssh),
        ("cron", audit_cron),
    )

    for name, check in checks:
        try:
            findings.extend(check())
        except Exception as error:
            findings.append(_finding(
                name, "info", f"{name} audit incomplete",
                type(error).__name__,
                "Review this check manually."
            ))

    severity_counts = {
        level: sum(1 for item in findings if item["severity"] == level)
        for level in ("critical", "high", "medium", "low", "info")
    }

    return {
        "target": "local-linux-host",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks_run": [name for name, _ in checks],
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "risk_score": calculate_risk_score(findings),
        "risk_score_method": {
            "critical": 40,
            "high": 25,
            "medium": 10,
            "low": 3,
            "info": 0,
            "maximum": 100,
            "note": "Unique findings are summed and capped at 100. This is a prioritization heuristic, not a probability of compromise."
        },
        "findings": findings,
        "disclaimer": "Read-only configuration audit. Findings require manual verification and are not proof of exploitability."
    }
