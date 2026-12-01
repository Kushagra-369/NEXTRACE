import os
import pwd
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path


PROC_ROOT = Path("/proc")


def _run(command):
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _user_name(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OSError):
        return str(uid)


def _finding(check, title, severity, evidence, recommendation):
    return {
        "check": check,
        "title": title,
        "severity": severity,
        "evidence": str(evidence)[:300],
        "recommendation": recommendation,
    }


def calculate_risk_score(findings):
    weights = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}
    unique = {
        (f["check"], f["title"], f["evidence"]): f
        for f in findings
    }
    return min(
        100,
        sum(weights.get(f["severity"], 0) for f in unique.values()),
    )


def _inspect_process(pid):
    base = PROC_ROOT / str(pid)

    try:
        name = (base / "comm").read_text(errors="replace").strip()
        status = (base / "status").read_text(errors="replace")
        fields = {}

        for line in status.splitlines():
            if ":" in line:
                key, value = line.split(":", 1)
                fields[key] = value.strip()

        uid_values = fields.get("Uid", "").split()
        if not uid_values:
            return None

        uid = int(uid_values[0])
        ppid = int(fields.get("PPid", "0"))

        try:
            executable = os.readlink(base / "exe")
        except (OSError, PermissionError):
            executable = "Unavailable"

        return {
            "pid": pid,
            "ppid": ppid,
            "name": name[:128],
            "user": _user_name(uid),
            "uid": uid,
            "executable": executable[:500],
        }
    except (OSError, ValueError, ProcessLookupError):
        return None


def audit_processes(findings):
    processes = []

    try:
        entries = list(PROC_ROOT.iterdir())
    except OSError:
        return processes

    for entry in entries:
        if not entry.name.isdigit():
            continue

        process = _inspect_process(int(entry.name))
        if not process:
            continue

        processes.append(process)

        executable = process["executable"]
        if executable == "Unavailable" or executable.endswith(" (deleted)"):
            if executable.endswith(" (deleted)"):
                findings.append(_finding(
                    "process_integrity",
                    "Running process uses a deleted executable",
                    "low",
                    f"PID {process['pid']} · {process['name']} · {executable}",
                    "Verify the process and restart it from a trusted installed executable if appropriate.",
                ))
            continue

        try:
            mode = Path(executable).stat().st_mode
        except OSError:
            continue

        if process["uid"] == 0 and mode & stat.S_IWOTH:
            findings.append(_finding(
                "process_integrity",
                "Root process uses a world-writable executable",
                "high",
                f"PID {process['pid']} · {executable}",
                "Replace the executable with a trusted root-owned binary and remove unsafe write permissions.",
            ))
        elif process["uid"] == 0 and mode & stat.S_IWGRP:
            findings.append(_finding(
                "process_integrity",
                "Root process uses a group-writable executable",
                "medium",
                f"PID {process['pid']} · {executable}",
                "Review executable ownership and restrict group write permissions.",
            ))

    processes.sort(key=lambda item: item["pid"])
    return processes


def audit_systemd_services(findings):
    systemctl = _run([
        "systemctl", "show", "--type=service", "--all",
        "--no-pager",
        "--property=Id,ActiveState,UnitFileState,User,FragmentPath",
    ])

    if systemctl is None or systemctl.returncode != 0:
        return [], False

    services = []
    current = {}

    def consume(record):
        if not record.get("Id"):
            return

        unit = record["Id"]
        active = record.get("ActiveState", "unknown")
        enabled = record.get("UnitFileState", "unknown")
        user = record.get("User") or "root (default)"
        fragment = record.get("FragmentPath", "")

        services.append({
            "name": unit[:200],
            "active_state": active,
            "unit_file_state": enabled,
            "run_as": user[:128],
            "unit_file": fragment[:500],
        })

        if fragment:
            try:
                mode = Path(fragment).stat().st_mode
                if mode & stat.S_IWOTH:
                    findings.append(_finding(
                        "systemd_permissions",
                        "Systemd unit file is world-writable",
                        "high",
                        f"{unit} · {fragment}",
                        "Restrict unit-file write permissions to trusted administrators.",
                    ))
                elif mode & stat.S_IWGRP:
                    findings.append(_finding(
                        "systemd_permissions",
                        "Systemd unit file is group-writable",
                        "medium",
                        f"{unit} · {fragment}",
                        "Review group ownership and remove unnecessary group write access.",
                    ))
            except OSError:
                pass

    for line in systemctl.stdout.splitlines():
        if not line.strip():
            consume(current)
            current = {}
            continue

        if "=" in line:
            key, value = line.split("=", 1)
            if key == "Id" and current.get("Id"):
                consume(current)
                current = {}
            current[key] = value

    consume(current)
    services.sort(key=lambda item: item["name"])
    return services, True


def audit_process_and_services():
    findings = []

    processes = audit_processes(findings)
    services, systemd_available = audit_systemd_services(findings)

    severity_counts = {
        level: sum(f["severity"] == level for f in findings)
        for level in ("critical", "high", "medium", "low", "info")
    }

    return {
        "target": "local-linux-host",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks_run": [
            "process_inventory",
            "process_executable_integrity",
            "systemd_service_inventory",
            "systemd_unit_permissions",
        ],
        "systemd_available": systemd_available,
        "summary": {
            "total_processes": len(processes),
            "root_processes": sum(p["uid"] == 0 for p in processes),
            "total_services": len(services),
            "active_services": sum(
                s["active_state"] == "active" for s in services
            ),
        },
        "risk_score": calculate_risk_score(findings),
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "processes": processes,
        "services": services,
        "findings": findings,
        "disclaimer": (
            "Read-only local inventory. Process and service metadata does not "
            "prove malicious activity. Some processes may disappear during "
            "collection, and inaccessible process details may be omitted."
        ),
    }
