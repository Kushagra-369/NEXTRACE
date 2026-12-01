import ipaddress
import shutil
import subprocess
from datetime import datetime, timezone


def _run(command):
    try:
        return subprocess.run(
            command, capture_output=True, text=True,
            timeout=15, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _parse_address(value):
    """Parse IPv4, IPv6 and wildcard socket addresses from ss output."""
    value = value.strip()

    if not value:
        return "", ""

    # Bracketed IPv6: [::1]:443, [::]:*, [::1]
    if value.startswith("["):
        closing = value.find("]")
        if closing == -1:
            return value, ""

        host = value[1:closing]
        suffix = value[closing + 1:]

        if suffix.startswith(":"):
            port = suffix[1:]
            return host, int(port) if port.isdigit() else port

        return host, ""

    # IPv4 / hostname / wildcard: 127.0.0.1:8001, *:22
    host, separator, port = value.rpartition(":")
    if separator:
        return host, int(port) if port.isdigit() else port

    return value, ""

def _classify(host):
    if host in ("*", "0.0.0.0", "::"):
        return "all_interfaces", "medium"

    try:
        address = ipaddress.ip_address(host)
        if address.is_loopback:
            return "localhost_only", "info"
        return "specific_interface", "low"
    except ValueError:
        return "unknown", "info"


def audit_host_network():
    ss = shutil.which("ss")

    if not ss:
        raise RuntimeError("The ss utility is unavailable.")

    result = _run([ss, "-H", "-lntup"])

    if result is None or result.returncode != 0:
        raise RuntimeError("Could not enumerate listening sockets.")

    listeners = []
    seen = set()

    for line in result.stdout.splitlines():
        parts = line.split(None, 6)
        if len(parts) < 5:
            continue

        protocol = parts[0].lower()
        state = parts[1].upper()
        local = parts[4]
        process_info = parts[6] if len(parts) > 6 else "Unavailable"

        host, port = _parse_address(local)
        if port is None:
            continue

        exposure, severity = _classify(host or "")

        identity = (protocol, host, port)
        if identity in seen:
            continue
        seen.add(identity)

        listeners.append({
            "protocol": protocol,
            "state": state,
            "local_address": local,
            "port": port,
            "exposure": exposure,
            "severity": severity,
            "process": process_info[:300],
        })

    listeners.sort(key=lambda item: (str(item["port"]), item["protocol"]))

    counts = {
        "total": len(listeners),
        "all_interfaces": sum(
            x["exposure"] == "all_interfaces" for x in listeners
        ),
        "localhost_only": sum(
            x["exposure"] == "localhost_only" for x in listeners
        ),
        "specific_interface": sum(
            x["exposure"] == "specific_interface" for x in listeners
        ),
    }

    return {
        "target": "local-linux-host",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "checks_run": ["tcp_listeners", "udp_listeners", "bind_exposure"],
        "summary": counts,
        "listeners": listeners,
        "disclaimer": (
            "Socket binding indicates local exposure configuration, "
            "not proof of internet reachability or exploitability. "
            "Firewall and routing rules may change actual accessibility."
        ),
    }
