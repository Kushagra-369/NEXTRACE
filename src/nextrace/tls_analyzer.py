import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse


def analyze_tls(target):
    parsed = urlparse(target)

    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("A valid HTTPS URL is required.")

    if parsed.username or parsed.password:
        raise ValueError("Credentials in URLs are not allowed.")

    hostname = parsed.hostname
    port = parsed.port or 443

    context = ssl.create_default_context()

    try:
        with socket.create_connection(
            (hostname, port), timeout=8
        ) as connection:
            with context.wrap_socket(
                connection, server_hostname=hostname
            ) as secure_socket:
                certificate = secure_socket.getpeercert()

                expiry = datetime.strptime(
                    certificate["notAfter"],
                    "%b %d %H:%M:%S %Y %Z",
                ).replace(tzinfo=timezone.utc)

                now = datetime.now(timezone.utc)

                return {
                    "target": target,
                    "hostname": hostname,
                    "port": port,
                    "tls_version": secure_socket.version(),
                    "cipher": secure_socket.cipher()[0],
                    "issuer": dict(
                        item[0] for item in certificate["issuer"]
                    ),
                    "subject": dict(
                        item[0] for item in certificate["subject"]
                    ),
                    "expires_at": expiry.isoformat(),
                    "days_remaining": (expiry - now).days,
                    "certificate_valid": expiry > now,
                }

    except (OSError, ssl.SSLError, KeyError) as error:
        raise RuntimeError(f"TLS analysis failed: {error}") from error
