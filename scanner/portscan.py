import socket
from urllib.parse import urlparse


class PortScanError(Exception):
    """Raised when the target host cannot be scanned for open ports."""


COMMON_PORTS = (
    (21, "FTP"),
    (22, "SSH"),
    (25, "SMTP"),
    (53, "DNS"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (3306, "MySQL"),
    (8080, "HTTP-Alt"),
)


def _normalize_url(raw_url):
    candidate = raw_url.strip()
    if not candidate:
        raise PortScanError("Please enter a URL before scanning.")

    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise PortScanError("Please enter a valid HTTP or HTTPS URL.")

    return candidate


def _extract_domain(target_url):
    parsed = urlparse(target_url)
    domain = parsed.hostname
    if not domain:
        raise PortScanError("Unable to extract a valid domain from the submitted URL.")

    return domain


def _scan_port(domain, port, service_name):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(1.0)

    try:
        result_code = sock.connect_ex((domain, port))
        status = "Open" if result_code == 0 else "Closed"
    except socket.gaierror as error:
        raise PortScanError(f"Unable to resolve domain '{domain}': {error}") from error
    except OSError:
        status = "Closed"
    finally:
        sock.close()

    return {
        "port": port,
        "service": service_name,
        "status": status,
    }


def scan_common_ports(raw_url):
    normalized_url = _normalize_url(raw_url)
    domain = _extract_domain(normalized_url)

    try:
        socket.gethostbyname(domain)
    except socket.gaierror as error:
        raise PortScanError(f"Unable to resolve domain '{domain}': {error}") from error

    results = []
    for port, service_name in COMMON_PORTS:
        results.append(_scan_port(domain, port, service_name))

    return {
        "domain": domain,
        "results": results,
    }
