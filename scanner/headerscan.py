from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


class HeaderScanError(Exception):
    """Raised when the target URL cannot be scanned."""


HEADERS_TO_ANALYZE = (
    "Content-Security-Policy",
    "X-Frame-Options",
    "Strict-Transport-Security",
    "X-XSS-Protection",
)


def _normalize_url(raw_url):
    candidate = raw_url.strip()
    if not candidate:
        raise HeaderScanError("Please enter a URL before scanning.")

    if "://" not in candidate:
        candidate = f"https://{candidate}"

    parsed = urlparse(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise HeaderScanError("Please enter a valid HTTP or HTTPS URL.")

    return candidate


def _fetch_response(target_url):
    request = Request(
        target_url,
        headers={
            "User-Agent": "SecureScan/1.0",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
        method="GET",
    )

    try:
        with urlopen(request, timeout=10) as response:
            return {
                "final_url": response.geturl(),
                "status_code": response.getcode(),
                "headers": response.info(),
            }
    except HTTPError as error:
        return {
            "final_url": error.geturl(),
            "status_code": error.code,
            "headers": error.headers,
        }
    except URLError as error:
        raise HeaderScanError(f"Unable to reach the target URL: {error.reason}") from error


def _assess_csp(value):
    if not value:
        return "Missing", "High"

    lowered = value.lower()
    strong_directives = ("default-src", "script-src", "object-src", "frame-ancestors")
    if any(directive in lowered for directive in strong_directives):
        return "Found", "Low"

    return "Found", "Medium"


def _assess_x_frame_options(value):
    if not value:
        return "Missing", "High"

    lowered = value.strip().lower()
    if lowered in {"deny", "sameorigin"} or lowered.startswith("allow-from "):
        return "Found", "Low"

    return "Found", "Medium"


def _assess_hsts(value, final_url):
    if not value:
        return "Missing", "High"

    lowered = value.lower()
    parsed = urlparse(final_url)

    if parsed.scheme != "https":
        return "Found", "Medium"

    max_age = None
    for directive in lowered.split(";"):
        part = directive.strip()
        if part.startswith("max-age="):
            raw_age = part.split("=", 1)[1].strip()
            if raw_age.isdigit():
                max_age = int(raw_age)
            break

    if max_age is None:
        return "Found", "Medium"

    if max_age <= 0:
        return "Found", "High"

    return "Found", "Low"


def _assess_x_xss_protection(value):
    if not value:
        return "Missing", "Medium"

    lowered = value.strip().lower()
    if lowered == "0":
        return "Found", "High"

    if lowered.startswith("1"):
        return "Found", "Low"

    return "Found", "Medium"


def _analyze_header(header_name, header_value, final_url):
    if header_name == "Content-Security-Policy":
        status, risk_level = _assess_csp(header_value)
    elif header_name == "X-Frame-Options":
        status, risk_level = _assess_x_frame_options(header_value)
    elif header_name == "Strict-Transport-Security":
        status, risk_level = _assess_hsts(header_value, final_url)
    else:
        status, risk_level = _assess_x_xss_protection(header_value)

    return {
        "header": header_name,
        "status": status,
        "risk_level": risk_level,
    }


def scan_security_headers(raw_url):
    normalized_url = _normalize_url(raw_url)
    response_data = _fetch_response(normalized_url)
    headers = response_data["headers"]
    final_url = response_data["final_url"]

    results = []
    for header_name in HEADERS_TO_ANALYZE:
        results.append(_analyze_header(header_name, headers.get(header_name), final_url))

    return {
        "submitted_url": raw_url.strip(),
        "scanned_url": normalized_url,
        "final_url": final_url,
        "status_code": response_data["status_code"],
        "results": results,
    }
