"""Low-impact HTTP checks for explicitly authorised, in-scope URLs."""

from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, HTTPHandler, HTTPSHandler
from urllib.parse import urlsplit

from core.scope import ensure_in_scope
from validators.headers import inspect_headers


USER_AGENT = "VulnVerify/0.1 (+authorised-security-testing; safe-header-checks)"


class NoRedirectHandler:
    """Prevent automatic redirects so a request cannot silently leave scope."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_finding(finding: dict, allowed_hosts: set[str], timeout: int) -> dict:
    url = finding["url"]
    host = ensure_in_scope(url, allowed_hosts)
    parsed = urlsplit(url)

    request = Request(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        method="GET",
    )
    opener = build_opener(
        NoRedirectHandler(),
        HTTPHandler(),
        HTTPSHandler(),
    )

    result = {
        "finding_id": finding["id"],
        "target": url,
        "host": host,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "check_type": "HTTP response header inspection",
        "status": "Inconclusive",
        "http_status": None,
        "observations": [],
        "evidence": [],
        "limitations": [
            "This is a non-invasive header check, not proof of exploitability.",
            "Application-specific security policy values are not assessed.",
        ],
    }

    try:
        with opener.open(request, timeout=timeout) as response:
            result["http_status"] = response.status
            result["observations"] = inspect_headers(response.headers, parsed.scheme)
            result["evidence"] = [
                f"{item['check']}: {item['result']}"
                for item in result["observations"]
            ]
            result["status"] = "Observed" if result["observations"] else "Inconclusive"

    except HTTPError as exc:
        # HTTP errors still contain useful response headers.
        result["http_status"] = exc.code
        result["observations"] = inspect_headers(exc.headers, parsed.scheme)
        result["evidence"] = [
            f"{item['check']}: {item['result']}"
            for item in result["observations"]
        ]
        result["status"] = "Observed" if result["observations"] else "Inconclusive"
        result["limitations"].append(
            "The server returned an HTTP error; interpret header observations in that context."
        )
    except Exception as exc:
        result["status"] = "Inconclusive"
        result["limitations"].append(f"Request failed: {type(exc).__name__}: {exc}")

    return result
