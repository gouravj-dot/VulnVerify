"""Non-invasive checks for common HTTP response security headers."""

RECOMMENDED_HEADERS = {
    "strict-transport-security": "Consider HSTS when the site is fully HTTPS-enabled.",
    "content-security-policy": "Consider a suitable Content-Security-Policy to reduce content-injection impact.",
    "x-content-type-options": "Set X-Content-Type-Options: nosniff.",
    "referrer-policy": "Set an explicit Referrer-Policy appropriate for the application.",
    "permissions-policy": "Consider restricting browser features not required by the application.",
}


def inspect_headers(headers, scheme: str) -> list[dict]:
    lowered = {str(key).lower(): str(value) for key, value in headers.items()}
    observations = []

    for header, recommendation in RECOMMENDED_HEADERS.items():
        if header == "strict-transport-security" and scheme != "https":
            continue
        observations.append({
            "check": header,
            "result": "Present" if header in lowered else "Missing",
            "observed_value": lowered.get(header, ""),
            "recommendation": "" if header in lowered else recommendation,
        })

    csp = lowered.get("content-security-policy", "").lower()
    x_frame = "x-frame-options" in lowered
    frame_ancestors = "frame-ancestors" in csp
    observations.append({
        "check": "clickjacking-protection",
        "result": "Present" if x_frame or frame_ancestors else "Missing",
        "observed_value": (
            lowered.get("x-frame-options", "")
            or ("CSP frame-ancestors directive present" if frame_ancestors else "")
        ),
        "recommendation": (
            "" if x_frame or frame_ancestors
            else "Consider X-Frame-Options or a suitable CSP frame-ancestors directive."
        ),
    })

    return observations
