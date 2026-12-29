"""Load and normalise scanner findings from JSON."""

import json
from pathlib import Path

VALID_SEVERITIES = {"critical", "high", "medium", "low", "informational"}
DEFAULT_STATUS = "Needs Validation"


class FindingInputError(ValueError):
    """Raised when a findings file is malformed or incomplete."""


def load_findings(path: str | Path) -> list[dict]:
    file_path = Path(path)
    try:
        data = json.loads(file_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise FindingInputError(f"Findings file not found: {file_path}") from exc
    except json.JSONDecodeError as exc:
        raise FindingInputError(f"Invalid JSON in {file_path}: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise FindingInputError("Input must be an object containing a 'findings' array.")

    normalised = []
    seen_ids = set()

    for index, item in enumerate(data["findings"], start=1):
        if not isinstance(item, dict):
            raise FindingInputError(f"Finding #{index} must be a JSON object.")

        finding_id = str(item.get("id", "")).strip()
        finding_type = str(item.get("type", "")).strip()
        severity = str(item.get("severity", "Informational")).strip().lower()
        url = str(item.get("url", "")).strip()

        if not finding_id or not finding_type or not url:
            raise FindingInputError(
                f"Finding #{index} must include non-empty id, type, and url fields."
            )
        if finding_id in seen_ids:
            raise FindingInputError(f"Duplicate finding id: {finding_id}")
        if severity not in VALID_SEVERITIES:
            raise FindingInputError(
                f"Finding {finding_id} has unsupported severity: {severity}"
            )

        seen_ids.add(finding_id)
        normalised.append({
            "id": finding_id,
            "type": finding_type,
            "severity": severity.title(),
            "url": url,
            "description": str(item.get("description", "")).strip(),
            "status": str(item.get("status", DEFAULT_STATUS)).strip() or DEFAULT_STATUS,
        })

    return normalised
