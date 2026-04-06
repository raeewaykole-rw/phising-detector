import json
from datetime import datetime, timezone
from pathlib import Path


def save_report(data: dict, output_path: str = "report.json") -> str:
    """Persist latest analysis report to disk."""
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "report": data,
    }
    path = Path(output_path)
    path.write_text(json.dumps(payload, indent=4), encoding="utf-8")
    return str(path)
