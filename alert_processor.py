import json
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict


SEVERITY_MAP = {
    1: "High",
    2: "Medium",
    3: "Low",
    4: "Informational"
}


def load_alerts(file_path):
    alerts = []
    invalid_lines = 0

    path = Path(file_path)

    if not path.exists():
        return alerts, invalid_lines

    with path.open("r", encoding="utf-8-sig") as file:
        content = file.read()

    if not content.strip():
        return alerts, invalid_lines

    try:
        document = json.loads(content)
        events = document if isinstance(document, list) else [document]
    except json.JSONDecodeError:
        events = []
        for line in content.splitlines():
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                invalid_lines += 1

    for event in events:
        if not isinstance(event, dict):
            invalid_lines += 1
            continue

        try:
            if event.get("event_type") != "alert":
                continue

            alert = event["alert"]

            timestamp = datetime.fromisoformat(
                event["timestamp"]
            )

            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(
                    tzinfo=timezone.utc
                )

            timestamp = timestamp.astimezone(timezone.utc)
            severity = int(alert.get("severity", 0))

            alerts.append({
                "timestamp": timestamp,
                "source_ip": event.get("src_ip", "Unknown"),
                "destination_ip": event.get("dest_ip", "Unknown"),
                "protocol": event.get("proto", "Unknown"),
                "signature_id": alert["signature_id"],
                "signature": alert.get("signature", "Unknown"),
                "category": alert.get("category", "Unknown"),
                "severity": severity,
                "priority": SEVERITY_MAP.get(severity, "Unknown"),
                "action": alert.get("action", "Unknown"),
                "flow_id": event.get("flow_id")
            })

        except (ValueError, KeyError, TypeError, AttributeError):
            invalid_lines += 1

    return alerts, invalid_lines


def correlate_alerts(alerts, window_minutes=5):
    groups = defaultdict(list)

    for alert in alerts:
        window = int(alert["timestamp"].timestamp()) // (
            window_minutes * 60
        )

        key = (
            alert["source_ip"],
            alert["destination_ip"],
            alert["signature_id"],
            window
        )

        groups[key].append(alert)

    incidents = []

    for key, events in groups.items():
        events = sorted(events, key=lambda x: x["timestamp"])
        first = events[0]

        incidents.append({
            "incident_id": "-".join(map(str, key)),
            "source_ip": first["source_ip"],
            "destination_ip": first["destination_ip"],
            "signature_id": first["signature_id"],
            "signature": first["signature"],
            "priority": first["priority"],
            "alert_count": len(events),
            "first_seen": first["timestamp"],
            "last_seen": events[-1]["timestamp"]
        })

    return sorted(
        incidents,
        key=lambda x: x["last_seen"],
        reverse=True
    )
