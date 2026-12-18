
import json
from datetime import datetime, timezone

from alert_processor import load_alerts, correlate_alerts
from incident_response import (
    recommend_response,
    escalation_priority
)


def test_valid_alert(tmp_path):
    event = {
        "timestamp": "2026-12-19T03:35:50+00:00",
        "event_type": "alert",
        "src_ip": "127.0.0.1",
        "dest_ip": "127.0.0.1",
        "proto": "ICMP",
        "alert": {
            "signature_id": 1000003,
            "signature": "ICMP Ping Sweep Detected",
            "severity": 3
        }
    }

    file = tmp_path / "alerts.json"
    file.write_text(json.dumps(event))

    alerts, errors = load_alerts(file)

    assert len(alerts) == 1
    assert errors == 0
    assert alerts[0]["priority"] == "Low"


def test_malformed_json(tmp_path):
    file = tmp_path / "invalid.json"
    file.write_text("invalid JSON data")

    alerts, errors = load_alerts(file)

    assert len(alerts) == 0
    assert errors == 1


def test_non_alert_event(tmp_path):
    file = tmp_path / "events.json"
    file.write_text(json.dumps({
        "event_type": "dns"
    }))

    alerts, errors = load_alerts(file)

    assert len(alerts) == 0
    assert errors == 0


def test_alert_correlation():
    event = {
        "timestamp": datetime(
            2026, 12, 19, 3, 35, tzinfo=timezone.utc
        ),
        "source_ip": "127.0.0.1",
        "destination_ip": "127.0.0.1",
        "signature_id": 1000003,
        "signature": "ICMP Ping Sweep Detected",
        "priority": "Low"
    }

    incidents = correlate_alerts([event, event.copy()])

    assert len(incidents) == 1
    assert incidents[0]["alert_count"] == 2


def test_high_priority_escalation():
    assert escalation_priority(
        "High", 1
    ) == "P1 - Urgent review"


def test_repeated_alert_escalation():
    assert escalation_priority(
        "Low", 10
    ) == "P2 - Investigate"


def test_incident_recommendations():
    recommendations = recommend_response(
        "ICMP Ping Sweep Detected", "Low"
    )

    assert len(recommendations) > 0
    assert any("ICMP" in item for item in recommendations)


def test_missing_log_file(tmp_path):
    alerts, errors = load_alerts(
        tmp_path / "missing.json"
    )

    assert alerts == []
    assert errors == 0
