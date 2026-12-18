
# Network Intrusion Detection & Incident Response

CodeAlpha Cyber Security Internship — Task 4

## Overview

This project combines Suricata IDS with a Python-based
security monitoring dashboard to detect, analyse and
correlate network security events.

The project extends my previous Suricata implementation
by introducing automated alert processing, incident
prioritisation, security visualisation and reporting.

## Features

- Custom Suricata intrusion detection rules
- EVE JSON security log processing
- Severity-based alert classification
- Time-based alert correlation
- Interactive security analytics dashboard
- Incident triage and response recommendations
- Investigation status management
- CSV alert and incident report exports
- Automated unit testing

## Architecture

Network Traffic
    → Suricata IDS
    → EVE JSON Logs
    → Python Alert Processor
    → Alert Correlation
    → SOC Dashboard
    → Incident Response

## Technologies

- Suricata 8.0.8
- Kali Linux
- Python 3.11
- Streamlit
- Pandas
- Plotly
- Pytest

## Installation

Install the Python dependencies:

    python -m pip install -r requirements.txt

Launch the dashboard:

    python -m streamlit run dashboard.py

## Testing

Run the automated tests:

    python -m pytest tests -v

## Results

| Metric | Result |
|---|---|
| Captured security alerts | 5 |
| Correlated incidents | 3 |
| Alert volume reduction | 40% |
| Automated unit tests | 8/8 passed |

Repeated ICMP activity was successfully detected
during controlled loopback testing.

## Screenshots

![SOC Dashboard](screenshots/04_soc_dashboard.png)

![Incident Response](screenshots/06_incident_response.png)

![Automated Tests](screenshots/07_automated_tests.png)

## Limitations

- Network testing was performed in an authorised
  local laboratory environment.
- The ICMP rule detects repeated echo requests rather
  than confirming a multi-host network sweep.
- The dashboard currently analyses imported EVE logs.
- Incident response is advisory, not automatic blocking.
- Investigation statuses are session-based.
- The evaluation does not establish overall IDS
  detection accuracy or false-positive rates.

## Future Improvements

- Real-time remote log ingestion
- Persistent incident database
- Expanded detection rule evaluation
- Multi-host security monitoring

## Original Project

This project builds upon my previous Suricata IDS work:

https://github.com/syzaina/suricata-ids

## Author

Zaina Mahien
BSc Cyber Security
University of West London
