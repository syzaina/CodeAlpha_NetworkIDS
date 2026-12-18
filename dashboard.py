
import streamlit as st
import pandas as pd
import plotly.express as px

from pathlib import Path
from alert_processor import load_alerts, correlate_alerts
from incident_response import recommend_response, escalation_priority


st.set_page_config(
    page_title="Network Security Monitor",
    page_icon="🛡️",
    layout="wide"
)

st.title("Network Security Monitor")
st.caption("Security Analytics & Incident Response")

LOG_PATH = Path(__file__).parent / "logs" / "alerts.json"

st.sidebar.header("Data Source")
st.sidebar.info("Imported Suricata EVE JSON logs")

st.sidebar.button("Refresh alert data")

alerts, invalid_lines = load_alerts(LOG_PATH)

if invalid_lines:
    st.warning(f"Skipped {invalid_lines} malformed log entries.")

if not alerts:
    st.warning("No security alerts found. Check logs/alerts.json.")
    st.stop()

df = pd.DataFrame(alerts)

st.sidebar.header("Alert Filters")

priorities = st.sidebar.multiselect(
    "Severity",
    options=["High", "Medium", "Low", "Informational", "Unknown"],
    default=["High", "Medium", "Low", "Informational", "Unknown"]
)

protocols = st.sidebar.multiselect(
    "Protocol",
    options=sorted(
        set(["TCP", "UDP", "ICMP", "ICMPV6"])
        | set(df["protocol"].unique())
    ),
    default=sorted(df["protocol"].unique())
)

filtered = df[
    df["priority"].isin(priorities)
    & df["protocol"].isin(protocols)
]

if filtered.empty:
    st.info("No alerts match the selected filters.")
    st.stop()

incidents = correlate_alerts(
    filtered.to_dict("records")
)

if "incident_status" not in st.session_state:
    st.session_state.incident_status = {}


# Key performance indicators

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Alerts", len(filtered))

col2.metric(
    "High Severity",
    int((filtered["priority"] == "High").sum())
)

col3.metric(
    "Unique Sources",
    filtered["source_ip"].nunique()
)

col4.metric("Correlated Incidents", len(incidents))

st.divider()

overview, alerts_tab, response_tab = st.tabs([
    "Threat Overview",
    "Alert Investigation",
    "Incident Response"
])


with overview:

    left, right = st.columns(2)

    with left:
        severity_data = (
            filtered["priority"]
            .value_counts()
            .reset_index(name="count")
        )

        fig = px.pie(
            severity_data,
            names="priority",
            values="count",
            hole=0.6,
            title="Severity Distribution",
            color="priority",
            color_discrete_map={
                "High": "#ef4444",
                "Medium": "#f59e0b",
                "Low": "#3b82f6",
                "Informational": "#94a3b8",
                "Unknown": "#64748b"
            }
        )

        st.plotly_chart(fig, use_container_width=True)

    with right:
        signature_data = (
            filtered["signature"]
            .value_counts()
            .reset_index(name="count")
        )

        fig = px.bar(
            signature_data,
            x="count",
            y="signature",
            orientation="h",
            title="Detected Threat Signatures",
            color_discrete_sequence=["#14b8a6"]
        )

        st.plotly_chart(fig, use_container_width=True)

    timeline = (
        filtered.set_index("timestamp")
        .resample("1min")
        .size()
        .reset_index(name="alerts")
    )

    fig = px.line(
        timeline,
        x="timestamp",
        y="alerts",
        markers=True,
        title="Security Alert Timeline"
    )

    st.plotly_chart(fig, use_container_width=True)

    st.subheader("Source IP Analysis")

    source_data = (
        filtered["source_ip"]
        .value_counts()
        .reset_index(name="alerts")
    )

    st.dataframe(
        source_data,
        use_container_width=True,
        hide_index=True
    )


with alerts_tab:

    st.subheader("Security Event Log")

    search = st.text_input(
        "Search signature or IP address"
    )

    results = filtered.copy()

    if search:
        results = results[
            results["signature"].str.contains(
                search, case=False, regex=False
            )
            | results["source_ip"].str.contains(
                search, regex=False
            )
            | results["destination_ip"].str.contains(
                search, regex=False
            )
        ]

    st.dataframe(
        results,
        use_container_width=True,
        hide_index=True
    )

    st.download_button(
        "Export Alerts as CSV",
        results.to_csv(index=False),
        file_name="security_alerts.csv",
        mime="text/csv"
    )


with response_tab:

    st.subheader("Incident Management")

    report = []

    for incident in incidents:

        incident_id = incident["incident_id"]

        escalation = escalation_priority(
            incident["priority"],
            incident["alert_count"]
        )

        with st.expander(
            f'{incident["signature"]} | {escalation}',
            expanded=True
        ):

            c1, c2, c3 = st.columns(3)

            c1.write("**Source IP**")
            c1.write(incident["source_ip"])

            c2.write("**Destination IP**")
            c2.write(incident["destination_ip"])

            c3.metric(
                "Related Alerts",
                incident["alert_count"]
            )

            st.write(
                "**First detected:**",
                incident["first_seen"]
            )

            st.write("**Recommended Response**")

            recommendations = recommend_response(
                incident["signature"],
                incident["priority"]
            )

            for recommendation in recommendations:
                st.write("- " + recommendation)

            statuses = [
                "Open",
                "Investigating",
                "False Positive",
                "Resolved"
            ]

            status = st.selectbox(
                "Investigation Status",
                statuses,
                index=statuses.index(
                    st.session_state.incident_status.get(
                        incident_id, "Open"
                    )
                ),
                key=f"status_{incident_id}"
            )

            st.session_state.incident_status[
                incident_id
            ] = status

            report.append({
                **incident,
                "escalation": escalation,
                "status": status
            })

    st.download_button(
        "Export Incident Report",
        pd.DataFrame(report).to_csv(index=False),
        file_name="incident_report.csv",
        mime="text/csv"
    )

st.divider()
st.caption(
    "Network Intrusion Detection & Incident Response "
    "| Developed by Zaina Mahien"
)
