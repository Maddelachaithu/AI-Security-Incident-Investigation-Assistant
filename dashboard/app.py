"""SOC-style Streamlit dashboard for the AI Security Incident Investigation Assistant."""

from __future__ import annotations

import os
from typing import Any

import pandas as pd
import streamlit as st

from dashboard.api_client import DashboardAPIError, get_alerts, get_events, get_health, get_incident, get_incidents, get_stats

API_BASE_URL = os.getenv("API_BASE_URL", "http://127.0.0.1:8000")

st.set_page_config(page_title="AI Security Incident Investigation Assistant", page_icon="🛡️", layout="wide")
st.markdown(
    """
    <style>
    .stApp { background-color: #111827; color: #f3f4f6; }
    .block-container { padding-top: 2rem; }
    div[data-testid="stMetricLabel"] { color: #cbd5e1; }
    div[data-testid="stMetricValue"] { color: #f8fafc; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data(ttl=10)
def fetch_data() -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    try:
        health = get_health()
        incidents = get_incidents()
        alerts = get_alerts()
        events = get_events()
        stats = get_stats()
        return health, incidents, alerts, events, stats
    except DashboardAPIError:
        return None, [], [], [], {}


@st.cache_data(ttl=10)
def fetch_incident(incident_id: str) -> dict[str, Any]:
    try:
        return get_incident(incident_id)
    except DashboardAPIError:
        return {}


st.title("AI SECURITY INCIDENT INVESTIGATION ASSISTANT")

health, incidents, alerts, events, stats = fetch_data()

if health is None:
    st.error("Backend unavailable. Start FastAPI with:\npython -m uvicorn src.api.app:app --reload")
    st.stop()

st.caption(f"Backend: {API_BASE_URL}")

status_cols = st.columns(4)
status_cols[0].metric("System Status", "Healthy")
status_cols[1].metric("Events", stats.get("total_events", 0))
status_cols[2].metric("Alerts", stats.get("total_alerts", 0))
status_cols[3].metric("Incidents", stats.get("total_incidents", 0))

st.subheader("SECURITY OVERVIEW")
overview_cols = st.columns(4)
overview_cols[0].metric("Total Events", stats.get("total_events", 0))
overview_cols[1].metric("Total Alerts", stats.get("total_alerts", 0))
overview_cols[2].metric("Total Incidents", stats.get("total_incidents", 0))
overview_cols[3].metric("Critical Incidents", stats.get("critical_incidents", 0))

second_row = st.columns(4)
second_row[0].metric("High Incidents", stats.get("high_incidents", 0))
second_row[1].metric("Medium Incidents", stats.get("medium_incidents", 0))
second_row[2].metric("Low Incidents", stats.get("low_incidents", 0))
second_row[3].metric("AI Reports", stats.get("ai_reports_generated", 0))

st.subheader("INCIDENT SEVERITY")
severity_counts = {
    "Critical": stats.get("critical_incidents", 0),
    "High": stats.get("high_incidents", 0),
    "Medium": stats.get("medium_incidents", 0),
    "Low": stats.get("low_incidents", 0),
}
severity_df = pd.DataFrame({"severity": list(severity_counts.keys()), "count": list(severity_counts.values())})
if severity_df["count"].sum() > 0:
    st.bar_chart(severity_df.set_index("severity"), height=260)
else:
    st.info("No incident severity data is available yet.")

st.subheader("ACTIVE INCIDENTS")
if incidents:
    incident_rows = []
    for incident in incidents:
        incident_rows.append({
            "Incident ID": incident.get("incident_id", ""),
            "Title": incident.get("title", ""),
            "Severity": incident.get("severity", ""),
            "Confidence": incident.get("confidence", 0),
            "First Seen": incident.get("first_seen", ""),
            "Last Seen": incident.get("last_seen", ""),
            "Summary": incident.get("summary", ""),
        })
    incident_df = pd.DataFrame(incident_rows)
    if not incident_df.empty:
        selected_id = st.selectbox("Select incident", [row["Incident ID"] for row in incident_rows])
        incident = fetch_incident(selected_id)
        if incident:
            st.session_state["selected_incident"] = incident
else:
    st.info("No incidents were returned by the API.")
    selected_id = None
    incident = {}

selected_id = st.session_state.get("selected_incident", {}).get("incident_id") if "selected_incident" in st.session_state else None
if selected_id is None and incidents:
    selected_id = incidents[0].get("incident_id")
    incident = fetch_incident(selected_id)
    st.session_state["selected_incident"] = incident

if selected_id and incident:
    st.subheader("INCIDENT INVESTIGATION")
    overview_cols = st.columns(5)
    overview_cols[0].metric("Incident ID", incident.get("incident_id", ""))
    overview_cols[1].metric("Severity", incident.get("severity", ""))
    overview_cols[2].metric("Status", incident.get("status", "open"))
    overview_cols[3].metric("Confidence", f"{incident.get('confidence', 0):.2f}")
    overview_cols[4].metric("Priority", "N/A")

    detail_tabs = st.tabs(["Overview", "Timeline", "Alerts", "Risk", "MITRE", "Knowledge", "AI", "Evidence"])

    with detail_tabs[0]:
        st.write(f"**Title:** {incident.get('title', '')}")
        st.write(f"**Summary:** {incident.get('summary', '')}")
        st.write(f"**Source IPs:** {', '.join(incident.get('source_ips', [])) or 'None'}")
        st.write(f"**Affected hosts:** {', '.join(incident.get('affected_hosts', [])) or 'None'}")
        st.write(f"**Usernames:** {', '.join(incident.get('usernames', [])) or 'None'}")

    with detail_tabs[1]:
        timeline = incident.get("timeline", [])
        if timeline:
            df = pd.DataFrame(timeline)
            st.dataframe(df, use_container_width=True)
        else:
            st.info("No timeline data returned.")

    with detail_tabs[2]:
        alert_ids = incident.get("alert_ids", [])
        if alerts:
            relevant_alerts = [alert for alert in alerts if alert.get("alert_id") in alert_ids]
            if relevant_alerts:
                st.dataframe(pd.DataFrame(relevant_alerts), use_container_width=True)
            else:
                st.info("No matching alerts for this incident.")
        else:
            st.info("No alerts available.")

    with detail_tabs[3]:
        risk = None
        for item in get_incidents():
            if item.get("incident_id") == selected_id:
                risk = item
        st.write("Deterministic risk information is returned as part of the incident and related assessment flow.")
        if incident.get("summary"):
            st.write(f"**Explanation:** {incident.get('summary', '')}")
        else:
            st.info("No risk explanation returned.")

    with detail_tabs[4]:
        techniques = incident.get("mitre_techniques", [])
        if techniques:
            st.dataframe(pd.DataFrame(techniques), use_container_width=True)
        else:
            st.info("No supported MITRE ATT&CK mapping.")

    with detail_tabs[5]:
        rendered_knowledge = []
        if incident.get("mitre_techniques") is not None:
            rendered_knowledge = []
        st.info("Retrieved Security Knowledge")
        if not rendered_knowledge:
            st.info("No retrieved security knowledge is available for this incident.")

    with detail_tabs[6]:
        ai_report = None
        if ai_report is None:
            st.info("AI investigation is currently unavailable because no LLM provider is configured.")

    with detail_tabs[7]:
        st.write("**OBSERVED EVIDENCE**")
        st.write("\n".join(incident.get("evidence", [])) if incident.get("evidence") else "No observed evidence available.")

    st.subheader("ALERT VIEW")
    severity_filter = st.multiselect("Filter alerts by severity", ["low", "medium", "high", "critical"], default=["low", "medium", "high", "critical"])
    rule_filter = st.multiselect("Filter alerts by rule", sorted({alert.get("rule_id", "") for alert in alerts if alert.get("rule_id")}), default=[])
    source_filter = st.multiselect("Filter alerts by source IP", sorted({alert.get("source_ip", "") for alert in alerts if alert.get("source_ip")}), default=[])
    filtered_alerts = [
        alert for alert in alerts
        if alert.get("severity") in severity_filter
        and (not rule_filter or alert.get("rule_id") in rule_filter)
        and (not source_filter or alert.get("source_ip") in source_filter)
    ]
    st.dataframe(pd.DataFrame(filtered_alerts), use_container_width=True)

    st.subheader("EVENT VIEW")
    event_source = st.multiselect("Filter events by log source", sorted({event.get("log_source", "") for event in events if event.get("log_source")}), default=[])
    event_type = st.multiselect("Filter events by event type", sorted({event.get("event_type", "") for event in events if event.get("event_type")}), default=[])
    event_severity = st.multiselect("Filter events by severity", sorted({event.get("severity", "") for event in events if event.get("severity")}), default=[])
    username_filter = st.multiselect("Filter events by username", sorted({event.get("username", "") for event in events if event.get("username")}), default=[])
    filtered_events = [
        event for event in events
        if (not event_source or event.get("log_source") in event_source)
        and (not event_type or event.get("event_type") in event_type)
        and (not event_severity or event.get("severity") in event_severity)
        and (not username_filter or event.get("username") in username_filter)
    ]
    st.dataframe(pd.DataFrame(filtered_events), use_container_width=True)

    with st.expander("Raw event details"):
        st.json(filtered_events[:10])

st.subheader("SYSTEM STATISTICS")
stat_cols = st.columns(3)
stat_cols[0].metric("Total Events", stats.get("total_events", 0))
stat_cols[1].metric("Total Alerts", stats.get("total_alerts", 0))
stat_cols[2].metric("Total Incidents", stats.get("total_incidents", 0))

stat_cols_2 = st.columns(3)
stat_cols_2[0].metric("MITRE-mapped Incidents", stats.get("mitre_mapped_incidents", 0))
stat_cols_2[1].metric("RAG Retrieval Hits", stats.get("rag_retrieval_hits", 0))
stat_cols_2[2].metric("AI Reports Generated", stats.get("ai_reports_generated", 0))

if st.button("Refresh"):
    st.cache_data.clear()
    st.rerun()
