"""Local viewer for the honeypot's JSON Lines event log."""

import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

LOG_FILE = Path(__file__).resolve().with_name("honeypot_events.jsonl")
EVENT_FIELDS = ("timestamp", "event_type", "remote_ip", "session_id", "details")


def load_events(log_file):
    events = []
    skipped = 0
    if not log_file.exists():
        return pd.DataFrame(), skipped
    with log_file.open(encoding="utf-8") as source:
        for line in source:
            try:
                event = json.loads(line)
                if not isinstance(event["details"], dict):
                    raise ValueError("Expected details object")
                if not all(isinstance(event[field], str) for field in EVENT_FIELDS[:-1]):
                    raise ValueError("Expected text fields")
                events.append({field: event[field] for field in EVENT_FIELDS})
            except (ValueError, KeyError, TypeError):
                # A refresh can land in the middle of an append.
                skipped += 1
    frame = pd.DataFrame(events, columns=EVENT_FIELDS)
    frame["timestamp"] = pd.to_datetime(
        frame["timestamp"], utc=True, errors="coerce", format="ISO8601"
    )
    skipped += int(frame["timestamp"].isna().sum())
    return frame.dropna(subset=["timestamp"]).sort_values("timestamp", kind="stable"), skipped


def show_activity(events):
    event_counts = events["event_type"].value_counts()
    metrics = {
        "Connections": event_counts.get("connection_opened", 0),
        "Successful logins": event_counts.get("authentication_success", 0),
        "Failed logins": event_counts.get("authentication_failure", 0),
        "Brute-force alerts": event_counts.get("brute_force_alert", 0),
        "Unique source IPs": events["remote_ip"].nunique(),
    }
    columns = st.columns(len(metrics))
    for index, label in enumerate(metrics):
        columns[index].metric(label, int(metrics[label]))

    st.subheader("Authentication activity")
    auth = events[events["event_type"].isin(["authentication_success", "authentication_failure"])]
    if auth.empty:
        st.caption("No password attempts yet.")
    else:
        minutes = auth["timestamp"].dt.floor("min")
        attempts = auth.groupby([minutes, "event_type"]).size().reset_index(name="Attempts")
        chart = px.bar(
            attempts,
            x="timestamp",
            y="Attempts",
            color="event_type",
            barmode="group",
            labels={"timestamp": "Time (UTC)", "event_type": "Result"},
            color_discrete_map={
                "authentication_failure": "#dc5050",
                "authentication_success": "#2ba16a",
            },
        )
        st.plotly_chart(chart)

    connections = events.loc[events["event_type"] == "connection_opened", "remote_ip"]
    commands = events.loc[events["event_type"] == "command", "details"]
    command_names = (
        commands.map(lambda details: str(details.get("command", "")).split()[:1]).explode().dropna()
    )
    charts = st.columns(2)
    for index, series in enumerate([connections, command_names]):
        with charts[index]:
            st.subheader(["Connections by source IP", "Most frequent commands"][index])
            if series.empty:
                st.caption("No events to show.")
            else:
                counts = (
                    series.value_counts().head(10).rename_axis("Name").reset_index(name="Count")
                )
                st.plotly_chart(px.bar(counts, x="Name", y="Count"))


def event_table(events):
    table = events.copy()
    table["details"] = table["details"].map(json.dumps)
    return table


def main():
    st.set_page_config(page_title="SSH Honeypot Dashboard", layout="wide")
    st.title("SSH Honeypot Dashboard")
    refresh = st.sidebar.checkbox("Refresh every 5 seconds", value=True)
    st.sidebar.button("Refresh now")

    @st.fragment(run_every=5 if refresh else None)
    def render():
        events, skipped = load_events(LOG_FILE)
        if skipped:
            st.caption(f"Skipped {skipped} incomplete or invalid log entries.")
        if events.empty:
            st.info("Waiting for events. Start the honeypot and connect over SSH.")
            return
        sources = st.multiselect(
            "Filter by source IP", sorted(events["remote_ip"].unique()), placeholder="All sources"
        )
        if sources:
            events = events[events["remote_ip"].isin(sources)]

        show_activity(events)
        table = event_table(events)
        alerts = table[table["event_type"] == "brute_force_alert"]
        if not alerts.empty:
            st.subheader("Brute-force alerts")
            st.dataframe(alerts, hide_index=True)
        st.subheader("Session history")
        session_ids = table["session_id"].drop_duplicates().iloc[::-1].tolist()
        selected = st.selectbox("Session ID", session_ids)
        st.dataframe(table[table["session_id"] == selected], hide_index=True)
        st.subheader("Recent events")
        st.dataframe(table.tail(100).iloc[::-1], hide_index=True)
        st.download_button(
            "Export filtered events (CSV)",
            table.to_csv(index=False),
            file_name="honeypot-events.csv",
            mime="text/csv",
        )

    render()


if __name__ == "__main__":
    main()
