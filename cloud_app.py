# cloud_dashboard/cloud_app.py
# READ-ONLY online dashboard. It shows what the agent (running on the protected computer) uploaded.
# It holds only the PUBLISHABLE read key. Nothing in this file can change data or send commands.
# Settings (Streamlit "Secrets" when deployed, or environment variables when run locally):
#   RDS_CLOUD_URL         https://YOUR-PROJECT.supabase.co
#   RDS_CLOUD_READ_KEY    the publishable key (sb_publishable_...)
#   RDS_APP_PASSWORD      optional: a password for the page (recommended for a public link)

import hmac
import os
import threading
import time
from urllib.parse import urlparse

import pandas as pd
import requests
import streamlit as st

st.set_page_config(page_title="Ransomware Detection - Online dashboard", page_icon="🛡️", layout="wide")

URL_NAME = "RDS_CLOUD_URL"
READ_KEY_NAME = "RDS_CLOUD_READ_KEY"
PASSWORD_NAME = "RDS_APP_PASSWORD"
ONLINE_SECONDS = 30          # the agent sends a heartbeat every 5 seconds
REFRESH_SECONDS = 5
MAX_INCIDENTS = 300
MAX_WRONG, LOCK_SECONDS = 5, 60

RESULT_LABELS = {"low": "Safe", "medium": "Suspicious", "high": "Threat"}
SHORT_NAMES = {
    "created_count": "New files", "modified_count": "Modified", "moved_count": "Renamed",
    "deleted_count": "Deleted", "unique_files_touched": "Files touched",
    "extension_change_count": "Ext. changes", "unique_extensions": "Extensions",
    "events_per_second": "Speed", "mean_entropy": "Randomness",
    "high_entropy_fraction": "Random files", "mean_size_kb": "File size",
}
FEATURE_TEXT = {
    "created_count": "New files created", "modified_count": "Files modified",
    "moved_count": "Files renamed or moved", "deleted_count": "Files deleted",
    "unique_files_touched": "Different files touched",
    "extension_change_count": "Files renamed to a different extension",
    "unique_extensions": "Different file extensions seen",
    "events_per_second": "Speed of file activity (events per second)",
    "mean_entropy": "How random the file contents look (0 to 8)",
    "high_entropy_fraction": "Share of files with random-looking contents",
    "mean_size_kb": "Average file size (KB)",
}
REVIEW_TEXT = {"": "Not reviewed", None: "Not reviewed", "false_alarm": "False alarm", "confirmed": "Confirmed"}


# ------------------------------------------------------------------ settings and safety
def setting(name):
    try:
        value = st.secrets.get(name, "")          # raises if there is no secrets file: ignore that
    except Exception:
        value = ""
    return str(value or os.environ.get(name, "")).strip()


def valid_url(url):
    parsed = urlparse(url)
    if parsed.scheme == "https" and parsed.hostname:
        return True
    return parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1")


def auth_headers(key):
    """New-style keys go in the apikey header only; old JWT-style keys also as a Bearer token."""
    headers = {"apikey": key}
    if not key.startswith("sb_"):
        headers["Authorization"] = f"Bearer {key}"
    return headers


@st.cache_resource
def login_state():
    return {"wrong": 0, "locked_until": 0.0, "lock": threading.Lock()}


def require_login():
    password = setting(PASSWORD_NAME)
    if not password:
        return
    if st.session_state.get("authenticated"):
        with st.sidebar:
            if st.button("Sign out", key="logout"):
                st.session_state["authenticated"] = False
                st.rerun()
        return
    st.title("🔒 Sign in")
    st.caption("This dashboard is password protected.")
    entered = st.text_input("Password", type="password", key="login_password")
    if st.button("Sign in", key="login_button"):
        state = login_state()
        with state["lock"]:
            now = time.time()
            if now < state["locked_until"]:
                ok, message = False, f"Too many wrong attempts. Try again in {int(state['locked_until'] - now) + 1} seconds."
            elif hmac.compare_digest(entered.encode("utf-8"), password.encode("utf-8")):
                state["wrong"] = 0
                ok, message = True, ""
            else:
                state["wrong"] += 1
                if state["wrong"] >= MAX_WRONG:
                    state["wrong"], state["locked_until"] = 0, now + LOCK_SECONDS
                ok, message = False, "Wrong password."
        if ok:
            st.session_state["authenticated"] = True
            st.rerun()
        st.error(message)
    st.stop()


# ------------------------------------------------------------------ reading the data
class Problem(Exception):
    pass


def read_rows(base_url, key, table, params):
    try:
        response = requests.get(f"{base_url}/rest/v1/{table}", headers=auth_headers(key),
                                params=params, timeout=10)
    except requests.RequestException:
        raise Problem("Cannot reach the backend. Check the internet connection and the address.")
    if response.status_code in (401, 403):
        raise Problem(f"The backend refused the read key (HTTP {response.status_code}). "
                      f"Check the key and the table policies.")
    if response.status_code == 404:
        raise Problem(f"The table '{table}' was not found (HTTP 404). Server message: {response.text[:200]}. "
                      f"Check that RDS_CLOUD_URL is only https://YOUR-PROJECT.supabase.co (nothing after .co) "
                      f"and that the setup SQL ran in this project.")
    if response.status_code >= 400:
        raise Problem(f"The backend returned an error (HTTP {response.status_code}).")
    try:
        data = response.json()
    except ValueError:
        raise Problem("The backend returned data that could not be read.")
    return data if isinstance(data, list) else []


def ago(seconds):
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds} s ago"
    if seconds < 3600:
        return f"{seconds // 60} min ago"
    if seconds < 86400:
        return f"{seconds // 3600} h ago"
    return f"{seconds // 86400} days ago"


def percent(value):
    try:
        return f"{float(value) * 100:.0f}%"
    except (TypeError, ValueError):
        return "-"


def draw_reasons(reasons):
    if not reasons:
        st.write("No explanation is available for this incident.")
        return
    top = sorted(reasons, key=lambda r: -abs(float(r.get("shap") or 0)))[:6]
    chart = pd.DataFrame({"Effect on the decision": [float(r.get("shap") or 0) for r in top]},
                         index=[SHORT_NAMES.get(r.get("feature"), r.get("feature")) for r in top])
    st.bar_chart(chart, horizontal=True)
    for r in top[:3]:
        shap_value = float(r.get("shap") or 0)
        direction = "toward malicious" if shap_value > 0 else "toward benign"
        st.write(f"• {FEATURE_TEXT.get(r.get('feature'), r.get('feature'))} = "
                 f"{float(r.get('value') or 0):.2f} pushed the decision {direction} ({shap_value:+.2f})")
    st.caption("Positive = toward 'malicious', negative = toward 'benign'. This shows what the model used; "
               "it does not prove what is true. Some patterns come from how the simulator behaves.")


# ------------------------------------------------------------------ the page
require_login()
st.title("🛡️ Ransomware Detection System: online dashboard")
st.caption("Read-only view. Detection, explanation and quarantine run on the protected computer (the agent), "
           "which sends its results here. Scores were measured on simulated activity, not on real ransomware.")

url, read_key = setting(URL_NAME).rstrip("/"), setting(READ_KEY_NAME)
for suffix in ("/rest/v1", "/rest"):          # tolerate an address copied from the Data API page
    if url.endswith(suffix):
        url = url[: -len(suffix)]
if not url or not read_key:
    st.error(f"Not configured. Set {URL_NAME} and {READ_KEY_NAME} in the Streamlit secrets "
             f"(or as environment variables when running locally).")
    st.stop()
if not valid_url(url):
    st.error("The backend address must start with https:// (plain http is only allowed for localhost).")
    st.stop()


@st.fragment(run_every=REFRESH_SECONDS)
def live_panel():
    try:
        agents = read_rows(url, read_key, "agent_status", {"select": "*", "order": "last_seen.desc"})
        incidents = read_rows(url, read_key, "incidents",
                              {"select": "*", "order": "happened_at.desc", "limit": str(MAX_INCIDENTS)})
    except Problem as problem:
        st.error(str(problem))
        return

    # ---- agents
    st.subheader("Protected computers")
    if not agents:
        st.info("No agent has reported yet. Start the agent on the protected computer.")
    now = pd.Timestamp.now(tz="UTC")
    for agent in agents:
        seen = pd.to_datetime(agent.get("last_seen"), utc=True, errors="coerce")
        age = (now - seen).total_seconds() if pd.notna(seen) else None
        name = agent.get("agent_id", "?")
        if age is not None and age <= ONLINE_SECONDS:
            st.success(f"🟢 Agent '{name}' is ONLINE (last seen {ago(age)})")
        else:
            st.warning(f"⚪ Agent '{name}' is OFFLINE (last seen {ago(age) if age is not None else 'unknown'})")
        st.caption(f"Protection: {'ON' if agent.get('protection_on') else 'OFF'}  |  periods analysed: "
                   f"{agent.get('windows_analysed', 0)}  |  last result: {agent.get('last_result', '-')}  |  "
                   f"automatic actions: {agent.get('automatic_actions', 0)}  |  {agent.get('software', '')}")

    # ---- summary
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Incidents", len(incidents))
    col2.metric("Threats", sum(r.get("risk_level") == "high" for r in incidents))
    col3.metric("Suspicious", sum(r.get("risk_level") == "medium" for r in incidents))
    col4.metric("Marked false alarm", sum(r.get("review") == "false_alarm" for r in incidents))
    col5.metric("Files quarantined", sum(int(r.get("files_quarantined") or 0) for r in incidents))
    if len(incidents) >= MAX_INCIDENTS:
        st.caption(f"Showing the newest {MAX_INCIDENTS} incidents.")

    if not incidents:
        st.info("No incidents have been uploaded yet.")
        return

    # ---- latest alert
    latest = incidents[0]
    st.subheader("Latest alert")
    col1, col2, col3 = st.columns(3)
    col1.metric("Latest result", latest.get("result", "-"))
    col2.metric("Latest confidence", percent(latest.get("confidence")))
    col3.metric("Latest events", latest.get("events_in_window", "-"))
    st.caption(f"{latest.get('happened_at', '')}  |  agent {latest.get('agent_id', '')}")
    draw_reasons(latest.get("reasons"))

    # ---- incident list
    st.subheader("Incident history")
    only_threats = st.checkbox("Show threats only", key="only_threats")
    shown = [r for r in incidents if r.get("risk_level") == "high"] if only_threats else incidents
    st.caption("Each row is one detected incident. Pick one below the table to see why it was flagged.")
    def serious(r):
        return {"high": "\U0001F534 Threat", "medium": "\U0001F7E0 Suspicious"}.get(r.get("risk_level"), "\U0001F7E2 " + str(r.get("result") or "Safe"))
    def what_happened(r):
        files, procs = int(r.get("files_quarantined") or 0), int(r.get("processes_stopped") or 0)
        if files or procs:
            return f"Stopped {procs} program(s) and moved {files} file(s) to quarantine"
        return "Warning only: nothing was changed"
    st.dataframe(pd.DataFrame([{
        "When": r.get("happened_at"), "Computer": r.get("agent_id"), "How serious": serious(r),
        "How sure": percent(r.get("confidence")), "File changes": r.get("events_in_window"),
        "What the system did": what_happened(r),
        "Checked by a person?": REVIEW_TEXT.get(r.get("review"), "Not reviewed"),
    } for r in shown]), hide_index=True)

    export_rows = []
    for r in shown:
        row = {"incident": r.get("incident_key"), "time": r.get("happened_at"), "agent": r.get("agent_id"),
               "result": r.get("result"), "confidence": r.get("confidence"),
               "events": r.get("events_in_window"), "files_quarantined": r.get("files_quarantined"),
               "processes_stopped": r.get("processes_stopped"), "review": r.get("review") or ""}
        row.update(r.get("features") or {})
        export_rows.append(row)
    st.download_button("⬇ Download incident history (CSV)",
                       data=pd.DataFrame(export_rows).to_csv(index=False).encode("utf-8"),
                       file_name="incident_history.csv", mime="text/csv", key="download_csv")

    # ---- one incident in detail
    st.divider()
    if not shown:
        st.write("No incidents match the filter.")
        return
    by_key = {r.get("incident_key"): r for r in shown}
    chosen = st.selectbox(
        "Choose an incident to review", list(by_key), key="incident",
        format_func=lambda k: f"{by_key[k].get('happened_at')}   {by_key[k].get('result')}   "
                              f"({percent(by_key[k].get('confidence'))})   {by_key[k].get('agent_id')}")
    incident = by_key[chosen]
    st.subheader(f"Incident {chosen}")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Result", incident.get("result", "-"))
    col2.metric("Confidence", percent(incident.get("confidence")))
    col3.metric("Events in the period", incident.get("events_in_window", "-"))
    col4.metric("Review", REVIEW_TEXT.get(incident.get("review"), "Not reviewed"))

    st.markdown("**Why was it flagged?**")
    draw_reasons(incident.get("reasons"))

    st.markdown("**What the system did** (file names only)")
    actions = incident.get("actions") or []
    if actions:
        st.dataframe(pd.DataFrame(actions).rename(columns={
            "time": "Time", "action": "Action", "pid": "Process ID", "result": "Result",
            "file": "File", "moved_to": "Moved to"}), hide_index=True)
    else:
        st.write("No automatic action was recorded for this incident.")

    features = incident.get("features") or {}
    if features:
        st.markdown("**The 11 measurements behind the decision**")
        st.dataframe(pd.DataFrame([{"Measurement": FEATURE_TEXT.get(k, k), "Value": round(float(v), 4)}
                                   for k, v in features.items()]), hide_index=True)


live_panel()