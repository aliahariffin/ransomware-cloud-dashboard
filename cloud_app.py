# cloud_dashboard/cloud_app.py
# READ-ONLY online dashboard. It shows what the agent (running on the protected computer) uploaded.
# It holds only the PUBLISHABLE read key. Nothing in this file can change data or send commands.
# Settings (Streamlit "Secrets" when deployed, or environment variables when run locally):
#   RDS_CLOUD_URL         https://YOUR-PROJECT.supabase.co
#   RDS_CLOUD_READ_KEY    the publishable key (sb_publishable_...)
#   RDS_APP_PASSWORD      optional: a password for the page (recommended for a public link)
# The page has five sections, chosen in the sidebar: Overview, Incidents, Incident details,
# Reports (PDF or CSV download) and Help and glossary.

import hmac
import os
import threading
import time
from datetime import datetime, timezone
from io import BytesIO
from urllib.parse import urlparse
from xml.sax.saxutils import escape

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

SECTIONS = ["Overview", "Incidents", "Incident details", "Reports", "Help and glossary"]
SECTION_ICONS = {"Overview": "🏠", "Incidents": "📋", "Incident details": "🔍",
                 "Reports": "📄", "Help and glossary": "❓"}
SECTION_HINTS = {
    "Overview": "Is anything wrong right now? The newest alert in plain words.",
    "Incidents": "The full list of everything the system found.",
    "Incident details": "Pick one incident: why it was flagged and what the system did.",
    "Reports": "Download a PDF or CSV report. You choose what goes in it.",
    "Help and glossary": "What the words on this page mean, and how the system works.",
}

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
REASON_PHRASE = {
    "created_count": "many new files being created", "modified_count": "many files being modified",
    "moved_count": "many files being renamed or moved", "deleted_count": "files being deleted",
    "unique_files_touched": "many different files being touched",
    "extension_change_count": "file endings being changed",
    "unique_extensions": "many different kinds of files being used",
    "events_per_second": "very fast file activity",
    "mean_entropy": "file contents that look random, like encrypted files",
    "high_entropy_fraction": "a high share of random-looking files",
    "mean_size_kb": "the average file size",
}
REVIEW_TEXT = {"": "Not reviewed", None: "Not reviewed", "false_alarm": "False alarm", "confirmed": "Confirmed"}

QUARANTINE_SHORT = (
    "Ransomware rewrites many files very quickly so that their owner cannot use them. Moving the affected "
    "files into a separate quarantine folder stops the attack from changing them any further and keeps them "
    "for checking. Nothing is deleted: each file is kept with a fingerprint (SHA-256), and if the alert was a "
    "false alarm a person can put the files back where they were. Quarantine cannot undo changes that were "
    "made before the alert, so a very fast attack may already have changed some files.")

GLOSSARY = [
    ("Agent", "The small program on the protected computer. It watches the files, decides if the activity looks "
              "like ransomware, and reacts. This web page only shows what the agent reports."),
    ("Check (1 second each)", "Every second the agent looks at what happened to the files in the protected folder "
                              "(how many were created, changed, renamed or deleted). That one-second look is one check."),
    ("Incident", "One moment when the system found suspicious or dangerous file activity."),
    ("Safe, Warning only (Suspicious) and Threat",
     "Safe: normal activity. Warning only (Suspicious): looks a little like an attack, so the system raises an "
     "alert but changes nothing. Threat: looks strongly like an attack, so the system acts by itself."),
    ("How sure it is (confidence)", "How strongly the model believes the activity is ransomware-like, from 0% to "
                                    "100%. Below 50% is Safe, 50% to 79% is a warning, 80% or more is a Threat."),
    ("File changes that second", "How many file events (created, changed, renamed, deleted) happened in the "
                                 "one-second check."),
    ("Quarantine", QUARANTINE_SHORT),
    ("Programs stopped", "The suspicious program that the system started and then stopped. The system only stops "
                         "programs that it launched itself."),
    ("Randomness (entropy)", "A score from 0 to 8 for how scrambled the contents of a file look. Normal text "
                             "scores low. Encrypted files, which is what ransomware produces, score close to 8. "
                             "Zip and media files also score high, which can cause false alarms."),
    ("Why was it flagged? (the bar chart)", "It shows which measurements pushed the decision. The longer the bar, "
                                            "the stronger that reason. Bars toward 'malicious' made it look more "
                                            "like an attack. This comes from a method called SHAP."),
    ("False alarm", "The system raised an alert, but the activity was normal. A person can mark an incident as a "
                    "false alarm on the protected computer."),
    ("Checked by a person?", "Whether somebody has reviewed the incident: Not reviewed, Confirmed or False alarm."),
    ("Simulated activity", "The system was tested with a harmless simulator, not with real ransomware, so the "
                           "scores show how it behaves in tests and not how it would perform against real attacks."),
    ("Read-only", "This page can only display information. It cannot start the agent, stop it, or change anything "
                  "on the protected computer."),
]

REPORT_KINDS = {
    "Short summary": ({"summary": True, "list": True, "why": False, "actions": False, "measure": False},
                      "The numbers and a list of the incidents, each with a one-sentence description. "
                      "Good for a manager."),
    "Full report": ({"summary": True, "list": True, "why": True, "actions": True, "measure": False},
                    "Everything in the short summary, plus why each incident was flagged and what the system did."),
    "Technical report": ({"summary": True, "list": True, "why": True, "actions": True, "measure": True},
                         "Everything above, plus the 11 measurements behind each decision."),
    "Custom (I choose the parts)": (None, "Tick the parts you want."),
}
REPORT_SCOPES = {"All incidents": None, "Serious threats only": "high", "Warnings only": "medium"}
REPORT_COUNTS = {"Newest 10": 10, "Newest 50": 50, "All available (up to 300)": None}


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


def sign_out_button():
    """Shown at the bottom of the sidebar, only when a password protects the page."""
    if setting(PASSWORD_NAME) and st.session_state.get("authenticated"):
        if st.button("Sign out", key="logout"):
            st.session_state["authenticated"] = False
            st.rerun()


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


def seconds_since(value, now):
    seen = pd.to_datetime(value, utc=True, errors="coerce")
    return (now - seen).total_seconds() if pd.notna(seen) else None


# ------------------------------------------------------------------ plain-language helpers
def plain_level(incident):
    return {"high": "Threat", "medium": "Warning only (Suspicious)"}.get(incident.get("risk_level"), "Safe")


def serious(incident):
    return {"high": "🔴 Threat", "medium": "🟠 Suspicious"}.get(
        incident.get("risk_level"), "🟢 " + str(incident.get("result") or "Safe"))


def what_the_system_did(incident):
    files = int(incident.get("files_quarantined") or 0)
    stopped = int(incident.get("processes_stopped") or 0)
    if files or stopped:
        return f"Stopped {stopped} program(s) and moved {files} file(s) to quarantine"
    return "Warning only: nothing was changed"


def sentence(incident):
    """One plain sentence: what the model noticed and what the system did."""
    ranked = sorted((r for r in (incident.get("reasons") or []) if float(r.get("shap") or 0) > 0),
                    key=lambda r: -float(r.get("shap") or 0))[:2]
    phrases = [REASON_PHRASE.get(r.get("feature"), str(r.get("feature"))) for r in ranked]
    noticed = ("The model noticed " + " and ".join(phrases) + ".") if phrases else "No explanation is available."
    files = int(incident.get("files_quarantined") or 0)
    stopped = int(incident.get("processes_stopped") or 0)
    if files or stopped:
        did = f"The system stopped {stopped} program(s) and moved {files} file(s) to quarantine."
    elif incident.get("risk_level") == "high":
        did = "No automatic action was recorded."
    else:
        did = "This was a warning only, so nothing was changed."
    return f"{noticed} {did}"


def reason_line(reason):
    value = float(reason.get("shap") or 0)
    direction = "toward malicious" if value > 0 else "toward benign"
    return (f"{FEATURE_TEXT.get(reason.get('feature'), reason.get('feature'))} = "
            f"{float(reason.get('value') or 0):.2f} pushed the decision {direction} ({value:+.2f})")


def top_reasons(reasons, limit):
    return sorted(reasons or [], key=lambda r: -abs(float(r.get("shap") or 0)))[:limit]


def status_banner(incidents, any_agent_online):
    """The first thing a visitor sees: does anything need attention?"""
    if not incidents:
        if any_agent_online:
            st.success("🟢 Protected: the agent is running and has reported no incidents.")
        return
    latest = incidents[0]
    when = latest.get("happened_at", "")
    if latest.get("risk_level") == "high":
        st.error(f"🔴 Threat detected ({when}). {sentence(latest)}")
    elif latest.get("risk_level") == "medium":
        st.warning(f"🟠 Warning ({when}). {sentence(latest)}")
    else:
        st.success(f"🟢 The latest result is safe ({when}).")


def draw_reasons(reasons):
    if not reasons:
        st.write("No explanation is available for this incident.")
        return
    st.caption("The longer the bar, the stronger that reason was in the model's decision.")
    top = top_reasons(reasons, 6)
    chart = pd.DataFrame({"Effect on the decision": [float(r.get("shap") or 0) for r in top]},
                         index=[SHORT_NAMES.get(r.get("feature"), r.get("feature")) for r in top])
    st.bar_chart(chart, horizontal=True)
    for r in top[:3]:
        st.write("• " + reason_line(r))
    st.caption("Positive = toward 'malicious', negative = toward 'benign'. This shows what the model used; "
               "it does not prove what is true. Some patterns come from how the simulator behaves.")


# ------------------------------------------------------------------ reports (PDF and CSV)
def pick_incidents(incidents, scope_label, count_label):
    level = REPORT_SCOPES.get(scope_label)
    chosen = [r for r in incidents if level is None or r.get("risk_level") == level]
    limit = REPORT_COUNTS.get(count_label)
    return chosen[:limit] if limit else chosen


def csv_bytes(selected, parts):
    rows = []
    for r in selected:
        try:
            sure = round(float(r.get("confidence") or 0) * 100)
        except (TypeError, ValueError):
            sure = ""
        row = {"Incident": r.get("incident_key"), "When": r.get("happened_at"), "Computer": r.get("agent_id"),
               "How serious": plain_level(r), "How sure (%)": sure,
               "File changes that second": r.get("events_in_window"),
               "Programs stopped": r.get("processes_stopped"), "Files made safe": r.get("files_quarantined"),
               "Checked by a person?": REVIEW_TEXT.get(r.get("review"), "Not reviewed")}
        if parts.get("why"):
            row["What happened"] = sentence(r)
        if parts.get("measure"):
            row.update({FEATURE_TEXT.get(k, k): v for k, v in (r.get("features") or {}).items()})
        rows.append(row)
    return pd.DataFrame(rows).to_csv(index=False).encode("utf-8-sig")      # utf-8-sig: opens correctly in Excel


def pdf_bytes(selected, parts):
    """A readable PDF report. Needs the 'reportlab' package; raises ImportError if it is missing."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    def clean(value):
        text = "-" if value is None else str(value)
        return escape(text.encode("latin-1", "replace").decode("latin-1"))

    styles = getSampleStyleSheet()
    body = styles["BodyText"]
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10)

    def cell(value):
        return Paragraph(clean(value), small)

    def table(data, widths):
        t = Table([[cell(c) for c in row] for row in data], colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e3ebf6")),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story = [Paragraph("Ransomware Detection System: incident report", styles["Title"]),
             Paragraph(clean(f"Created {created} from the read-only online dashboard. The results come from the "
                             f"agent on the protected computer and were measured on simulated activity, not on "
                             f"real ransomware."), small),
             Spacer(1, 8)]

    if parts.get("summary"):
        story += [Paragraph("Summary", styles["Heading2"]),
                  table([["In this report", "Number"],
                         ["Incidents found", len(selected)],
                         ["Serious threats", sum(r.get("risk_level") == "high" for r in selected)],
                         ["Warnings only", sum(r.get("risk_level") == "medium" for r in selected)],
                         ["Marked as false alarm", sum(r.get("review") == "false_alarm" for r in selected)],
                         ["Files made safe (quarantined)",
                          sum(int(r.get("files_quarantined") or 0) for r in selected)]], [110, 70]),
                  Spacer(1, 8)]

    if parts.get("list"):
        story.append(Paragraph("Incidents", styles["Heading2"]))
        if selected:
            data = [["When", "How serious", "How sure", "File changes", "What happened", "Checked by a person?"]]
            for r in selected:
                data.append([r.get("happened_at"), plain_level(r), percent(r.get("confidence")),
                             r.get("events_in_window"), sentence(r),
                             REVIEW_TEXT.get(r.get("review"), "Not reviewed")])
            story.append(table(data, [26, 22, 14, 16, 80, 22]))
        else:
            story.append(Paragraph("No incidents match the choices made for this report.", body))
        story.append(Spacer(1, 8))

    if selected and (parts.get("why") or parts.get("actions") or parts.get("measure")):
        story.append(Paragraph("Details of each incident", styles["Heading2"]))
        for r in selected:
            story += [Paragraph(clean(f"Incident {r.get('incident_key')}  |  {r.get('happened_at')}  |  "
                                      f"{plain_level(r)}  |  {percent(r.get('confidence'))} sure"), styles["Heading4"]),
                      Paragraph(clean(sentence(r)), body)]
            if parts.get("why"):
                reasons = top_reasons(r.get("reasons"), 5)
                story.append(Paragraph("<b>Why it was flagged</b>", body))
                if reasons:
                    for reason in reasons:
                        story.append(Paragraph("&bull; " + clean(reason_line(reason)), small))
                else:
                    story.append(Paragraph("No explanation is available.", small))
            if parts.get("actions"):
                story.append(Paragraph("<b>What the system did (file names only)</b>", body))
                actions = r.get("actions") or []
                if actions:
                    data = [["Time", "Action", "File", "Moved to"]]
                    data += [[a.get("time"), a.get("action"), a.get("file"), a.get("moved_to")] for a in actions]
                    story.append(table(data, [30, 35, 55, 60]))
                else:
                    story.append(Paragraph("No automatic action was recorded.", small))
            if parts.get("measure"):
                story.append(Paragraph("<b>The 11 measurements behind the decision</b>", body))
                features = r.get("features") or {}
                if features:
                    data = [["Measurement", "Value"]]
                    data += [[FEATURE_TEXT.get(k, k), round(float(v), 4)] for k, v in features.items()]
                    story.append(table(data, [120, 60]))
            story.append(Spacer(1, 10))

    story += [Paragraph("What the words mean", styles["Heading2"]),
              Paragraph(clean("Warning only (Suspicious): the activity looks a little like an attack, so the system "
                              "raises an alert but changes nothing. Threat: it looks strongly like an attack, so the "
                              "system acts by itself. How sure: how strongly the model believes the activity is "
                              "ransomware-like (below 50% safe, 50% to 79% warning, 80% or more threat)."), small),
              Spacer(1, 4),
              Paragraph("<b>Why files are quarantined</b>", body),
              Paragraph(clean(QUARANTINE_SHORT), small)]
    buffer = BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm,
                      bottomMargin=15 * mm, title="Ransomware detection: incident report").build(story)
    return buffer.getvalue()


# ------------------------------------------------------------------ the sections
def show_overview(incidents, agents, ages):
    status_banner(incidents, any(age is not None and age <= ONLINE_SECONDS for age in ages))

    st.subheader("Protected computers")
    if not agents:
        st.info("No agent has reported yet. Start the agent on the protected computer (python -m agent.run_agent).")
    for agent, age in zip(agents, ages):
        name = agent.get("agent_id", "?")
        if age is not None and age <= ONLINE_SECONDS:
            st.success(f"🟢 Agent '{name}' is ONLINE (last seen {ago(age)})")
        else:
            st.warning(f"⚪ Agent '{name}' is OFFLINE (last seen {ago(age) if age is not None else 'unknown'})")
        st.caption(f"Protection: {'ON' if agent.get('protection_on') else 'OFF'}  |  checks done (1 second each): "
                   f"{agent.get('windows_analysed', 0)}  |  last result: {agent.get('last_result', '-')}  |  "
                   f"automatic actions: {agent.get('automatic_actions', 0)}  |  {agent.get('software', '')}")

    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Incidents found", len(incidents))
    col2.metric("Serious threats", sum(r.get("risk_level") == "high" for r in incidents))
    col3.metric("Warnings only", sum(r.get("risk_level") == "medium" for r in incidents))
    col4.metric("Marked as false alarm", sum(r.get("review") == "false_alarm" for r in incidents))
    col5.metric("Files made safe", sum(int(r.get("files_quarantined") or 0) for r in incidents))
    st.caption("A warning only (Suspicious) raises an alert but changes nothing. A serious threat makes the "
               "system stop the program and move the files to quarantine, where they are kept, not deleted.")
    if len(incidents) >= MAX_INCIDENTS:
        st.caption(f"Showing the newest {MAX_INCIDENTS} incidents.")

    with st.expander("Why are files moved to quarantine?"):
        st.write(QUARANTINE_SHORT)

    if not incidents:
        st.info("No incidents have been uploaded yet.")
        return
    latest = incidents[0]
    st.subheader("Latest alert")
    st.write(sentence(latest))
    col1, col2, col3 = st.columns(3)
    col1.metric("Latest result", latest.get("result", "-"))
    col2.metric("How sure it is", percent(latest.get("confidence")))
    col3.metric("File changes that second", latest.get("events_in_window", "-"))
    st.caption(f"{latest.get('happened_at', '')}  |  computer {latest.get('agent_id', '')}")
    st.markdown("**Why was it flagged?**")
    draw_reasons(latest.get("reasons"))


def show_incidents(incidents):
    st.subheader("Incident history")
    if not incidents:
        st.info("No incidents have been uploaded yet.")
        return
    st.write("Each row is one incident that the system found. 🔴 Threat: the system acted. "
             "🟠 Suspicious: a warning only. To see why an incident was flagged, open **Incident details** "
             "in the sidebar.")
    only_threats = st.checkbox("Show serious threats only", key="only_threats")
    shown = [r for r in incidents if r.get("risk_level") == "high"] if only_threats else incidents
    if not shown:
        st.write("No incidents match the filter.")
        return
    st.dataframe(pd.DataFrame([{
        "When": r.get("happened_at"), "Computer": r.get("agent_id"), "How serious": serious(r),
        "How sure": percent(r.get("confidence")), "File changes": r.get("events_in_window"),
        "What the system did": what_the_system_did(r),
        "Checked by a person?": REVIEW_TEXT.get(r.get("review"), "Not reviewed"),
    } for r in shown]), hide_index=True)
    st.caption("To download these as a PDF or CSV file, open **Reports** in the sidebar.")


def show_details(incidents):
    st.subheader("Incident details")
    if not incidents:
        st.info("No incidents have been uploaded yet.")
        return
    by_key = {r.get("incident_key"): r for r in incidents}
    chosen = st.selectbox(
        "Choose an incident to review", list(by_key), key="incident",
        format_func=lambda k: f"{by_key[k].get('happened_at')}   {by_key[k].get('result')}   "
                              f"({percent(by_key[k].get('confidence'))})   {by_key[k].get('agent_id')}")
    incident = by_key[chosen]
    st.markdown(f"#### Incident {chosen}")
    st.write(sentence(incident))
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Result", incident.get("result", "-"))
    col2.metric("How sure it is", percent(incident.get("confidence")))
    col3.metric("File changes that second", incident.get("events_in_window", "-"))
    col4.metric("Checked by a person?", REVIEW_TEXT.get(incident.get("review"), "Not reviewed"))

    files = int(incident.get("files_quarantined") or 0)
    if files:
        st.info(f"**Why were {files} file(s) moved to quarantine?** {QUARANTINE_SHORT}")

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
        st.markdown("**The 11 measurements behind the decision** (the numbers the model looked at)")
        st.dataframe(pd.DataFrame([{"Measurement": FEATURE_TEXT.get(k, k), "Value": round(float(v), 4)}
                                   for k, v in features.items()]), hide_index=True)


def show_reports(incidents):
    st.subheader("Reports")
    st.write("Choose what you want in the report, then download it. The report contains only what this page "
             "already shows (file names, never file contents).")
    if not incidents:
        st.info("There are no incidents to put in a report yet.")
        return
    file_type = st.radio("1. File type", ["PDF", "CSV"], key="report_format", horizontal=True,
                         help="PDF is easy to read and print. CSV is a table that opens in Excel.")
    kind = st.selectbox("2. What kind of report?", list(REPORT_KINDS), key="report_kind")
    preset, description = REPORT_KINDS[kind]
    st.caption(description)
    if preset is None:
        parts = {"summary": st.checkbox("Summary numbers", value=True, key="part_summary"),
                 "list": st.checkbox("List of incidents", value=True, key="part_list"),
                 "why": st.checkbox("Why each incident was flagged", key="part_why"),
                 "actions": st.checkbox("What the system did (file names)", key="part_actions"),
                 "measure": st.checkbox("The 11 measurements", key="part_measure")}
    else:
        parts = preset
    col1, col2 = st.columns(2)
    scope = col1.selectbox("3. Which incidents?", list(REPORT_SCOPES), key="report_scope")
    count = col2.selectbox("4. How many?", list(REPORT_COUNTS), key="report_count")
    selected = pick_incidents(incidents, scope, count)
    st.caption(f"This report will contain {len(selected)} incident(s).")
    if file_type == "CSV" and preset is None:
        st.caption("A CSV file is one table, so only 'Why each incident was flagged' and 'The 11 measurements' "
                   "change it; the other parts are ignored.")

    stamp = datetime.now().strftime("%Y%m%d_%H%M")
    if file_type == "PDF":
        try:
            data = pdf_bytes(selected, parts)
        except ImportError:
            st.warning("PDF reports are not available on this server (the 'reportlab' package is missing). "
                       "Please choose CSV instead.")
            return
        st.download_button("⬇ Download PDF report", data=data, file_name=f"incident_report_{stamp}.pdf",
                           mime="application/pdf", key="download_report")
    else:
        st.download_button("⬇ Download CSV report", data=csv_bytes(selected, parts),
                           file_name=f"incident_report_{stamp}.csv", mime="text/csv", key="download_report")


def show_help():
    st.subheader("Help and glossary")
    st.markdown(
        "**How the system works, in five steps**\n\n"
        "1. The **agent** runs on the protected computer. Every second it looks at what happened to the files in "
        "the protected folder.\n"
        "2. A machine learning model decides if that second looks like normal use or like ransomware.\n"
        "3. If it looks strongly like ransomware (a **Threat**), the agent stops the program that it started and "
        "moves the affected files to **quarantine**.\n"
        "4. The agent saves the incident and sends a summary here (file names and numbers only).\n"
        "5. This page shows that summary. It is **read-only**: protection is started and stopped on the protected "
        "computer, not here.")
    st.markdown("**What the words mean** (click a word)")
    for term, meaning in GLOSSARY:
        with st.expander(term):
            st.write(meaning)
    st.caption("This is a prototype. It was tested with a harmless simulator, not with real ransomware.")


# ------------------------------------------------------------------ the page
require_login()
st.title("🛡️ Ransomware Detection System: online dashboard")
st.caption("Read-only view. Detection, explanation and quarantine run on the protected computer (the agent), "
           "which sends its results here. Scores were measured on simulated activity, not on real ransomware.")

with st.sidebar:
    st.markdown("### 🛡️ Menu")
    section = st.radio("Go to", SECTIONS, key="section",
                       format_func=lambda s: f"{SECTION_ICONS[s]}  {s}")
    st.caption(SECTION_HINTS[section])
    st.divider()
    st.caption(f"The page updates itself every {REFRESH_SECONDS} seconds.")
    sign_out_button()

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
def live_panel(current_section):
    try:
        agents = read_rows(url, read_key, "agent_status", {"select": "*", "order": "last_seen.desc"})
        incidents = read_rows(url, read_key, "incidents",
                              {"select": "*", "order": "happened_at.desc", "limit": str(MAX_INCIDENTS)})
    except Problem as problem:
        st.error(str(problem))
        return
    now = pd.Timestamp.now(tz="UTC")
    ages = [seconds_since(agent.get("last_seen"), now) for agent in agents]

    if current_section == "Overview":
        show_overview(incidents, agents, ages)
    elif current_section == "Incidents":
        show_incidents(incidents)
    elif current_section == "Incident details":
        show_details(incidents)
    elif current_section == "Reports":
        show_reports(incidents)
    else:
        show_help()


live_panel(section)
