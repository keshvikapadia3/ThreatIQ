import streamlit as st
import sqlite3
import hashlib
import os
import re
import json
import requests
import base64
import pandas as pd

from datetime import datetime
from urllib.parse import urlparse
from dotenv import load_dotenv

load_dotenv()

DB = "data/threatiqdb.db"
os.makedirs("data", exist_ok=True)

st.set_page_config(
    page_title="ThreatIQ - Cyber Threat Intelligence Platform",
    page_icon="🛡️",
    layout="wide"
)


# ---------------- DATABASE ----------------

def conn():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def init():
    c = conn()

    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT
    );

    CREATE TABLE IF NOT EXISTS iocs(
        id INTEGER PRIMARY KEY,
        value TEXT,
        type TEXT,
        score INTEGER,
        severity TEXT,
        confidence INTEGER,
        verdict TEXT,
        sources TEXT,
        analysis TEXT,
        created TEXT
    );

    
    CREATE TABLE IF NOT EXISTS incidents(
        id INTEGER PRIMARY KEY,
        title TEXT,
        severity TEXT,
        status TEXT,
        ioc TEXT,
        owner TEXT,
        notes TEXT,
        created TEXT
    );
    """)

    users = c.execute("SELECT id FROM users").fetchone()

    if not users:
        c.execute(
            "INSERT INTO users(username,password,role) VALUES(?,?,?)",
            ("admin", hashlib.sha256(b"Admin@123").hexdigest(), "Administrator")
        )

        c.execute(
            "INSERT INTO users(username,password,role) VALUES(?,?,?)",
            ("analyst", hashlib.sha256(b"Analyst@123").hexdigest(), "Analyst")
        )

    c.commit()
    c.close()


def query(sql, args=()):
    c = conn()
    result = [dict(x) for x in c.execute(sql, args).fetchall()]
    c.close()
    return result


# ---------------- IOC VALIDATION ----------------

def valid(v):
    v = v.strip()

    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", v):
        try:
            if all(0 <= int(x) <= 255 for x in v.split(".")):
                return "IPv4"
        except ValueError:
            return None

    if re.fullmatch(r"(?i)[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}", v):
        return "File Hash"

    if v.lower().startswith(("http://", "https://")):
        return "URL" if urlparse(v).hostname else None

    if re.fullmatch(
        r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
        v
    ):
        return "Domain"

    return None


# ---------------- API REQUEST ----------------

def get(url, headers=None, params=None):
    try:
        r = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=10
        )

        if r.ok:
            return r.json()

        return {"error": f"HTTP {r.status_code}"}

    except Exception as e:
        return {"error": str(e)}


# ---------------- IOC ANALYSIS ----------------

def analyze(v):

    typ = valid(v)

    if not typ:
        return None, "Enter a valid IPv4, domain, URL or MD5/SHA1/SHA256 hash."

    sources = {}

    vt_key = os.getenv("VT_API_KEY", "").strip()

    if vt_key:

        if typ == "IPv4":
            endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{v}"

        elif typ == "Domain":
            endpoint = f"https://www.virustotal.com/api/v3/domains/{v}"

        elif typ == "File Hash":
            endpoint = f"https://www.virustotal.com/api/v3/files/{v}"

        else:
            uid = base64.urlsafe_b64encode(v.encode()).decode().rstrip("=")
            endpoint = f"https://www.virustotal.com/api/v3/urls/{uid}"

        d = get(endpoint, {"x-apikey": vt_key})

        stats = (
            d.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )

        if "data" in d:
            sources["VirusTotal"] = {
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0)
            }
        else:
            sources["VirusTotal"] = {
                "status": d.get("error", "No result")
            }

    # AbuseIPDB

    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()

    if typ == "IPv4" and abuse_key:

        d = get(
            "https://api.abuseipdb.com/api/v2/check",
            {
                "Key": abuse_key,
                "Accept": "application/json"
            },
            {
                "ipAddress": v,
                "maxAgeInDays": 90
            }
        )

        abuse_data = d.get("data", {})

        if abuse_data:
            sources["AbuseIPDB"] = {
                "abuseConfidenceScore": abuse_data.get(
                    "abuseConfidenceScore", 0
                ),
                "totalReports": abuse_data.get("totalReports", 0)
            }

    # URLhaus

    if typ == "URL":

        try:
            d = requests.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={"url": v},
                timeout=10
            ).json()

            sources["URLhaus"] = {
                "query_status": d.get("query_status"),
                "threat": d.get("threat")
            }

        except Exception as e:
            sources["URLhaus"] = {
                "status": str(e)
            }

    # Risk score calculation

    score = 5
    evidence = []

    vt = sources.get("VirusTotal", {})

    malicious = int(vt.get("malicious", 0))
    suspicious = int(vt.get("suspicious", 0))

    score = max(
        score,
        min(100, malicious * 12 + suspicious * 5)
    )

    if malicious:
        evidence.append(
            f"VirusTotal malicious detections: {malicious}"
        )

    if suspicious:
        evidence.append(
            f"VirusTotal suspicious detections: {suspicious}"
        )

    abuse = sources.get("AbuseIPDB", {})

    abuse_score = int(
        abuse.get("abuseConfidenceScore", 0)
    )

    score = max(score, abuse_score)

    if abuse_score:
        evidence.append(
            f"AbuseIPDB confidence: {abuse_score}%"
        )

    urlhaus = sources.get("URLhaus", {})

    if urlhaus.get("query_status") == "ok":
        score = max(score, 95)
        evidence.append(
            "URLhaus returned a matching record"
        )

    score = min(score, 100)

    if score >= 85:
        severity = "Critical"
    elif score >= 65:
        severity = "High"
    elif score >= 35:
        severity = "Medium"
    else:
        severity = "Low"

    confidence = 85 if evidence else 35

    if not evidence:
        evidence.append(
            "No external malicious evidence returned; "
            "this is a baseline heuristic result."
        )

    if score >= 65:
        verdict = "Malicious"
    elif score >= 35:
        verdict = "Suspicious"
    else:
        verdict = "No strong malicious evidence"

    explanation = (
        f"{v} is assessed as {severity} risk ({score}/100). "
        + "; ".join(evidence)
        + "."
    )

    # Save result

    c = conn()

    c.execute(
        """
        INSERT INTO iocs(
            value,type,score,severity,confidence,
            verdict,sources,analysis,created
        )
        VALUES(?,?,?,?,?,?,?,?,?)
        """,
        (
            v,
            typ,
            score,
            severity,
            confidence,
            verdict,
            json.dumps(sources),
            explanation,
            datetime.now().isoformat(timespec="seconds")
        )
    )

    c.commit()
    c.close()

    return {
        "value": v,
        "type": typ,
        "score": score,
        "severity": severity,
        "confidence": confidence,
        "verdict": verdict,
        "sources": sources,
        "analysis": explanation
    }, None


# ---------------- INITIALIZE APP ----------------

init()

if "user" not in st.session_state:
    st.session_state["user"] = None


# ---------------- LOGIN ----------------

if not st.session_state["user"]:

    st.title("🛡️ ThreatIQ")
    st.caption(
        "AI-Powered Cyber Threat Intelligence & Threat Hunting Platform"
    )

    with st.form("login"):

        username = st.text_input("Username")
        password = st.text_input("Password", type="password")

        login_button = st.form_submit_button("Sign in")

    if login_button:

        password_hash = hashlib.sha256(
            password.encode()
        ).hexdigest()

        found = query(
            """
            SELECT username,role
            FROM users
            WHERE username=? AND password=?
            """,
            (username, password_hash)
        )

        if found:
            st.session_state["user"] = found[0]
            st.rerun()

        else:
            st.error("Incorrect username or password.")

    st.stop()


# ---------------- USER ROLE ----------------

user = st.session_state["user"]

admin = user["role"] == "Administrator"


# ---------------- SIDEBAR ----------------

with st.sidebar:

    st.title("🛡️ ThreatIQ")

    st.write(
        f"{user['username']} · {user['role']}"
    )

    pages = [
        "Dashboard",
        "IOC Analyzer",
        "Threat Hunting",
        "Incident Management",
        "Reports"
    ]

    if admin:
        pages += [
        
            "User Management",
            "Settings"
        ]

    page = st.radio(
        "Navigation",
        pages
    )

    if st.button("Log out"):

        st.session_state["user"] = None
        st.session_state.pop("result", None)

        st.rerun()


# ---------------- MAIN TITLE ----------------

st.title("🛡️ ThreatIQ")

st.caption(
    "Cyber threat intelligence · IOC investigation · Incident response"
)


# ---------------- DASHBOARD ----------------

if page == "Dashboard":

    iocs = query(
        "SELECT * FROM iocs ORDER BY id DESC"
    )

    incidents = query(
        "SELECT * FROM incidents"
    )

    if admin:

        assets = query(
            "SELECT * FROM assets"
        )

        users = query(
            "SELECT * FROM users"
        )

        a, b, c, d = st.columns(4)

        a.metric("IOCs Analyzed", len(iocs))

        b.metric(
            "High / Critical",
            sum(
                x["severity"] in ["High", "Critical"]
                for x in iocs
            )
        )

        c.metric("Total Assets", len(assets))

        d.metric(
            "Registered Users",
            len(users)
        )

        st.subheader("Administrator Overview")

        st.write(
            "Manage security operations, users, assets, "
            "incidents and threat investigations."
        )

    else:

        a, b, c = st.columns(3)

        a.metric(
            "IOCs Analyzed",
            len(iocs)
        )

        b.metric(
            "High / Critical Threats",
            sum(
                x["severity"] in ["High", "Critical"]
                for x in iocs
            )
        )

        c.metric(
            "Open Incidents",
            sum(
                x["status"] != "Closed"
                for x in incidents
            )
        )

        st.subheader("Security Analyst Workspace")

        st.write(
            "Analyze indicators, investigate threats, "
            "hunt suspicious activity and manage incidents."
        )

    st.subheader("Recent IOC Activity")

    if iocs:

        st.dataframe(
            [
                {
                    k: x[k]
                    for k in [
                        "created",
                        "value",
                        "type",
                        "score",
                        "severity",
                        "verdict"
                    ]
                }
                for x in iocs[:10]
            ],
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info(
            "Analyze an IOC to populate the dashboard."
        )


# ---------------- IOC ANALYZER ----------------

elif page == "IOC Analyzer":

    st.subheader(
        "Analyze an Indicator of Compromise"
    )

    with st.form("ioc"):

        value = st.text_input(
            "IP address, domain, URL or file hash"
        )

        analyze_button = st.form_submit_button(
            "Analyze IOC",
            type="primary"
        )

    if analyze_button:

        result, error = analyze(value)

        if error:
            st.error(error)

        else:
            st.session_state["result"] = result

    if "result" in st.session_state:

        result = st.session_state["result"]

        a, b, c = st.columns(3)

        a.metric(
            "Risk Score",
            f"{result['score']}/100"
        )

        b.metric(
            "Severity",
            result["severity"]
        )

        c.metric(
            "Confidence",
            f"{result['confidence']}%"
        )

        st.write(
            "**IOC:**",
            result["value"],
            "· **Type:**",
            result["type"],
            "· **Verdict:**",
            result["verdict"]
        )

        st.progress(
            result["score"] / 100
        )

        st.subheader(
            "Threat Analyst Explanation"
        )

        st.write(
            result["analysis"]
        )

        st.subheader(
            "Enrichment Evidence"
        )

        st.json(
            result["sources"]
            or {
                "Info": "No provider keys configured; baseline result only"
            }
        )

        st.warning(
            "Validate evidence before blocking. "
            "A low score does not prove an indicator is safe."
        )



# ---------------- THREAT HUNTING ----------------

elif page == "Threat Hunting":

    st.subheader(
        "Threat Hunting Workspace"
    )

    data = query(
        "SELECT * FROM iocs ORDER BY id DESC"
    )

    search = st.text_input(
        "Search IOC or type"
    )

    severity = st.selectbox(
        "Filter by Severity",
        ["All", "Critical", "High", "Medium", "Low"]
    )

    data = [
        x for x in data
        if search.lower() in (
            x["value"] + " " + x["type"]
        ).lower()
        and (
            severity == "All"
            or x["severity"] == severity
        )
    ]

    st.write(
        f"{len(data)} matching records"
    )

    st.dataframe(
        [
            {
                k: x[k]
                for k in [
                    "id",
                    "created",
                    "value",
                    "type",
                    "score",
                    "severity",
                    "confidence",
                    "verdict"
                ]
            }
            for x in data
        ],
        use_container_width=True,
        hide_index=True
    )

    if data:

        selected_id = st.selectbox(
            "Inspect Record",
            [x["id"] for x in data]
        )

        selected = next(
            x for x in data
            if x["id"] == selected_id
        )

        st.subheader("Analysis")
        st.write(selected["analysis"])

        st.subheader("Source Details")
        st.json(
            json.loads(selected["sources"])
        )


# ---------------- INCIDENT MANAGEMENT ----------------

elif page == "Incident Management":

    st.subheader(
        "Incident Case Management"
    )

    with st.form("incident"):

        title = st.text_input(
            "Incident Title"
        )

        severity = st.selectbox(
            "Severity",
            ["Critical", "High", "Medium", "Low"]
        )

        ioc = st.text_input(
            "Related IOC"
        )

        owner = st.text_input(
            "Assigned Analyst"
        )

        notes = st.text_area(
            "Investigation Notes"
        )

        create_button = st.form_submit_button(
            "Create Incident"
        )

    if create_button and title.strip():

        c = conn()

        c.execute(
            """
            INSERT INTO incidents(
                title,severity,status,ioc,owner,notes,created
            )
            VALUES(?,?,?,?,?,?,?)
            """,
            (
                title,
                severity,
                "Open",
                ioc,
                owner,
                notes,
                datetime.now().isoformat(timespec="seconds")
            )
        )

        c.commit()
        c.close()

        st.success("Incident created.")
        st.rerun()

    incidents = query(
        "SELECT * FROM incidents ORDER BY id DESC"
    )

    st.subheader("All Incidents")

    if incidents:

        st.dataframe(
            incidents,
            use_container_width=True,
            hide_index=True
        )

        incident_id = st.selectbox(
            "Select Incident ID",
            [x["id"] for x in incidents]
        )

        status = st.selectbox(
            "Update Incident Status",
            ["Open", "In Progress", "Contained", "Closed"]
        )

        if st.button("Save Status"):

            c = conn()

            c.execute(
                "UPDATE incidents SET status=? WHERE id=?",
                (status, incident_id)
            )

            c.commit()
            c.close()

            st.success("Incident status updated.")
            st.rerun()

    else:

        st.info("No incidents available.")


# ---------------- REPORTS ----------------

elif page == "Reports":

    st.subheader(
        "IOC Investigation Reports"
    )

    data = query(
        "SELECT * FROM iocs ORDER BY id DESC"
    )

    if data:

        df = pd.DataFrame(data)

        st.dataframe(
            df,
            use_container_width=True,
            hide_index=True
        )

        st.download_button(
            "Download IOC CSV",
            df.to_csv(index=False),
            "ThreatIQ_iocs.csv",
            "text/csv"
        )

    else:

        st.info(
            "No IOC records available."
        )



# ---------------- USER MANAGEMENT ----------------

elif page == "User Management" and admin:

    st.subheader(
        "User and Role Management"
    )

    with st.form("newuser"):

        username = st.text_input(
            "Username"
        )

        password = st.text_input(
            "Temporary Password",
            type="password"
        )

        role = st.selectbox(
            "Role",
            ["Analyst", "Administrator"]
        )

        create_button = st.form_submit_button(
            "Create Account"
        )

    if create_button:

        if len(password) < 8 or not username.strip():

            st.error(
                "Enter a username and password with at least 8 characters."
            )

        else:

            try:

                c = conn()

                c.execute(
                    """
                    INSERT INTO users(username,password,role)
                    VALUES(?,?,?)
                    """,
                    (
                        username,
                        hashlib.sha256(password.encode()).hexdigest(),
                        role
                    )
                )

                c.commit()
                c.close()

                st.success("Account created.")
                st.rerun()

            except sqlite3.IntegrityError:

                st.error(
                    "Username already exists."
                )

    st.subheader("Registered Users")

    st.dataframe(
        query(
            "SELECT id,username,role FROM users"
        ),
        use_container_width=True,
        hide_index=True
    )


# ---------------- SETTINGS ----------------

elif page == "Settings" and admin:

    st.subheader(
        "Platform Configuration"
    )

    st.code(
        "VT_API_KEY=your_virustotal_api_key\n"
        "ABUSEIPDB_API_KEY=your_abuseipdb_api_key"
    )

    st.write(
        "VirusTotal:",
        "Configured" if os.getenv("VT_API_KEY") else "Not configured"
    )

    st.write(
        "AbuseIPDB:",
        "Configured" if os.getenv("ABUSEIPDB_API_KEY") else "Not configured"
    )

    st.warning(
        "Academic MVP. Not production-hardened. "
        "Protect API keys and investigate only authorized indicators."
    )
