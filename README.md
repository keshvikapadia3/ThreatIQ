# AegisSOC

## Run on Windows PowerShell
```powershell
py -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run app.py
```
Open http://localhost:8501

Demo credentials:
- Administrator: `admin` / `Admin@123`
- Analyst: `analyst` / `Analyst@123`

Admin sees all modules, including Asset Management, User Management and Settings. Analyst sees Dashboard, IOC Analyzer, Threat Intelligence Feed, Threat Hunting, Incident Management and Reports.

Optional external enrichment: copy `.env.example` to `.env` and add VirusTotal and/or AbuseIPDB API keys. CISA KEV feed and URLhaus URL lookup need internet access.

Note: rule-based scoring/explanation is not a generative AI model. Treat scores as triage signals, not definitive verdicts. Academic MVP, not production-ready.
