# OBLIVIONX-AI

Anomalous login detection demo on synthetic data. Faker-simulated logins with
attack scenarios are converted into geographic, temporal, device, session,
frequency, and failed-attempt features. Isolation Forest or One-Class SVM
scores each event, and a calibrated weighted risk score places it in Safe,
Suspicious, or High Risk bands. The branded dark Streamlit dashboard shows KPI
cards, charts, a geographic map, a high-risk table, and user analysis.

This is not a production identity system. There is no real login source or
identity provider. MFA, IP blocking, and Slack actions are simulated
recommendations only and change nothing. Metrics are measured on synthetic
labels and do not prove real-world detection performance.

## Risk score

Risk Score = 0.4 x calibrated model anomaly component
           + 0.3 x geographic anomaly
           + 0.2 x device novelty
           + 0.1 x brute-force score

The model component uses fixed calibration learned at training time, so one
event scored alone does not normalize to zero. Bands: Safe below 0.4,
Suspicious from 0.4 to below 0.7, High Risk at 0.7 and above.

## Static demo

docs/index.html recreates the Intellihack reference and demo-video Streamlit dashboard UI on synthetic
sample login events: Admin Login and Secure Access gates, teal shield OBLIVIONX
sidebar branding, Data Source drag-and-drop Upload login CSV with Browse files
and Use uploaded data toggle, Date Range start and end inputs, red Risk Levels
pills, Login Security Dashboard heading, KPI cards with percentages, and the
original chart, map, table, user analysis, and feature importance sections
in their original order. The geographic map restores the original Folium
behavior with Leaflet and Esri World Street Map tiles: precise city coordinates,
pan and zoom, vibrant green, amber, and red circle markers, popups and
tooltips, and bounds that fill the map column and update with the Date Range and Risk Levels
filters. Select User pans to that login and opens its popup. If the map
library or tiles cannot load, a labeled fallback sample map shows the same
locations. The graphs restore the original Plotly structure from the
reference dashboard: risk level pie with percent and label inside, risk
score histogram with readable bins overlaid by risk category, login activity
timeline hourly grouped bars with markers at nonzero hours and clean summary hover, Mobile, Tablet, Desktop, and Laptop device type pie, stacked risk level by
device type bars, Login Locations Map title and risk legend, per-user risk pie and risk score scatter, and feature
importance correlation bars with angled labels. Hover and legend toggling
work without trapping page scroll: Plotly scroll zoom is disabled and chart
ranges are locked. Every chart redraws with the Date Range, Risk
Levels, and Select User controls. A prominent Dynamic Clicked Title bar
updates explicitly when any Plotly point, bar, or slice, map marker,
high-risk table row, fallback chart shape, filter, or Select User choice
changes, showing the selected user, risk band, score, city, country, and
time; clicked chart titles also gain a Clicked suffix. Saturated vibrant
risk, device, feature, KPI, and accent colors keep the original dark
layout and section order. If the Plotly library cannot load,
labeled fallback sample charts show the same data. Streamlit cannot run
on GitHub Pages, so this page is not the Streamlit app: Login only opens the sample dashboard, no credentials are
checked or stored, and there is no real identity provider, live login
ingestion, or real MFA or IP blocking in it. Open the file locally in a
browser, or validate it with:

```bash
node tools/validate-demo.js
```

## Install

```bash
git clone https://github.com/princeshahgithub/OBLIVIONX-AI.git
cd OBLIVIONX-AI
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Command cheat sheet

```bash
python main.py --mode demo
python main.py --mode data-only --data-size 2000 --days 30 --attacks 50
python main.py --mode full --data-size 2000 --days 30 --attacks 50
python anomaly_detection_model.py
python alert_system.py
python test_and_demo.py
python -m pytest tests -q
```

Dashboard, with credentials you choose:

```bash
DASHBOARD_USERNAME=your-user DASHBOARD_PASSWORD=your-password streamlit run dashboard.py
DASHBOARD_USERNAME=your-user DASHBOARD_PASSWORD=your-password streamlit run app.py
```

There are no default dashboard credentials. Streamlit secrets
dashboard_username and dashboard_password also work. For a local synthetic
demo only, OBLIVIONX_DEMO_MODE=1 replaces the login form with an explicit
Enter demo button and a warning banner. Never enable demo mode on a public
deployment.

Alternate local surfaces:

```bash
python launch_dashboard.py
python simple_dashboard.py
python web_dashboard.py
python setup.py
```

setup.py only creates local folders and synthetic sample data. It does not
install packages.

## REST scoring API

The API requires a token. It binds to 127.0.0.1 by default.

```bash
OBLIVIONX_API_TOKEN=choose-a-long-token python rest_api.py
curl http://127.0.0.1:8000/health
curl -X POST http://127.0.0.1:8000/score \
  -H "Content-Type: application/json" \
  -H "X-API-Key: choose-a-long-token" \
  -d '{"user_id":"user_001","timestamp":"2026-01-01T03:00:00","ip_address":"203.0.113.10","country":"China","latitude":35.86,"longitude":104.19,"device_id":"new-device","device_type":"Mobile","browser":"Safari","os":"iOS","login_result":"failed","session_duration":0}'
```

Payloads may be one object or a list of at most 100 events. Required fields,
types, ranges, login_result values, and timestamps are validated. Invalid
payloads return JSON errors instead of stack traces.

## Model integrity

models/login_if.joblib is a joblib and pickle-family artifact. Load only model
files you trust. Loading verifies models/login_if.joblib.sha256 and refuses a
missing or mismatched sidecar unless allow_unverified=True is passed in code.
Retraining with python anomaly_detection_model.py writes a fresh model and
sidecar.

## Evaluation

Training entry points report a stratified synthetic holdout split before
fitting the final model on all supplied rows. Holdout accuracy and confusion
matrix describe synthetic-label generalization only.

## Alerts

Console alerts work locally. Email alerts are disabled by default and read
SMTP_SERVER, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, ALERT_FROM_EMAIL, and
ALERT_TO_EMAILS from the environment when enabled in AlertSystem config.
Slack, MFA, and IP blocking are not implemented; the code prints simulated
recommendations and returns False for those actions.

## Docker and deploy scripts

```bash
docker build -t oblivionx-ai .
docker run --rm -p 8501:8501 \
  -e DASHBOARD_USERNAME=your-user \
  -e DASHBOARD_PASSWORD=your-password \
  oblivionx-ai
```

Deploy scripts under scripts are examples and are not run by this project.
The GCP script deploys with --no-allow-unauthenticated. Any public deployment
still needs dashboard credentials or platform authentication, and demo mode
must stay off.

## Data files

login_data_with_predictions.csv and demo_results.csv are synthetic sample
outputs. Uploaded dashboard CSV files must contain the required login fields;
rows with missing required values are rejected.

## License

No license file is included. The previous MIT claim was removed because no LICENSE file existed; the repository owner can add a license explicitly.

Upload login CSV in the demo parses the file only in the browser, supports the reference login and feature columns, computes missing risk score and category with the demo weights, reports skipped invalid rows, caps uploads at 2 MB and 5000 rows, and includes a downloadable template plus reset to the sample dataset. No CSV is sent to a server or stored.
