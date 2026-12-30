# PhishGuard — Phishing URL Detection Platform

A full-stack phishing URL assessment platform combining machine learning and heuristic analysis to help users investigate suspicious links.

<p align="center">
  <a href="https://phishing-url-detector-l6tu.onrender.com"><strong>🌐 Live Application</strong></a>
  &nbsp;·&nbsp;
  <a href="https://phishguard-api-qxf5.onrender.com/docs"><strong>📘 API Documentation</strong></a>
  &nbsp;·&nbsp;
  <a href="https://phishguard-api-qxf5.onrender.com/api/health"><strong>🩺 API Health</strong></a>
  &nbsp;·&nbsp;
  <a href="https://github.com/Frostheim29/phishguard"><strong>💻 GitHub Repository</strong></a>
</p>

---

## Overview

Phishing websites use deceptive links to trick people into revealing credentials, financial information, and other sensitive data. PhishGuard analyzes URL characteristics and machine-learning signals, then presents an explainable assessment through a security-focused dashboard.

The platform supports individual and batch URL scans, account authentication, user-specific scan history, and analytics. It is a defensive analysis aid—not a guarantee that a website is safe or malicious.

## Features

### URL scanning and explainable assessments
- Analyze individual URLs and receive a risk score, risk level, and verdict.
- Display model and heuristic scores when applicable.
- Review positive indicators, caution indicators, strong malicious signals, and URL structure details.
- Apply a trusted-domain safeguard to limit score inflation from the model alone.

### Machine learning and heuristic analysis
- Uses the project's trained scikit-learn model and vectorizer.
- Combines model-based scoring with structural URL heuristics.
- Examines signals such as HTTPS usage, IP-based hosts, suspicious keywords and TLDs, punycode, and URL structure.
- Supports heuristic-only fallback when the ML model is unavailable.

### Reserved-domain handling
- Identifies reserved or special-use names such as `.invalid`, `.test`, `.example`, `localhost`, and subdomains of `.localhost`.
- Returns a distinct **Unverifiable** classification instead of treating these names as ordinary public websites.
- Does not apply ML or heuristic risk scoring to these reserved-domain results.
- Uses local URL analysis; reserved-domain detection does not require DNS lookups.

### Batch scanner
- Scan up to **25 unique URLs** in one batch.
- Paste URLs or import a `.txt` or `.csv` file.
- Review successful and failed assessments independently.
- Search and filter batch results, then export them to CSV.

### Authentication and personal scan history
- Create an account and sign in with email and password.
- Sign in with Google.
- Request a password reset and update a password.
- Store scan history in Supabase, scoped to the authenticated user.
- Public scans can be performed without signing in; personal history is available to authenticated users.

### Dashboard and analytics
- Review recent scan activity and assessment statistics.
- View safe, flagged, and unverifiable classifications separately.
- Exclude unverifiable results from safe/flagged rates and average risk score.
- Review risk-level distribution and assessment overview charts.

### REST API
- FastAPI backend with interactive Swagger documentation.
- Health endpoint reports API and model status.
- JSON request/response validation and rate limiting.

## Live Links

| Resource | Link |
|---|---|
| **Live application** | https://phishing-url-detector-l6tu.onrender.com |
| **GitHub repository** | https://github.com/Frostheim29/phishguard |
| **Backend API** | https://phishguard-api-qxf5.onrender.com |
| **Interactive API docs (Swagger)** | https://phishguard-api-qxf5.onrender.com/docs |
| **API health check** | https://phishguard-api-qxf5.onrender.com/api/health |

## Tech Stack

| Area | Technologies |
|---|---|
| Frontend | React, TypeScript, Vite |
| UI and icons | CSS, Lucide React |
| Charts | Recharts |
| Backend | Python, FastAPI, Uvicorn |
| Machine learning | scikit-learn, joblib |
| Data processing | NumPy, SciPy |
| Authentication and database | Supabase Auth, Supabase database |
| Testing | pytest, Node.js test runner |
| Deployment | Render |
| Version control | Git, GitHub |

## Architecture

```text
User
 |
 v
React + TypeScript Frontend
 |                     |
 | REST API            +---- Supabase Auth
 v                           |
FastAPI Backend              +---- User session
 |
 +---- Authentication / access-token verification
 |
 +---- URL Risk Engine
 |       |
 |       +---- Trained ML model and vectorizer
 |       +---- URL heuristics
 |       +---- Trusted-domain safeguard
 |       +---- Reserved-domain classification
 |
 +---- Supabase scan_history (user-scoped records)
 |
 v
Assessment JSON
 |
 v
Dashboard / Batch Results / History / Analytics
```

The frontend sends URL assessments to the FastAPI backend. Supabase Auth manages user sign-in; the backend verifies supplied access tokens before associating scans with a user. Scan-history records are stored in the Supabase `scan_history` table and retrieved for the authenticated user.

## Risk Assessment

For classifiable URLs, PhishGuard produces a score from 0 to 100.

| Risk score | Risk level |
|---:|---|
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

The standard scoring pipeline combines model and heuristic signals. If the model is unavailable, the backend can use heuristic-only analysis.

Reserved or special-use domains receive the separate **Unverifiable** classification. They are not assigned a meaningful risk score; their displayed score should not be interpreted as a safe result.

**Important:** A model score is not a calibrated probability that a URL is malicious. A low risk score does not guarantee safety, and a trusted-domain match does not guarantee that every page on that domain is legitimate.

## API Endpoints

Base URL: https://phishguard-api-qxf5.onrender.com

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/health` | Check API and model status |
| POST | `/api/scan` | Assess one URL |
| POST | `/api/scan/batch` | Assess a batch of up to 25 URLs |
| GET | `/api/history?limit=50` | Retrieve the authenticated user's recent scan history |

### Example scan request

```http
POST /api/scan
Content-Type: application/json
```

```json
{
  "url": "https://www.google.com"
}
```

The response includes fields such as `risk_score`, `risk_level`, `verdict`, `model_score`, `heuristic_score`, `analysis_mode`, security signals, URL analysis details, and scan timestamp. Exact scores depend on the URL and current model/rules.

Possible analysis modes include:
- `ml_and_heuristic`
- `heuristic_only`
- `unverifiable`

Open the [interactive Swagger documentation](https://phishguard-api-qxf5.onrender.com/docs) for the complete schemas and try the endpoints.

## Run Locally

### Prerequisites
- Python 3.12
- Node.js and npm
- Git
- A Supabase project configured for the app's authentication and scan-history table

### 1. Clone the repository

```bash
git clone https://github.com/Frostheim29/phishguard.git
cd phishguard
```

### 2. Configure environment variables

Create `frontend/.env` with the following values from your Supabase project:

```dotenv
VITE_API_BASE_URL=http://127.0.0.1:8000
VITE_SUPABASE_URL=your_supabase_project_url
VITE_SUPABASE_PUBLISHABLE_KEY=your_supabase_publishable_key
```

Configure the backend environment with:

```dotenv
SUPABASE_URL=your_supabase_project_url
SUPABASE_SECRET_KEY=your_supabase_secret_key
```

Keep secret keys private. Do not commit either environment file or expose the backend secret key in frontend code. The frontend publishable key is designed for browser use; database access must still be protected by the project's authentication and database security policies.

### 3. Set up and run the backend

From the repository root, in PowerShell:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cd ..
python -m uvicorn app.main:app --app-dir backend --reload --port 8000
```

Backend local URLs:
- Health: http://127.0.0.1:8000/api/health
- API docs: http://127.0.0.1:8000/docs

### 4. Set up and run the frontend

Open a second terminal from the repository root:

```powershell
cd frontend
npm install
npm run dev
```

Open the local URL shown by Vite, usually http://localhost:5173.

The backend CORS configuration supports the local frontend and deployed frontend by default. To configure additional browser origins, set `PHISHGUARD_ALLOWED_ORIGINS` to a comma-separated list of origins.

## Tests and Build

From the repository root, with the backend virtual environment set up:

```powershell
python -m pytest backend\tests -q -p no:cacheprovider --basetemp=".pytest-temp"
```

Frontend tests and production build:

```powershell
cd frontend
npm test
npm run build
```

## Deployment

The frontend and backend are deployed as separate Render services from the `main` branch.

### Frontend — Render Static Site
- Root directory: `frontend`
- Build command: `npm install && npm run build`
- Publish directory: `dist`
- Configure `VITE_API_BASE_URL`, `VITE_SUPABASE_URL`, and `VITE_SUPABASE_PUBLISHABLE_KEY` in the service environment.

### Backend — Render Web Service
- Build command: `pip install -r backend/requirements.txt`
- Start command:

```bash
uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port $PORT
```

- Health check path: `/api/health`
- Configure `SUPABASE_URL` and `SUPABASE_SECRET_KEY` as backend environment variables.
- Configure `PHISHGUARD_ALLOWED_ORIGINS` if additional frontend origins are required.

## Limitations and Responsible Use

- URL classification can produce false positives and false negatives.
- A trusted-domain match is only one signal and does not guarantee that a URL or page is safe.
- Heuristic rules may not detect new or sophisticated phishing techniques.
- Model performance depends on the coverage and quality of its training data.
- PhishGuard analyzes URL characteristics; it does not guarantee the actual behavior of the destination website.
- Unverifiable means the domain is reserved or special-use and is not assessed as a public website; it does not mean safe or malicious.
- Avoid entering sensitive information on unfamiliar websites, even when a scanner reports a low risk score.

Use PhishGuard as an additional security aid alongside browser protections, reputable security tools, and careful link verification.

## Author

**Ananya Varshney**  
B.Tech — Computer Science & Engineering (AI/ML)  
GitHub: [Frostheim29](https://github.com/Frostheim29)

---

If you find this project useful, consider starring the repository.
