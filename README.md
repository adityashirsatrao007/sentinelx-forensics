# SentinelX Forensics

**AI-Powered Email Threat Detection, Geolocation & Forensic Intelligence Platform**

Built for **Smart India Hackathon (SIH) 2026** — Problem Statement: AI/ML based Email Security & Forensics.

---

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                       Frontend (React/Next.js)                   │
│   Dashboard  │  Upload  │  Map View  │  Reports  │  Campaigns   │
└──────────┬───────────────────────────────────────────────────────┘
           │  REST API (JSON)
           ▼
┌──────────────────────────────────────────────────────────────────┐
│                    SentinelX API (FastAPI)                        │
│  /analyze  │  /reports  │  /dashboard  │  /auth                  │
└──────┬────────────┬──────────────────────────────────────────────┘
       │            │
       ▼            ▼
┌────────────┐  ┌──────────────────────────────────────────────────┐
│ PostgreSQL │  │            Analysis Pipeline                      │
│  Database  │  │                                                    │
│            │  │  ┌─────────┐  ┌─────────┐  ┌─────────────────┐  │
│ analyses   │  │  │ Parser  │→ │  Auth   │→ │  NLP Classifier │  │
│ campaigns  │  │  └─────────┘  │ (SPF/   │  │  (DistilBERT)   │  │
│ iocs       │  │               │ DKIM/   │  └─────────────────┘  │
└────────────┘  │               │ DMARC)  │  ┌─────────────────┐  │
                │               └─────────┘  │  Relay Tracer   │  │
┌────────────┐  │  ┌─────────┐  ┌─────────┐  └─────────────────┘  │
│   Redis    │  │  │  Graph  │← │ Scoring │← ┌─────────────────┐  │
│  (Broker)  │  │  │Correlat.│  │ Engine  │  │  GeoIP + WHOIS  │  │
└──────┬─────┘  │  └─────────┘  └─────────┘  └─────────────────┘  │
       │        └──────────────────────────────────────────────────┘
       ▼
┌──────────────────┐
│  Celery Workers   │
│  (Async Batch)    │
└──────────────────┘
```

## Tech Stack

| Layer        | Technology                                      |
|-------------|------------------------------------------------|
| **Backend**  | Python 3.11, FastAPI, SQLAlchemy, Celery       |
| **Database** | PostgreSQL 16, Redis 7                         |
| **ML/NLP**   | DistilBERT, Transformers, PyTorch, scikit-learn |
| **Forensics**| GeoIP2, python-whois, dnspython, httpx         |
| **Reports**  | Jinja2, WeasyPrint (PDF generation)            |
| **Auth**     | python-jose (JWT), passlib (bcrypt)            |
| **DevOps**   | Docker, Docker Compose, multi-stage builds     |

## Project Structure

```
sentinelx-forensics/
├── backend/
│   ├── app/
│   │   ├── api/v1/
│   │   │   ├── router.py          # Aggregated API router
│   │   │   ├── analyze.py         # Email analysis endpoints
│   │   │   ├── reports.py         # PDF report generation
│   │   │   └── dashboard.py       # Dashboard statistics
│   │   ├── core/
│   │   │   ├── config.py          # Pydantic settings
│   │   │   ├── database.py        # SQLAlchemy engine & session
│   │   │   └── celery_app.py      # Celery configuration
│   │   ├── models/
│   │   │   ├── analysis.py        # ORM models
│   │   │   └── schemas.py         # Pydantic schemas
│   │   ├── services/
│   │   │   ├── analysis_service.py # Full pipeline orchestrator
│   │   │   └── report_service.py   # PDF report renderer
│   │   ├── tasks.py               # Celery async tasks
│   │   ├── utils/helpers.py        # Utility functions
│   │   └── main.py                 # FastAPI entry point
│   ├── Dockerfile                  # Multi-stage production build
│   ├── requirements.txt            # Python dependencies
│   └── .env.example                # Environment template
├── docker-compose.yml              # Full stack orchestration
└── README.md
```

## Setup — Local Development

### Prerequisites

- Python 3.11+
- PostgreSQL 16
- Redis 7

### Quick Start

```bash
# 1. Clone and enter project
git clone https://github.com/adityashirsatrao007/sentinelx-forensics.git
cd sentinelx-forensics

# 2. Create virtual environment
python -m venv .venv
source .venv/bin/activate

# 3. Install dependencies
pip install -r backend/requirements.txt

# 4. Configure environment
cp backend/.env.example backend/.env
# Edit backend/.env with your database credentials

# 5. Create database
createdb sentinelx  # or: psql -U postgres -c "CREATE DATABASE sentinelx;"

# 6. Start the server
cd backend
uvicorn app.main:app --reload --port 8000
```

API is now live at `http://localhost:8000` with interactive docs at `/docs`.

## Docker Deployment

```bash
# Start everything (API + DB + Redis + Celery Worker)
docker compose up --build -d

# With frontend (requires frontend/ directory)
docker compose --profile full up --build -d

# View logs
docker compose logs -f api

# Run database migrations (after adding Alembic)
docker compose exec api alembic upgrade head
```

## API Documentation

Once running, visit:

- **Swagger UI**: `http://localhost:8000/docs`
- **ReDoc**: `http://localhost:8000/redoc`
- **OpenAPI spec**: `http://localhost:8000/openapi.json`

### Key Endpoints

| Method   | Path                       | Description                     |
|----------|---------------------------|---------------------------------|
| `POST`   | `/api/v1/analyze`          | Analyse a single .eml file      |
| `POST`   | `/api/v1/analyze/batch`    | Queue multiple .eml files       |
| `GET`    | `/api/v1/analyze/{id}`     | Get analysis result             |
| `GET`    | `/api/v1/reports/{id}`     | Get report metadata             |
| `POST`   | `/api/v1/reports/generate` | Generate PDF forensic report    |
| `GET`    | `/api/v1/reports/{id}/download` | Download PDF report       |
| `GET`    | `/api/v1/dashboard/stats`  | Aggregated statistics           |
| `GET`    | `/api/v1/dashboard/recent` | Recent analyses (paginated)     |
| `GET`    | `/api/v1/dashboard/map-data` | Geolocation data for map      |
| `GET`    | `/health`                  | Health check                    |

## Analysis Pipeline

Every uploaded email flows through a 7-stage pipeline:

1. **Parse** — Extract headers, body, attachments from RFC-822 format
2. **Authenticate** — Check SPF, DKIM, DMARC authentication results
3. **NLP** — DistilBERT classifier scores phishing probability
4. **Relay Trace** — Extract originating IP from Received header chain
5. **Geolocate** — MaxMind GeoIP2 lookup for IP → country/city/coords
6. **Domain Intel** — WHOIS lookup for domain age, registrar, reputation
7. **Score & Correlate** — Weighted risk score, MITRE ATT&CK mapping, IoC extraction

If any module fails, the pipeline continues with degraded scores.

## Environment Variables

| Variable              | Default                                      | Description                    |
|----------------------|----------------------------------------------|--------------------------------|
| `DATABASE_URL`       | `postgresql://sentinelx:sentinelx@localhost:5432/sentinelx` | PostgreSQL connection string |
| `REDIS_URL`          | `redis://localhost:6379/0`                    | Redis broker URL               |
| `OFFLINE_MODE`       | `False`                                      | Skip external API calls        |
| `MODEL_PATH`         | `./models/distilbert-phishing`               | ML model directory             |
| `SECRET_KEY`         | `sentinelx-dev-secret-...`                   | JWT signing key (CHANGE!)      |
| `CORS_ORIGINS`       | `["http://localhost:3000"]`                  | Allowed frontend origins       |

## License

MIT License — see [LICENSE](LICENSE) for details.

---

<p align="center">
  <strong>SIH 2026</strong> &nbsp;|&nbsp; Team SentinelX &nbsp;|&nbsp; Problem: AI/ML Email Security & Forensics
</p>
