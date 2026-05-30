"""
Threat Hunter Configuration
============================
Central config for all system components.
"""
import os
from pathlib import Path

# ── Paths ──────────────────────────────────────────────
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
MODEL_DIR = BASE_DIR / "ml" / "models"

for d in [DATA_DIR, REPORTS_DIR, MODEL_DIR]:
    d.mkdir(parents=True, exist_ok=True)

# ── Database ───────────────────────────────────────────
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{BASE_DIR / 'threat_hunter.db'}")

# ── ML Settings ────────────────────────────────────────
ANOMALY_CONTAMINATION = 0.08        # expected % of anomalies in training data
ANOMALY_THRESHOLD = 0.05            # isolation forest decision threshold (more negative = more anomalous)
DETECTION_INTERVAL_SEC = 10         # how often the detector runs on new logs
FEATURE_COLUMNS = [
    "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload",
    "sinpkt", "dinpkt", "sjit", "djit",
    "ct_srv_src", "ct_dst_sport_ltm",
]

# ── LLM Configuration ─────────────────────────────────
# Options: "anthropic", "groq", "ollama", "mock"
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "mock")
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.1-70b-versatile")
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3")

# ── Threat Intel ───────────────────────────────────────
ALIENVAULT_OTX_KEY = os.getenv("OTX_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VT_API_KEY", "")

# ── API Server ─────────────────────────────────────────
API_HOST = "0.0.0.0"
API_PORT = 8000
