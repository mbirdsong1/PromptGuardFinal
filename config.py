"""Loads all secrets/settings from environment variables (never hardcoded)."""
import os
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))        # always the project's .env, whatever folder you run from

def _clean(value):
    return (value or "").strip().strip('"').strip("'")

def _enabled(value):
    return _clean(value).lower() in {"1", "true", "yes", "on"}

SECRET_KEY = _clean(os.environ.get("FLASK_SECRET_KEY"))
DEBUG = _enabled(os.environ.get("FLASK_DEBUG"))
try:
    PORT = int(_clean(os.environ.get("PORT")))
except ValueError:
    PORT = 5000
if not 1024 <= PORT <= 65535:          
    PORT = 5000
ADMIN_PASSWORD = _clean(os.environ.get("ADMIN_PASSWORD"))
PROMPTGUARD_API_KEY = _clean(os.environ.get("PROMPTGUARD_API_KEY"))
PROMPTGUARD_API_MAX_REQUESTS = 60
PROMPTGUARD_API_WINDOW_SECONDS = 60


COURSE_API_KEY = _clean(os.environ.get("COURSE_API_KEY"))
MOTHERSHIP_URL = _clean(os.environ.get("MOTHERSHIP_URL")).rstrip("/")
MOTHERSHIP_KEY_PATH = _clean(os.environ.get("MOTHERSHIP_KEY_PATH"))
OPENAI_BASE_URL = _clean(os.environ.get("OPENAI_BASE_URL")).rstrip("/")
OPENAI_MODEL = _clean(os.environ.get("OPENAI_MODEL"))
REDTEAM_MODEL = _clean(os.environ.get("REDTEAM_MODEL"))      # optional
MODEL_FALLBACKS = ("gpt-5.4-nano", "gpt-5.4-mini", "gpt-5-mini", "gpt-4o-mini")

# LM Studio: local OpenAI-compatible server, used as a backup (or on its own) when OpenAI is unavailable
AI_PROVIDER = _clean(os.environ.get("AI_PROVIDER", "auto")).lower()        
if AI_PROVIDER not in {"auto", "openai", "lmstudio"}:
    AI_PROVIDER = "auto"
LMSTUDIO_BASE_URL = _clean(os.environ.get("LMSTUDIO_BASE_URL")).rstrip("/")
LMSTUDIO_MODEL = _clean(os.environ.get("LMSTUDIO_MODEL"))                  #use whatever model LM Studio has loaded

# --- Other services ---
VIRUSTOTAL_API_KEY = _clean(os.environ.get("VIRUSTOTAL_API_KEY"))
SLACK_WEBHOOK_URL = _clean(os.environ.get("SLACK_WEBHOOK_URL"))
_db = _clean(os.environ.get("DATABASE_PATH"))
DATABASE_PATH = _db if os.path.isabs(_db) else os.path.join(BASE_DIR, _db)   # same file for the app and every script

MAX_PROMPT_CHARS = 4000

if not SECRET_KEY:
    raise RuntimeError("FLASK_SECRET_KEY is missing. Copy .env.example to .env and fill it in.")
