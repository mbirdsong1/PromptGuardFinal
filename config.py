"""Loads all secrets/settings from environment variables (never hardcoded)."""
import os
from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))        # always the project's .env, whatever folder you run from

def _clean(value):
    return (value or "").strip().strip('"').strip("'")

SECRET_KEY = _clean(os.environ.get("FLASK_SECRET_KEY"))
DEBUG = _clean(os.environ.get("FLASK_DEBUG", "0")) == "1"
try:
    PORT = int(_clean(os.environ.get("PORT", "6070")))
except ValueError:
    PORT = 5000
if not 1024 <= PORT <= 65535:          
    PORT = 5000
ADMIN_PASSWORD = _clean(os.environ.get("ADMIN_PASSWORD"))


COURSE_API_KEY = _clean(os.environ.get("COURSE_API_KEY"))
MOTHERSHIP_URL = _clean(os.environ.get("MOTHERSHIP_URL")).rstrip("/")
MOTHERSHIP_KEY_PATH = _clean(os.environ.get("MOTHERSHIP_KEY_PATH", "/get_chatgpt_key"))
OPENAI_BASE_URL = _clean(os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
OPENAI_MODEL = _clean(os.environ.get("OPENAI_MODEL", "gpt-5.4-nano"))
REDTEAM_MODEL = _clean(os.environ.get("REDTEAM_MODEL"))      # optional
MODEL_FALLBACKS = ("gpt-5.4-nano", "gpt-5.4-mini", "gpt-5-mini", "gpt-4o-mini")

# LM Studio: local OpenAI-compatible server, used as a backup (or on its own) when OpenAI is unavailable
AI_PROVIDER = _clean(os.environ.get("AI_PROVIDER", "auto")).lower()        
if AI_PROVIDER not in {"auto", "openai", "lmstudio"}:
    AI_PROVIDER = "auto"
LMSTUDIO_BASE_URL = _clean(os.environ.get("LMSTUDIO_BASE_URL", "http://localhost:1234/v1")).rstrip("/")
LMSTUDIO_MODEL = _clean(os.environ.get("LMSTUDIO_MODEL"))                  #use whatever model LM Studio has loaded

# --- Other services ---
VIRUSTOTAL_API_KEY = _clean(os.environ.get("VIRUSTOTAL_API_KEY"))
SLACK_WEBHOOK_URL = _clean(os.environ.get("SLACK_WEBHOOK_URL"))
_db = _clean(os.environ.get("DATABASE_PATH", "gateway.db"))
DATABASE_PATH = _db if os.path.isabs(_db) else os.path.join(BASE_DIR, _db)   # same file for the app and every script

MAX_PROMPT_CHARS = 4000

if not SECRET_KEY:
    raise RuntimeError("FLASK_SECRET_KEY is missing. Copy .env.example to .env and fill it in.")
