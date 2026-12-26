import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
DB_PATH = os.environ.get("DIGIBOT_DB", str(DATA_DIR / "digi_bot.sqlite3"))
APP_BASE_URL = os.environ.get("APP_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
SESSION_TTL = 60 * 60 * 10
BACKUP_RECOVERY_DAYS = 30
CALL_RECORDING_RETENTION_DAYS = 7
MAX_UPLOAD_BYTES = 12 * 1024 * 1024
SECRET = os.environ.get("DIGIBOT_SECRET", "local-development-key-change-before-deploy")
PRODUCTION = os.environ.get("DIGIBOT_ENV", "development").lower() == "production"

