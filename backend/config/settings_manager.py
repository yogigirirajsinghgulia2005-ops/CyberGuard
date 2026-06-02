import os
import json
import logging

logger = logging.getLogger("CyberGuard.Settings")

CONFIG_DIR = os.path.dirname(__file__)
SETTINGS_FILE = os.path.join(CONFIG_DIR, 'settings.json')

DEFAULT_SETTINGS = {
    "protection_mode": "manual"
}

ALLOWED_MODES = ["manual", "auto", "smart"]

def init_settings():
    os.makedirs(CONFIG_DIR, exist_ok=True)
    if not os.path.exists(SETTINGS_FILE):
        with open(SETTINGS_FILE, 'w') as f:
            json.dump(DEFAULT_SETTINGS, f, indent=2)

def get_settings():
    init_settings()
    try:
        with open(SETTINGS_FILE, 'r') as f:
            data = json.load(f)
            if not isinstance(data, dict) or "protection_mode" not in data:
                return dict(DEFAULT_SETTINGS)
            return data
    except (json.JSONDecodeError, IOError):
        logger.warning("Settings file corrupted, returning defaults.")
        return dict(DEFAULT_SETTINGS)

def set_mode(mode):
    if mode not in ALLOWED_MODES:
        raise ValueError(f"Invalid mode. Allowed: {ALLOWED_MODES}")
    
    settings = get_settings()
    settings["protection_mode"] = mode
    
    try:
        with open(SETTINGS_FILE, 'w') as f:
            json.dump(settings, f, indent=2)
        logger.info(f"Mode saved: {mode}")
        return True
    except Exception as e:
        logger.error(f"Failed to save settings: {e}")
        return False
