"""
Centralised configuration for DroidNet Sentinel.

All paths are resolved relative to the project root (the directory
that contains the droidnet/ package), so the toolkit works regardless
of the current working directory when main.py is launched.

Telegram credentials are read from environment variables so they never
need to be hard-coded. Set them once in ~/.bashrc or ~/.zshrc:
    export TELEGRAM_TOKEN="..."
    export TELEGRAM_CHAT_ID="..."
"""

from collections.abc import Mapping
import ipaddress
import json
import os
from pathlib import Path

# ── Project root & runtime data directories ───────────────────────
# config.py lives at  <root>/droidnet/config.py
# .parent       →     <root>/droidnet/
# .parent.parent →    <root>/
BASE_DIR = Path(__file__).resolve().parent.parent


def _is_source_checkout(root: Path) -> bool:
    """True when *root* looks like a local source checkout rather than site-packages."""
    return (
        (root / "pyproject.toml").is_file()
        or (root / "main.py").is_file()
        or (root / ".git").exists()
    )


def resolve_data_dirs(
    base_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Path]:
    """Resolve config, data, cache and log directories.

    Resolution order:
        1. ``DROIDNET_HOME`` environment variable (all dirs under that folder).
        2. Local source checkout when *base_dir* is a writable repo working tree
           (preserves the classic in-repo layout for ``python main.py``).
        3. Standard XDG Base Directory paths (``~/.config/droidnet``,
           ``~/.local/share/droidnet``, ``~/.cache/droidnet``,
           ``~/.local/state/droidnet/logs``) for ``pip install .`` / ``pipx``
           or read-only installations.
    """
    root = base_dir if base_dir is not None else BASE_DIR
    environ = os.environ if env is None else env

    home_override = (environ.get("DROIDNET_HOME") or "").strip()
    if home_override:
        home = Path(home_override).expanduser()
        return {
            "config_dir": home,
            "data_dir":   home,
            "cache_dir":  home,
            "log_dir":    home / "logs",
        }

    if _is_source_checkout(root) and os.access(root, os.W_OK):
        return {
            "config_dir": root,
            "data_dir":   root,
            "cache_dir":  root,
            "log_dir":    root / "logs",
        }

    def _xdg(var: str, fallback: Path) -> Path:
        raw = (environ.get(var) or "").strip()
        return Path(raw).expanduser() if raw else fallback

    user_home = Path.home()
    return {
        "config_dir": _xdg("XDG_CONFIG_HOME", user_home / ".config") / "droidnet",
        "data_dir":   _xdg("XDG_DATA_HOME",   user_home / ".local" / "share") / "droidnet",
        "cache_dir":  _xdg("XDG_CACHE_HOME",  user_home / ".cache") / "droidnet",
        "log_dir":    _xdg("XDG_STATE_HOME",  user_home / ".local" / "state") / "droidnet" / "logs",
    }


_DATA_DIRS    = resolve_data_dirs()
CONFIG_DIR    = _DATA_DIRS["config_dir"]
DATA_DIR      = _DATA_DIRS["data_dir"]
CACHE_DIR     = _DATA_DIRS["cache_dir"]
LOG_DIR       = _DATA_DIRS["log_dir"]

REPORTS_DIR   = DATA_DIR / "reports"
CONFIG_FILE   = CONFIG_DIR / "config.json"
DB_PATH       = DATA_DIR / "sentinel.db"
NVD_CACHE_DIR = CACHE_DIR / "nvd_cache"

# ── Daemon tuning ─────────────────────────────────────────────────
CHECK_INTERVAL = 300  # seconds between daemon scan cycles
RESCAN_HOURS   = 6    # hours before re-scanning the same network

# ── Telegram alerts ───────────────────────────────────────────────
# Resolved lazily from environment variables via get_telegram_token() and
# get_telegram_chat_id(). Module-level constants remain exposed so callers
# that bind or override them directly continue to work.
_TELEGRAM_TOKEN_PLACEHOLDER   = "TOKEN_DE_BOTFATHER"
_TELEGRAM_CHAT_ID_PLACEHOLDER = "ID_NUMERICO"

TELEGRAM_TOKEN   = os.environ.get("TELEGRAM_TOKEN",   _TELEGRAM_TOKEN_PLACEHOLDER)
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", _TELEGRAM_CHAT_ID_PLACEHOLDER)
_INITIAL_TELEGRAM_TOKEN   = TELEGRAM_TOKEN
_INITIAL_TELEGRAM_CHAT_ID = TELEGRAM_CHAT_ID

# ── Hunter sources when searchsploit is not installed ─────────────
# With a Vulners API key Hunter queries Vulners (its API refuses keyless
# clients). Without one it downloads the public Exploit-DB catalogue into
# EXPLOITDB_DIR on first use and searches it offline.
VULNERS_API_KEY = os.environ.get("VULNERS_API_KEY", "").strip()
_INITIAL_VULNERS_API_KEY = VULNERS_API_KEY
EXPLOITDB_DIR   = CACHE_DIR / "exploitdb_cache"


def get_telegram_token() -> str:
    """Resolve TELEGRAM_TOKEN lazily from the environment unless overridden on the module."""
    if TELEGRAM_TOKEN != _INITIAL_TELEGRAM_TOKEN:
        return TELEGRAM_TOKEN
    return os.environ.get("TELEGRAM_TOKEN", _TELEGRAM_TOKEN_PLACEHOLDER)


def get_telegram_chat_id() -> str:
    """Resolve TELEGRAM_CHAT_ID lazily from the environment unless overridden on the module."""
    if TELEGRAM_CHAT_ID != _INITIAL_TELEGRAM_CHAT_ID:
        return TELEGRAM_CHAT_ID
    return os.environ.get("TELEGRAM_CHAT_ID", _TELEGRAM_CHAT_ID_PLACEHOLDER)


def get_vulners_api_key() -> str:
    """Resolve VULNERS_API_KEY lazily from the environment unless overridden on the module."""
    if VULNERS_API_KEY != _INITIAL_VULNERS_API_KEY:
        return VULNERS_API_KEY.strip()
    return os.environ.get("VULNERS_API_KEY", "").strip()


def get_nvd_api_key() -> str:
    """Resolve NVD_API_KEY lazily from the environment."""
    return os.environ.get("NVD_API_KEY", "").strip()


_CONFIG_SCHEMA: dict = {
    # key                 (type,  element_type or None for non-list, default)
    "excluded_ips":       (list,  str,  []),
    "trusted_ips":        (list,  str,  []),
    "db_retention_days":  (int,   None, 90),
}


# Schema keys whose list entries must be valid IP addresses or CIDR ranges.
_IP_LIST_KEYS = frozenset({"excluded_ips", "trusted_ips"})


def _is_ip_or_cidr(value: str) -> bool:
    """True if *value* parses as an IPv4/IPv6 address or CIDR network."""
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _fresh_default(default):
    """
    Return a copy of *default* so callers never share mutable schema state.

    The schema holds a single ``[]`` per list field; lists are copied per call
    so each returned config gets its own, while scalars pass through unchanged.
    """
    return list(default) if isinstance(default, list) else default


def _validate_config(raw: dict) -> dict:
    """
    Coerce *raw* (parsed JSON) to the declared _CONFIG_SCHEMA.

    Drops bad keys/elements, fills missing keys with defaults, prints one
    warning per problem so the user knows what to correct in config.json.
    Returns a new dict — never raises.
    """
    if not isinstance(raw, dict):
        print(f"[!] config.json: top-level is not a JSON object ({type(raw).__name__}); using defaults.")
        return {key: _fresh_default(default) for key, (_, _, default) in _CONFIG_SCHEMA.items()}

    out: dict = {}
    for key, (expected_type, elem_type, default) in _CONFIG_SCHEMA.items():
        if key not in raw:
            out[key] = _fresh_default(default)
            continue
        value = raw[key]
        if not isinstance(value, expected_type) or isinstance(value, bool):
            # bool is a subclass of int, reject it explicitly for int fields.
            print(f"[!] config.json['{key}']: invalid type "
                  f"({type(value).__name__}, expected {expected_type.__name__}); using default.")
            out[key] = _fresh_default(default)
            continue
        if elem_type is not None:  # list with element type
            cleaned = [v for v in value if isinstance(v, elem_type)]
            if len(cleaned) != len(value):
                bad = len(value) - len(cleaned)
                print(f"[!] config.json['{key}']: discarding {bad} non-{elem_type.__name__} entry(ies).")
            if key in _IP_LIST_KEYS:
                valid = [v for v in cleaned if _is_ip_or_cidr(v)]
                if len(valid) != len(cleaned):
                    bad = len(cleaned) - len(valid)
                    print(f"[!] config.json['{key}']: discarding {bad} invalid IP/CIDR entry(ies).")
                cleaned = valid
            out[key] = cleaned
        else:
            if key == "db_retention_days" and value < 0:
                print(f"[!] config.json['{key}']: negative value ({value}); using default.")
                out[key] = _fresh_default(default)
            else:
                out[key] = value

    extra = set(raw) - set(_CONFIG_SCHEMA)
    if extra:
        print(f"[!] config.json: unrecognised keys {sorted(extra)} (ignored).")
    return out


def load_user_config() -> dict:
    """
    Load and validate config.json from the project root.

    Expected format:
        {
            "excluded_ips":      ["192.168.1.100"],
            "trusted_ips":       ["192.168.1.1", "192.168.1.50"],
            "db_retention_days": 90
        }

    Returns:
        dict: Validated config (always with all schema keys), or defaults
        if the file is missing/corrupt.
    """
    defaults = {key: _fresh_default(default) for key, (_, _, default) in _CONFIG_SCHEMA.items()}
    if not CONFIG_FILE.exists():
        return defaults
    try:
        with CONFIG_FILE.open() as fh:
            raw = json.load(fh)
    except (json.JSONDecodeError, OSError) as exc:
        # A corrupt config.json should not break all scans.
        print(f"[!] config.json invalid ({exc}); using defaults.")
        return defaults
    return _validate_config(raw)
