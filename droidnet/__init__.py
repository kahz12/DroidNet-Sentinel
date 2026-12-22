"""DroidNet Sentinel — Network Security Toolkit."""

from collections.abc import Mapping
import os
import re
from pathlib import Path

__version__ = "1.0.0"

_DOTENV_LINE = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*")
_QUOTED_VALUE = re.compile(r'^([\'"])(.*)\1(?:\s+#.*)?$')


def _default_dotenv_path(
    package_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the default ``.env`` location for checkouts and installed packages."""
    environ = os.environ if env is None else env
    home_override = (environ.get("DROIDNET_HOME") or "").strip()
    if home_override:
        return Path(home_override).expanduser() / ".env"
    root = package_root if package_root is not None else Path(__file__).resolve().parent.parent
    if (
        (root / "pyproject.toml").is_file()
        or (root / "main.py").is_file()
        or (root / ".git").exists()
    ):
        return root / ".env"
    xdg_config = (environ.get("XDG_CONFIG_HOME") or "").strip()
    config_base = Path(xdg_config).expanduser() if xdg_config else (Path.home() / ".config")
    return config_base / "droidnet" / ".env"


def load_dotenv(path: Path) -> list[str]:
    """Copy the NAME=value lines of *path* into os.environ; return the names set.

    Secrets (VULNERS_API_KEY, TELEGRAM_TOKEN, SENTINEL_PASS, NVD_API_KEY...)
    can live in a .env file at the project root instead of a shell profile.
    Modules read their variables when imported, so this runs from the
    package's __init__, before any of them. A variable already set in the
    environment wins: `VAR=... python main.py` still overrides the file for
    one run. Accepts `export NAME=value`, single or double quotes and "#"
    comments; any other line is ignored. Values are never printed or logged.
    """
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return []
    loaded = []
    for line in lines:
        match = _DOTENV_LINE.fullmatch(line)
        if not match or line.lstrip().startswith("#"):
            continue
        name, value = match.groups()
        quoted = _QUOTED_VALUE.fullmatch(value)
        # Unquoted values may carry a trailing comment: "abc  # note" → "abc".
        value = quoted.group(2) if quoted else re.sub(r"\s+#.*$", "", value)
        if name not in os.environ:
            os.environ[name] = value
            loaded.append(name)
    return loaded


# DROIDNET_DOTENV=0 skips the file; the test suite sets it so a developer's
# own .env never changes a test result.
if os.environ.get("DROIDNET_DOTENV", "1") != "0":
    load_dotenv(_default_dotenv_path())
