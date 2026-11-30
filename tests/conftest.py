"""
Project-level pytest config.

- Makes `import droidnet...` work regardless of where pytest is invoked from,
  without requiring an installed package.
- Keeps the suite away from the operator's real data: logs go to a throwaway
  directory and every test gets its own history database.
"""

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# Must run before anything imports droidnet: the logger reads
# DROIDNET_LOG_DIR at import time and opens its file on first use, so setting
# it here keeps every test log line out of the project's real logs/.
_TEST_LOG_DIR = tempfile.mkdtemp(prefix="droidnet-test-logs-")
os.environ["DROIDNET_LOG_DIR"] = _TEST_LOG_DIR
# Likewise the package loads the project's .env on import; a developer's own
# secrets file must not change what the tests see.
os.environ["DROIDNET_DOTENV"] = "0"

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def pytest_sessionfinish(session, exitstatus):
    shutil.rmtree(_TEST_LOG_DIR, ignore_errors=True)


@pytest.fixture(autouse=True)
def _isolated_history_db(tmp_path, monkeypatch):
    """Never let a test read or write the operator's real data.

    Every test gets a fresh, initialised SQLite file (tests that need their
    own path still override DB_PATH themselves) and its own Exploit-DB
    catalogue directory.
    """
    from droidnet import config
    from droidnet.core import database
    from droidnet.modules import cve_watcher
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "isolated-history.db")
    database.init_db()
    # Hunter's offline catalogue, NVD cache, and developer API keys stay isolated.
    monkeypatch.setattr(config, "EXPLOITDB_DIR", tmp_path / "exploitdb_cache")
    monkeypatch.setattr(config, "VULNERS_API_KEY", "")
    monkeypatch.setattr(cve_watcher, "NVD_CACHE_DIR", tmp_path / "nvd_cache")


@pytest.fixture(autouse=True)
def _no_real_dhcp_listener(monkeypatch):
    """Scan-loop tests get a DHCP listener that never binds port 67.

    The real one would listen on the machine's network whenever the suite
    runs as root. Tests of the listener itself build their own on a free
    loopback port.
    """
    from droidnet.core.dhcp import DhcpListener
    from droidnet.modules import sentinel

    class _OffListener(DhcpListener):
        def start(self) -> bool:
            return False

    monkeypatch.setattr(sentinel, "DhcpListener", _OffListener)
