"""One HTTP session for all modules: shared User-Agent, timeouts and retries."""

from __future__ import annotations

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from pantheran import __version__

USER_AGENT = f"pantheran/{__version__}"
DEFAULT_TIMEOUT = (10, 60)  # (connect, read) seconds


def make_session(retries: int = 3, backoff: float = 2.0) -> requests.Session:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    retry = Retry(
        total=retries,
        backoff_factor=backoff,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=("GET",),
        respect_retry_after_header=True,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session
