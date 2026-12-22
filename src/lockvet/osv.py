"""OSV.dev API client: batched queries, detail fetch, edge-case handling."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, Iterable, List, Optional, Tuple

from lockvet import __version__

DEFAULT_API_URL = "https://api.osv.dev"
# OSV querybatch accepts up to 1000 queries per request; stay well under it.
BATCH_SIZE = 500
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})

# (ecosystem, canonical name, version) -> sorted unique vulnerability IDs
PackageKey = Tuple[str, str, str]
# transport(url, json_body_or_None, timeout) -> (http_status, response_bytes)
Transport = Callable[[str, Optional[bytes], float], Tuple[int, bytes]]


class OsvError(RuntimeError):
    """The OSV API was unreachable or returned something unusable."""


def _urllib_transport(url: str, data: Optional[bytes], timeout: float) -> Tuple[int, bytes]:
    request = urllib.request.Request(
        url,
        data=data,
        method="POST" if data is not None else "GET",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": f"lockvet/{__version__}",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(4096)
        finally:
            exc.close()
        return exc.code, body


class OsvClient:
    def __init__(
        self,
        api_url: str = DEFAULT_API_URL,
        timeout: float = 30.0,
        max_retries: int = 3,
        backoff_base: float = 0.5,
        transport: Optional[Transport] = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self.timeout = timeout
        self.max_retries = max(0, max_retries)
        self.backoff_base = backoff_base
        self._transport = transport or _urllib_transport
        self._sleep = sleep
        self._vuln_cache: Dict[str, dict] = {}

    def _request(self, url: str, payload: Optional[dict] = None) -> dict:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        last_error = "unknown error"
        for attempt in range(self.max_retries + 1):
            try:
                status, body = self._transport(url, data, self.timeout)
            except OSError as exc:
                last_error = f"network error: {exc}"
            else:
                if 200 <= status < 300:
                    try:
                        decoded = json.loads(body.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise OsvError(f"OSV API returned invalid JSON from {url}: {exc}") from exc
                    if not isinstance(decoded, dict):
                        raise OsvError(f"OSV API returned unexpected JSON from {url}")
                    return decoded
                snippet = body[:200].decode("utf-8", "replace").strip()
                last_error = f"HTTP {status}: {snippet}" if snippet else f"HTTP {status}"
                if status not in _RETRYABLE_STATUS:
                    raise OsvError(f"OSV API error for {url}: {last_error}")
            if attempt < self.max_retries:
                self._sleep(self.backoff_base * (2 ** attempt))
        raise OsvError(
            f"OSV API request failed after {self.max_retries + 1} attempts for {url}: {last_error}"
        )

    def query_packages(self, packages: Iterable[PackageKey]) -> Dict[PackageKey, List[str]]:
        keys = list(dict.fromkeys(packages))
        results: Dict[PackageKey, List[str]] = {}
        for start in range(0, len(keys), BATCH_SIZE):
            chunk = keys[start : start + BATCH_SIZE]
            payload = {
                "queries": [
                    {"version": version, "package": {"name": name, "ecosystem": ecosystem}}
                    for ecosystem, name, version in chunk
                ]
            }
            data = self._request(f"{self.api_url}/v1/querybatch", payload)
            batch = data.get("results")
            if not isinstance(batch, list) or len(batch) != len(chunk):
                raise OsvError("OSV API returned a malformed querybatch response")
            for key, entry in zip(chunk, batch):
                ids: List[str] = []
                if isinstance(entry, dict):
                    for vuln in entry.get("vulns") or []:
                        if isinstance(vuln, dict) and isinstance(vuln.get("id"), str):
                            ids.append(vuln["id"])
                results[key] = sorted(set(ids))
        return results

    def get_vuln(self, vuln_id: str) -> dict:
        cached = self._vuln_cache.get(vuln_id)
        if cached is not None:
            return cached
        url = f"{self.api_url}/v1/vulns/{urllib.parse.quote(vuln_id, safe='')}"
        data = self._request(url)
        if data.get("id") != vuln_id:
            # Some records echo the ID; if it is absent or different the payload
            # cannot be trusted for the package we asked about.
            raise OsvError(f"OSV API returned a mismatched record for {vuln_id}")
        self._vuln_cache[vuln_id] = data
        return data
