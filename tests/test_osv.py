import json

import pytest

from lockvet.osv import BATCH_SIZE, OsvClient, OsvError


class Recorder:
    def __init__(self, handler):
        self.calls = []
        self.handler = handler

    def __call__(self, url, data, timeout):
        self.calls.append((url, json.loads(data.decode("utf-8")) if data else None, timeout))
        return self.handler(url, data)


def _client(handler, **kwargs):
    sleeps = []
    recorder = Recorder(handler)
    client = OsvClient(
        api_url="https://osv.test/",
        transport=recorder,
        sleep=sleeps.append,
        **kwargs,
    )
    return client, recorder, sleeps


def test_querybatch_sends_chunks_and_dedupes():
    def handler(url, data):
        payload = json.loads(data.decode("utf-8"))
        results = [{"vulns": [{"id": "OSV-B"}, {"id": "OSV-A"}, {"id": "OSV-B"}]} for _ in payload["queries"]]
        return 200, json.dumps({"results": results}).encode()

    client, recorder, _ = _client(handler)
    packages = [("npm", f"pkg-{i}", "1.0.0") for i in range(BATCH_SIZE + 3)]
    packages.append(("npm", "pkg-0", "1.0.0"))  # duplicate key

    out = client.query_packages(packages)

    assert len(recorder.calls) == 2
    assert len(recorder.calls[0][1]["queries"]) == BATCH_SIZE
    assert len(recorder.calls[1][1]["queries"]) == 3
    assert recorder.calls[0][0] == "https://osv.test/v1/querybatch"
    assert recorder.calls[0][1]["queries"][0] == {
        "version": "1.0.0",
        "package": {"name": "pkg-0", "ecosystem": "npm"},
    }
    assert out[("npm", "pkg-0", "1.0.0")] == ["OSV-A", "OSV-B"]
    assert len(out) == BATCH_SIZE + 3


def test_retries_on_retryable_status_with_backoff():
    responses = [(503, b"busy"), (429, b"slow down")]

    def handler(url, data):
        if responses:
            return responses.pop(0)
        payload = json.loads(data.decode("utf-8"))
        return 200, json.dumps({"results": [{} for _ in payload["queries"]]}).encode()

    client, recorder, sleeps = _client(handler, max_retries=3, backoff_base=0.5)
    assert client.query_packages([]) == {}
    assert recorder.calls == []  # nothing to query, no request

    client.query_packages([("npm", "a", "1.0.0")])
    assert len(recorder.calls) == 3
    assert sleeps == [0.5, 1.0]


def test_non_retryable_status_fails_immediately():
    client, recorder, sleeps = _client(lambda url, data: (400, b'{"error":"bad"}'), max_retries=3)
    with pytest.raises(OsvError, match="HTTP 400"):
        client.query_packages([("npm", "a", "1.0.0")])
    assert len(recorder.calls) == 1
    assert sleeps == []


def test_gives_up_after_max_retries():
    client, recorder, sleeps = _client(lambda url, data: (500, b"boom"), max_retries=2, backoff_base=0.25)
    with pytest.raises(OsvError, match="after 3 attempts"):
        client.query_packages([("npm", "a", "1.0.0")])
    assert len(recorder.calls) == 3
    assert sleeps == [0.25, 0.5]


def test_network_error_is_retried_then_raises():
    attempts = {"count": 0}

    def handler(url, data):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise OSError("connection refused")
        return 200, b'{"results":[{"vulns":[{"id":"OSV-1"}]}]}'

    client, recorder, sleeps = _client(handler, max_retries=1, backoff_base=0.1)
    out = client.query_packages([("npm", "a", "1.0.0")])
    assert out[("npm", "a", "1.0.0")] == ["OSV-1"]
    assert len(recorder.calls) == 2
    assert sleeps == [0.1]

    def always_fail(url, data):
        raise OSError("connection refused")

    client, recorder, _ = _client(always_fail, max_retries=1, backoff_base=0.1)
    with pytest.raises(OsvError, match="network error"):
        client.query_packages([("npm", "b", "1.0.0")])
    assert len(recorder.calls) == 2


def test_malformed_batch_response_rejected():
    client, _, _ = _client(lambda url, data: (200, b'{"results": []}'))
    with pytest.raises(OsvError, match="malformed querybatch"):
        client.query_packages([("npm", "a", "1.0.0"), ("npm", "b", "1.0.0")])

    client, _, _ = _client(lambda url, data: (200, b"not json"))
    with pytest.raises(OsvError, match="invalid JSON"):
        client.query_packages([("npm", "a", "1.0.0")])


def test_get_vuln_caches_and_validates_id():
    record = {"id": "GHSA-aaaa-bbbb-cccc", "summary": "test"}

    def handler(url, data):
        assert url == "https://osv.test/v1/vulns/GHSA-aaaa-bbbb-cccc"
        return 200, json.dumps(record).encode()

    client, recorder, _ = _client(handler)
    assert client.get_vuln("GHSA-aaaa-bbbb-cccc") == record
    assert client.get_vuln("GHSA-aaaa-bbbb-cccc") == record
    assert len(recorder.calls) == 1

    client, _, _ = _client(lambda url, data: (200, b'{"id":"OTHER"}'))
    with pytest.raises(OsvError, match="mismatched record"):
        client.get_vuln("GHSA-aaaa-bbbb-cccc")
