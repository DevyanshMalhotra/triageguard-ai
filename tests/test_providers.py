import json

import pytest

from triageguard.providers import OllamaProvider, ProviderError


class FakeResponse:
    def __init__(self, status=200, body=b"{}"):
        self.status = status
        self.body = body

    def read(self, limit):
        return self.body[:limit]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass


def install_connection(monkeypatch, response):
    calls = []

    class FakeConnection:
        def __init__(self, host, port, timeout):
            calls.append((host, port, timeout))

        def request(self, method, path, body, headers):
            calls.append((method, path, json.loads(body), headers))

        def getresponse(self):
            if isinstance(response, Exception):
                raise response
            return response

        def close(self):
            calls.append("closed")

    monkeypatch.setattr("triageguard.providers.http.client.HTTPConnection", FakeConnection)
    return calls


def test_ollama_non_streaming_schema_request(monkeypatch, make_incident, recommendation):
    expected = json.dumps(recommendation)
    calls = install_connection(monkeypatch, FakeResponse(
        body=json.dumps({"done": True, "response": expected}).encode(),
    ))
    assert OllamaProvider(timeout=5).recommend(make_incident("Checkout failing"), (), ()) == expected
    assert calls[0] == ("127.0.0.1", 11434, 5)
    method, path, payload, _ = calls[1]
    assert (method, path) == ("POST", "/api/generate")
    assert payload["stream"] is False
    assert payload["format"]["additionalProperties"] is False
    assert payload["options"] == {"temperature": 0, "num_ctx": 4096, "num_predict": 700}
    assert calls[-1] == "closed"


@pytest.mark.parametrize("response,reason", [
    (TimeoutError("private stream information"), "provider_timeout"),
    (ConnectionRefusedError(), "ollama_unavailable"),
    (FakeResponse(status=404), "ollama_http_404"),
    (FakeResponse(status=302), "ollama_http_302"),
    (FakeResponse(body=b"x" * 65537), "provider_response_too_large"),
    (FakeResponse(body=b"junk"), "malformed_provider_envelope"),
    (FakeResponse(body=b'{"done":false,"response":"{}"}'), "malformed_provider_envelope"),
    (FakeResponse(body=b'{"done":true,"done_reason":"length","response":"{"}'), "provider_generation_limit"),
])
def test_ollama_failures_have_bounded_diagnostics(monkeypatch, make_incident, response, reason):
    calls = install_connection(monkeypatch, response)
    with pytest.raises(ProviderError, match=f"^{reason}$"):
        OllamaProvider().recommend(make_incident("Checkout failing"), (), ())
    assert calls[-1] == "closed"
