import pytest
import requests

import mini_siem_frontend as frontend


class FakeResponse:
    def __init__(self, status_code, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload
        self.text = text

    @property
    def ok(self):
        return 200 <= self.status_code < 300

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON")
        return self._payload


@pytest.fixture
def client():
    frontend.app.config["TESTING"] = True
    return frontend.app.test_client()


@pytest.fixture
def backend(monkeypatch):
    """Replaces requests.get; set .response (or .error) and inspect .calls."""

    class Backend:
        response = FakeResponse(200, [])
        error = None
        calls = []

    def fake_get(url, **kwargs):
        Backend.calls.append((url, kwargs))
        if Backend.error:
            raise Backend.error
        return Backend.response

    Backend.calls = []
    monkeypatch.setattr(frontend.requests, "get", fake_get)
    return Backend


def test_query_is_sent_as_encoded_param_with_timeout(client, backend):
    query = 'data.signature ~ "a&b#c+d%"'
    client.get("/events/search", query_string={"query": query})
    url, kwargs = backend.calls[0]
    assert url == f"{frontend.API_URL}/events/search"
    assert kwargs["params"] == {"query": query}
    assert kwargs["timeout"] == frontend.API_TIMEOUT


def test_results_render(client, backend):
    backend.response = FakeResponse(
        200,
        [
            {"id": 7, "timestamp": "2024-01-01T12:00:00", "source": 1, "data": {"sig": "a&b <script>"}},
            {"id": 8, "timestamp": None, "source": 1, "data": {}},
        ],
    )
    html = client.get("/events/search?query=id>1").get_data(as_text=True)
    assert "<td>7</td>" in html
    assert "01/01/2024 12:00:00" in html
    assert "<td>8</td>" in html  # missing timestamp no longer crashes
    assert "a&amp;b &lt;script&gt;" in html  # readable and still escaped
    assert "<script>" not in html


def test_no_results_message(client, backend):
    html = client.get("/events/search?query=id=99").get_data(as_text=True)
    assert "No events match" in html


def test_invalid_query_shows_backend_detail(client, backend):
    backend.response = FakeResponse(400, {"detail": "Invalid query at column 4: 'id =='"})
    resp = client.get("/events/search?query=id ==")
    assert resp.status_code == 200
    assert "Invalid query at column 4" in resp.get_data(as_text=True)


def test_backend_unreachable(client, backend):
    backend.error = requests.ConnectionError("refused")
    html = client.get("/events/search?query=id=1").get_data(as_text=True)
    assert "Could not reach the Mini SIEM backend" in html


def test_backend_server_error(client, backend):
    backend.response = FakeResponse(500, text="boom")
    html = client.get("/events/search?query=id=1").get_data(as_text=True)
    assert "The backend returned an error (500)" in html


def test_empty_query_skips_backend(client, backend):
    html = client.get("/events/search?query=+").get_data(as_text=True)
    assert "Enter a query" in html
    assert backend.calls == []


def test_home_redirects_to_search(client):
    resp = client.get("/")
    assert resp.status_code == 302
    assert resp.headers["Location"].endswith("/search")


def test_search_page_renders(client):
    assert client.get("/search").status_code == 200
