from urllib.parse import parse_qs, urlparse

import pytest
import requests

import mini_siem_frontend as frontend


def page(items, total=None, limit=50, offset=0):
    """A backend EventPage response body."""
    total = len(items) if total is None else total
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def event(i):
    return {"id": i, "timestamp": "2024-01-01T12:00:00", "source": 1, "data": {}}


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
        response = FakeResponse(200, page([]))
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
    assert kwargs["params"] == {"query": query, "limit": frontend.PAGE_SIZE, "offset": 0}
    assert kwargs["timeout"] == frontend.API_TIMEOUT


def test_results_render(client, backend):
    backend.response = FakeResponse(
        200,
        page([
            {"id": 7, "timestamp": "2024-01-01T12:00:00", "source": 1, "data": {"sig": "a&b <script>"}},
            {"id": 8, "timestamp": None, "source": 1, "data": {}},
        ]),
    )
    html = client.get("/events/search?query=id>1").get_data(as_text=True)
    assert ">7</td>" in html
    assert "01/01/2024 12:00:00" in html
    assert ">8</td>" in html  # missing timestamp no longer crashes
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


def _pager_urls(html):
    """The hx-get URLs of the Newer and Older buttons, as parsed query dicts."""
    import re

    return [
        {k: v[0] for k, v in parse_qs(urlparse(u.replace("&amp;", "&")).query).items()}
        for u in re.findall(r'hx-get="([^"]+)"', html)
    ]


def _disabled(html, label):
    """Whether the first pager button with this label is disabled."""
    import re

    tag = re.search(r"<button([^>]*)>\s*" + re.escape(label), html).group(1)
    return re.search(r"\bdisabled\b", tag) is not None


def test_page_number_becomes_offset(client, backend):
    client.get("/events/search", query_string={"query": "id>0", "page": 3})
    assert backend.calls[0][1]["params"]["offset"] == 2 * frontend.PAGE_SIZE


@pytest.mark.parametrize("bad", ["0", "-2", "abc"])
def test_bad_page_number_means_first_page(client, backend, bad):
    client.get("/events/search", query_string={"query": "id>0", "page": bad})
    assert backend.calls[0][1]["params"]["offset"] == 0


def test_single_page_has_no_pager(client, backend):
    backend.response = FakeResponse(200, page([event(1), event(2)]))
    html = client.get("/events/search?query=id>0").get_data(as_text=True)
    assert "2 events" in html
    assert 'class="pager"' not in html


def test_first_of_several_pages(client, backend, monkeypatch):
    monkeypatch.setattr(frontend, "PAGE_SIZE", 2)
    backend.response = FakeResponse(200, page([event(1), event(2)], total=5, limit=2))
    query = 'data.ip = "a&b"'
    html = client.get("/events/search", query_string={"query": query}).get_data(as_text=True)
    assert "Showing 1–2 of 5 events" in html
    # Newer is disabled; Older (top and bottom pager) points at page 2,
    # with the query still intact after URL-encoding.
    assert _disabled(html, "← Newer")
    assert not _disabled(html, "Older →")
    assert _pager_urls(html) == [{"query": query, "page": "2"}] * 2


def test_last_page(client, backend, monkeypatch):
    monkeypatch.setattr(frontend, "PAGE_SIZE", 2)
    backend.response = FakeResponse(200, page([event(5)], total=5, limit=2, offset=4))
    html = client.get("/events/search", query_string={"query": "id>0", "page": 3}).get_data(as_text=True)
    assert "Showing 5–5 of 5 events" in html
    assert _disabled(html, "Older →")
    assert not _disabled(html, "← Newer")
    assert _pager_urls(html) == [{"query": "id>0", "page": "2"}]


def test_page_past_the_end(client, backend):
    backend.response = FakeResponse(200, page([], total=5, offset=500))
    html = client.get("/events/search", query_string={"query": "id>0", "page": 11}).get_data(as_text=True)
    assert "past the last result" in html
    assert _pager_urls(html) == [{"query": "id>0", "page": "10"}]
