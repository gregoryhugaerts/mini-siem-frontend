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
    def __init__(self, status_code, payload=None, text="", headers=None):
        self.status_code = status_code
        self._payload = payload
        self.text = text
        self.headers = headers or {}

    @property
    def ok(self):
        return 200 <= self.status_code < 300

    def json(self):
        if self._payload is None:
            raise ValueError("no JSON")
        return self._payload


USER = {"id": 1, "username": "alice"}
TOKEN = "token-for-alice"
LOGIN_OK = {"user": USER, "token": "fresh-token", "expires_at": "2030-01-01T00:00:00Z"}
API_KEY_REJECTED = {"headers": {"WWW-Authenticate": "APIKey"}}
TOKEN_REJECTED = {"headers": {"WWW-Authenticate": "Bearer"}}


@pytest.fixture
def anon(monkeypatch):
    """A client with no session (not logged in)."""
    monkeypatch.setattr(frontend, "API_KEY", "test-key")
    frontend.app.config["TESTING"] = True
    return frontend.app.test_client()


@pytest.fixture
def client(anon):
    """A client that is already logged in as alice."""
    with anon.session_transaction() as sess:
        sess["user"] = USER
        sess["token"] = TOKEN
    return anon


def csrf(c):
    """The CSRF token stored in a test client's session (creating one if needed)."""
    with c.session_transaction() as sess:
        sess.setdefault("csrf", "token-123")
        return sess["csrf"]


@pytest.fixture
def backend(monkeypatch):
    """Replaces requests.request; set .response (or .error) and inspect .calls.

    Each call is recorded as (url, kwargs), with the HTTP method in kwargs.
    """

    class Backend:
        response = FakeResponse(200, page([]))
        error = None
        calls = []

    def fake_request(method, url, **kwargs):
        Backend.calls.append((url, {"method": method, **kwargs}))
        if Backend.error:
            raise Backend.error
        return Backend.response

    Backend.calls = []
    monkeypatch.setattr(frontend.requests, "request", fake_request)
    return Backend


def test_query_is_sent_as_encoded_param_with_timeout(client, backend):
    query = 'data.signature ~ "a&b#c+d%"'
    client.get("/events/search", query_string={"query": query})
    url, kwargs = backend.calls[0]
    assert url == f"{frontend.API_URL}/events/search"
    assert kwargs["params"] == {"query": query, "limit": frontend.PAGE_SIZE, "offset": 0}
    assert kwargs["timeout"] == frontend.API_TIMEOUT
    assert kwargs["headers"] == {
        "X-API-Key": "test-key",
        "X-Client-IP": "127.0.0.1",
        "Authorization": f"Bearer {TOKEN}",
    }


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


@pytest.mark.parametrize("url", ["/events/search", "/events/search?query=+"])
def test_empty_query_lists_all_events(client, backend, url):
    backend.response = FakeResponse(200, page([{"id": 7, "timestamp": None, "source": 1, "data": {}}], total=1))
    html = client.get(url).get_data(as_text=True)
    (called, kwargs), = backend.calls
    assert called.endswith("/events")
    assert "query" not in kwargs["params"]
    assert kwargs["params"]["offset"] == 0
    assert "Enter a query" not in html


def test_empty_query_pages(client, backend):
    backend.response = FakeResponse(200, page([], total=500))
    client.get("/events/search?query=&page=3")
    (called, kwargs), = backend.calls
    assert called.endswith("/events")
    assert kwargs["params"]["offset"] == 2 * frontend.PAGE_SIZE


def test_search_page_loads_events_on_open(client):
    html = client.get("/search").get_data(as_text=True)
    assert 'hx-trigger="submit, load"' in html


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


# Login --------------------------------------------------------------------


def test_pages_redirect_to_login(anon):
    resp = anon.get("/search")
    assert resp.status_code == 302
    assert resp.headers["Location"] == "/login?next=/search"


def test_htmx_requests_get_hx_redirect(anon, backend):
    resp = anon.get("/events/search?query=id=1", headers={"HX-Request": "true"})
    assert resp.headers["HX-Redirect"] == "/login"
    assert backend.calls == []


def test_static_files_need_no_login(anon):
    assert anon.get("/static/css/theme.css").status_code == 200


def test_login_page_renders(anon):
    html = anon.get("/login?next=/search").get_data(as_text=True)
    assert 'name="csrf_token"' in html
    assert 'name="next" value="/search"' in html
    assert "Log out" not in html


def _login(c, username="alice", password="pw", next_url="/search", token=None):
    return c.post(
        "/login",
        data={"username": username, "password": password, "next": next_url,
              "csrf_token": csrf(c) if token is None else token},
    )


def test_successful_login(anon, backend):
    backend.response = FakeResponse(200, LOGIN_OK)
    resp = _login(anon, next_url="/search?x=1")
    assert resp.status_code == 302
    assert resp.headers["Location"] == "/search?x=1"
    url, kwargs = backend.calls[0]
    assert url == f"{frontend.API_URL}/auth/login"
    assert kwargs["json"] == {"username": "alice", "password": "pw"}
    assert "Authorization" not in kwargs["headers"]
    assert kwargs["headers"]["X-Client-IP"] == "127.0.0.1"
    with anon.session_transaction() as sess:
        assert sess["user"] == USER
        assert sess["token"] == "fresh-token"
        assert "csrf" not in sess  # session was reset on login
    html = anon.get("/search").get_data(as_text=True)
    assert "alice" in html and "Log out" in html


def test_wrong_password(anon, backend):
    backend.response = FakeResponse(401, {"detail": "Wrong username or password."})
    resp = _login(anon)
    assert resp.status_code == 401
    html = resp.get_data(as_text=True)
    assert "Wrong username or password." in html
    assert 'value="alice"' in html  # username kept
    assert 'value="pw"' not in html  # password not echoed back
    with anon.session_transaction() as sess:
        assert "user" not in sess


def test_rejected_api_key_is_not_reported_as_wrong_password(anon, backend):
    backend.response = FakeResponse(401, {"detail": "Missing or invalid API key."}, **API_KEY_REJECTED)
    html = _login(anon).get_data(as_text=True)
    assert "Wrong username or password" not in html
    assert "Login is unavailable" in html


def test_backend_down_during_login(anon, backend):
    backend.error = requests.ConnectionError("refused")
    html = _login(anon).get_data(as_text=True)
    assert "Could not reach the Mini SIEM backend" in html


@pytest.mark.parametrize("token", ["", "wrong"])
def test_login_without_valid_csrf_token_is_refused(anon, backend, token):
    csrf(anon)
    resp = _login(anon, token=token)
    assert resp.status_code == 400
    assert backend.calls == []


@pytest.mark.parametrize("target", ["https://evil.example/", "//evil.example/", "/\\evil.example"])
def test_login_never_redirects_off_site(anon, backend, target):
    backend.response = FakeResponse(200, LOGIN_OK)
    resp = _login(anon, next_url=target)
    assert resp.headers["Location"] == "/search"


def test_logged_in_user_skips_login_page(client):
    resp = client.get("/login")
    assert resp.status_code == 302


def test_logout(client, backend):
    resp = client.post("/logout", data={"csrf_token": csrf(client)})
    assert resp.headers["Location"] == "/login"
    url, kwargs = backend.calls[0]
    assert (kwargs["method"], url) == ("POST", f"{frontend.API_URL}/auth/logout")
    assert kwargs["headers"]["Authorization"] == f"Bearer {TOKEN}"
    with client.session_transaction() as sess:
        assert "user" not in sess
    assert client.get("/search").status_code == 302


def test_logout_needs_csrf_token(client):
    assert client.post("/logout").status_code == 400
    with client.session_transaction() as sess:
        assert sess["user"] == USER


def test_search_reports_rejected_api_key(client, backend):
    backend.response = FakeResponse(401, {"detail": "Missing or invalid API key."}, **API_KEY_REJECTED)
    html = client.get("/events/search?query=id=1").get_data(as_text=True)
    assert "refused this frontend&#39;s API key" in html


def test_session_cookie_flags(anon, backend):
    backend.response = FakeResponse(200, LOGIN_OK)
    cookie = _login(anon).headers["Set-Cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_lockout_message(anon, backend):
    backend.response = FakeResponse(
        429, {"detail": "Too many failed login attempts."}, headers={"Retry-After": "601"}
    )
    resp = _login(anon)
    assert resp.status_code == 429
    assert "Too many failed login attempts. Try again in 11 minutes." in resp.get_data(as_text=True)


def test_lockout_message_under_a_minute(anon, backend):
    backend.response = FakeResponse(429, {}, headers={"Retry-After": "20"})
    assert "Try again in 1 minute." in _login(anon).get_data(as_text=True)


def test_expired_token_during_search_logs_out(client, backend):
    backend.response = FakeResponse(401, {"detail": "Not logged in"}, **TOKEN_REJECTED)
    resp = client.get("/events/search?query=id=1", headers={"HX-Request": "true"})
    assert resp.headers["HX-Redirect"] == "/login"
    with client.session_transaction() as sess:
        assert "token" not in sess and "user" not in sess


def test_logout_still_works_when_backend_is_down(client, backend):
    backend.error = requests.ConnectionError("refused")
    resp = client.post("/logout", data={"csrf_token": csrf(client)})
    assert resp.headers["Location"] == "/login"
    with client.session_transaction() as sess:
        assert "token" not in sess


def test_session_without_token_counts_as_logged_out(anon):
    # e.g. a session cookie from before tokens existed
    with anon.session_transaction() as sess:
        sess["user"] = USER
    assert anon.get("/search").status_code == 302


def stats_page(rows, columns, queries=None, total=None, limit=50, offset=0):
    return {
        "columns": columns,
        "rows": rows,
        "row_queries": queries if queries is not None else [None] * len(rows),
        "total": len(rows) if total is None else total,
        "limit": limit,
        "offset": offset,
    }


def test_stats_results_render_as_a_table(client, backend):
    backend.response = FakeResponse(200, stats_page(
        [{"time": "2024-05-01T09:05:00", "data.IpAddress": "10.20.0.33", "count": 1234, "avg": 2.5,
          "users": None}],
        ["time", "data.IpAddress", "count", "avg", "users"],
        queries=['data.IpAddress = "10.20.0.33" and timestamp >= "2024-05-01T09:05:00"'],
    ))
    html = client.get("/events/search?query=| stats count by data.IpAddress").get_data(as_text=True)
    assert "<th>data.IpAddress</th>" in html and "<th>count</th>" in html
    assert "01/05/2024 09:05:00" in html  # times formatted like event timestamps
    assert ">1,234<" in html and ">2.5<" in html and ">–<" in html
    assert "1 row" in html and "event" not in html.split("<table")[0]
    # Drill-down: a link to the search page with the row's query.
    assert 'href="/search?query=data.IpAddress' in html
    assert "Events →" in html


def test_stats_rows_without_query_have_no_link(client, backend):
    backend.response = FakeResponse(200, stats_page([{"data.x": None, "count": 2}], ["data.x", "count"]))
    html = client.get("/events/search?query=| stats count by data.x").get_data(as_text=True)
    assert "Events →" not in html


def test_stats_paging_uses_previous_next(client, backend, monkeypatch):
    monkeypatch.setattr(frontend, "PAGE_SIZE", 2)
    backend.response = FakeResponse(200, stats_page(
        [{"n": 3, "count": 1}, {"n": 4, "count": 1}], ["n", "count"], total=5, limit=2, offset=2))
    html = client.get("/events/search?query=| stats count by data.n&page=2").get_data(as_text=True)
    assert "Showing 3–4 of 5 rows" in html
    assert "← Previous" in html and "Next →" in html
    assert backend.calls[0][1]["params"]["offset"] == 2


def test_empty_stats_result(client, backend):
    backend.response = FakeResponse(200, stats_page([], ["count"]))
    html = client.get("/events/search?query=| stats count").get_data(as_text=True)
    assert "Nothing matches this query." in html


def test_search_page_prefills_query(client):
    html = client.get("/search", query_string={"query": 'data.user = "a&b"'}).get_data(as_text=True)
    assert 'value="data.user = &#34;a&amp;b&#34;"' in html
