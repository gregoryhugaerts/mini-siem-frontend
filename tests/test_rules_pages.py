"""The alerts and rules pages."""

import re

import pytest
import requests

import mini_siem_frontend as frontend
from test_app import TOKEN, TOKEN_REJECTED, USER, FakeResponse

ALERT = {
    "id": 7, "rule_id": 2, "created_at": "2024-05-01T12:00:00", "status": "open", "severity": "high",
    "title": "Password spray", "summary": "data.IpAddress = 10.20.0.33, count = 8, users = 8", "count": 8,
    "row": {}, "query": 'data.IpAddress = "10.20.0.33"', "key": "", "window_start": None,
    "window_end": None, "updated_at": None, "updated_by": None, "note": None,
}
RULE = {
    "id": 2, "name": "Password spray", "description": "Many accounts from one address", "query": "data.EventID = 4625",
    "severity": "high", "interval": "5m", "window": "15m", "enabled": True, "created_at": "2024-05-01T10:00:00",
    "created_by": "alice", "last_run_at": "2024-05-01T12:00:00", "last_error": None, "open_alerts": 1,
}


@pytest.fixture
def backend(monkeypatch):
    """Answers by (method, path); records calls as (method, path, kwargs)."""

    class Backend:
        routes = {}
        calls = []

    def fake_request(method, url, **kwargs):
        path = url.removeprefix(frontend.API_URL)
        Backend.calls.append((method, path, kwargs))
        if (method, path) not in Backend.routes:
            raise AssertionError(f"unexpected backend call {method} {path}")
        return Backend.routes[(method, path)]

    Backend.routes, Backend.calls = {}, []
    monkeypatch.setattr(requests, "request", fake_request)
    return Backend


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(frontend, "API_KEY", "test-key")
    frontend.app.config["TESTING"] = True
    c = frontend.app.test_client()
    with c.session_transaction() as sess:
        sess["user"], sess["token"], sess["csrf"] = USER, TOKEN, "csrf-1"
    return c


def post(client, url, **form):
    return client.post(url, data={"csrf_token": "csrf-1", **form})


def alerts_page(items, total=None):
    return {"items": items, "total": len(items) if total is None else total, "limit": 25, "offset": 0}


# Alerts ------------------------------------------------------------------------


def test_alerts_page_shows_active_alerts(client, backend):
    backend.routes[("GET", "/alerts")] = FakeResponse(200, alerts_page([ALERT]))
    backend.routes[("GET", "/rules")] = FakeResponse(200, [RULE])
    html = client.get("/alerts").get_data(as_text=True)
    method, path, kwargs = backend.calls[0]
    assert kwargs["params"]["status"] == ["open", "acknowledged"]
    assert "Password spray" in html and "badge-high" in html
    assert "data.IpAddress = 10.20.0.33, count = 8" in html
    assert 'href="/search?query=data.IpAddress' in html and "Events (8) →" in html
    assert ">Acknowledge<" in html and ">Close<" in html and ">Reopen<" not in html
    assert 'aria-current="page">Active<' in html


@pytest.mark.parametrize(("tab", "sent"), [("closed", ["closed"]), ("all", []), ("bogus", ["open", "acknowledged"])])
def test_alert_tabs(client, backend, tab, sent):
    backend.routes[("GET", "/alerts")] = FakeResponse(200, alerts_page([]))
    backend.routes[("GET", "/rules")] = FakeResponse(200, [])
    html = client.get(f"/alerts?status={tab}").get_data(as_text=True)
    assert backend.calls[0][2]["params"]["status"] == sent
    assert "alert-card" not in html


def test_alerts_filtered_by_rule_and_paged(client, backend):
    backend.routes[("GET", "/alerts")] = FakeResponse(200, alerts_page([ALERT] * 25, total=60))
    backend.routes[("GET", "/rules")] = FakeResponse(200, [RULE])
    html = client.get("/alerts?rule_id=2&page=2").get_data(as_text=True)
    params = backend.calls[0][2]["params"]
    assert (params["rule_id"], params["offset"]) == (2, 25)
    assert "from Password spray" in html and "All rules ×" in html
    assert "Showing 26–50 of 60 alerts" in html
    assert 'href="/alerts?status=active&amp;rule_id=2&amp;page=3"' in html


def test_closed_alert_can_be_reopened(client, backend):
    closed = ALERT | {"status": "closed", "updated_by": "bob", "updated_at": "2024-05-01T13:00:00", "note": "fp"}
    backend.routes[("GET", "/alerts")] = FakeResponse(200, alerts_page([closed]))
    backend.routes[("GET", "/rules")] = FakeResponse(200, [RULE])
    html = client.get("/alerts?status=closed").get_data(as_text=True)
    assert ">Reopen<" in html and ">Acknowledge<" not in html and ">Close<" not in html
    assert "Closed by bob" in html and ": fp" in html


def test_changing_alert_status(client, backend):
    backend.routes[("PATCH", "/alerts/7")] = FakeResponse(200, ALERT | {"status": "acknowledged"})
    resp = post(client, "/alerts/7/status", status="acknowledged", next="/alerts?status=open")
    assert resp.status_code == 302 and resp.headers["Location"] == "/alerts?status=open"
    assert backend.calls[0][2]["json"] == {"status": "acknowledged"}
    with client.session_transaction() as sess:
        assert "now acknowledged" in sess["_flashes"][0][1]


def test_status_change_ignores_offsite_next(client, backend):
    backend.routes[("PATCH", "/alerts/7")] = FakeResponse(200, ALERT)
    resp = post(client, "/alerts/7/status", status="closed", next="//evil.example/")
    assert resp.headers["Location"] == "/alerts"


def test_posts_need_csrf(client, backend):
    assert client.post("/alerts/7/status", data={"status": "closed"}).status_code == 400
    assert client.post("/rules/2/delete").status_code == 400
    assert backend.calls == []


# Rules -------------------------------------------------------------------------


def test_rules_page(client, backend):
    broken = RULE | {"id": 3, "name": "Broken", "enabled": False, "last_error": "QueryError: nope", "open_alerts": 0}
    backend.routes[("GET", "/rules")] = FakeResponse(200, [RULE, broken])
    html = client.get("/rules").get_data(as_text=True)
    assert "Password spray" in html and "data.EventID = 4625" in html
    assert "Every 5m, looking back 15m." in html
    assert re.search(r"1 open alert\s*</a>", html) and re.search(r"0 open alerts\s*</a>", html)
    assert "Last run failed:</strong> QueryError: nope" in html
    assert ">Disable<" in html and ">Enable<" in html


def test_create_rule(client, backend):
    backend.routes[("POST", "/rules")] = FakeResponse(201, RULE)
    resp = post(client, "/rules/new", name=" Password spray ", query="data.EventID = 4625 ",
                severity="high", interval="", window="15m", enabled="on")
    assert resp.status_code == 302 and resp.headers["Location"] == "/rules"
    assert backend.calls[0][2]["json"] == {
        "name": "Password spray", "description": "", "query": "data.EventID = 4625", "severity": "high",
        "interval": "5m", "window": "15m", "enabled": True}


def test_create_rule_error_keeps_the_form(client, backend):
    backend.routes[("POST", "/rules")] = FakeResponse(400, {"detail": "`| where` only works after `| stats`"})
    resp = post(client, "/rules/new", name="x", query="| where count > 1", severity="low", interval="1m")
    html = resp.get_data(as_text=True)
    assert resp.status_code == 400
    assert "Not saved:</strong> `| where` only works after `| stats`" in html
    assert ">| where count &gt; 1</textarea>" in html and 'value="1m"' in html


def test_validation_errors_are_readable(client, backend):
    backend.routes[("POST", "/rules")] = FakeResponse(422, {"detail": [
        {"loc": ["body", "interval"], "msg": "Value error, use a number and a unit (s, m, h, d or w), e.g. 5m"}]})
    html = post(client, "/rules/new", name="x", query="id = 1", interval="soon").get_data(as_text=True)
    assert "interval: use a number and a unit" in html


def test_new_rule_form_takes_query_from_search(client):
    html = client.get("/rules/new", query_string={"query": 'data.x = "a"'}).get_data(as_text=True)
    assert ">data.x = &#34;a&#34;</textarea>" in html


def test_edit_rule(client, backend):
    backend.routes[("GET", "/rules/2")] = FakeResponse(200, RULE)
    html = client.get("/rules/2/edit").get_data(as_text=True)
    assert 'value="Password spray"' in html and 'value="15m"' in html
    assert '<option value="high" selected>' in html
    backend.routes[("PATCH", "/rules/2")] = FakeResponse(200, RULE)
    resp = post(client, "/rules/2/edit", name="Password spray", query="data.EventID = 4625", severity="high",
                interval="5m", window="")
    assert resp.status_code == 302
    assert backend.calls[-1][2]["json"]["window"] is None and backend.calls[-1][2]["json"]["enabled"] is False


def test_edit_missing_rule_redirects(client, backend):
    backend.routes[("GET", "/rules/9")] = FakeResponse(404, {"detail": "Rule not found"})
    assert client.get("/rules/9/edit").headers["Location"] == "/rules"


def test_backtest_partial(client, backend):
    backend.routes[("POST", "/rules/backtest")] = FakeResponse(200, {
        "since": "2024-05-01T04:00:00", "until": "2024-05-01T12:00:00", "runs": 96, "alerts": 3, "events": 40,
        "first": [{"at": "2024-05-01T09:05:00", "summary": "data.IpAddress = 10.20.0.33", "count": 8,
                   "query": 'data.IpAddress = "10.20.0.33"'}]})
    html = post(client, "/rules/test", query="x | stats count", interval="5m", window="").get_data(as_text=True)
    assert backend.calls[0][2]["json"] == {"query": "x | stats count", "interval": "5m", "window": None}
    assert "96 runs" in html and "<strong>3 alerts</strong>" in html and "40 events" in html
    assert "The first 1 are shown." in html and 'href="/search?query=data.IpAddress' in html


def test_backtest_error(client, backend):
    backend.routes[("POST", "/rules/backtest")] = FakeResponse(400, {"detail": "That's 9000 runs"})
    html = post(client, "/rules/test", query="| stats count", interval="1s").get_data(as_text=True)
    assert "That&#39;s 9000 runs" in html


@pytest.mark.parametrize(
    ("url", "method", "path", "answer", "message"),
    [
        ("/rules/2/run", "POST", "/rules/2/run", FakeResponse(200, [ALERT, ALERT]), "2 new alerts"),
        ("/rules/2/run", "POST", "/rules/2/run", FakeResponse(400, {"detail": "QueryError: x"}), "failed: QueryError"),
        ("/rules/2/delete", "DELETE", "/rules/2", FakeResponse(204), "Rule deleted"),
        ("/rules/2/enabled", "PATCH", "/rules/2", FakeResponse(200, RULE | {"enabled": False}), "disabled"),
    ],
)
def test_rule_actions(client, backend, url, method, path, answer, message):
    backend.routes[(method, path)] = answer
    resp = post(client, url)
    assert resp.headers["Location"] == "/rules"
    with client.session_transaction() as sess:
        assert message in sess["_flashes"][0][1]
    if url.endswith("enabled"):
        assert backend.calls[0][2]["json"] == {"enabled": False}


def test_expired_login_goes_to_login(client, backend):
    backend.routes[("GET", "/rules")] = FakeResponse(401, {"detail": "x"}, **TOKEN_REJECTED)
    resp = client.get("/rules")
    assert resp.status_code == 302 and resp.headers["Location"].startswith("/login")


def test_unreachable_backend(client, monkeypatch):
    def down(*a, **k):
        raise requests.ConnectionError("down")
    monkeypatch.setattr(requests, "request", down)
    resp = client.get("/alerts")
    assert resp.status_code == 502 and "Could not reach the Mini SIEM backend" in resp.get_data(as_text=True)


def test_nav_links(client, backend):
    backend.routes[("GET", "/rules")] = FakeResponse(200, [])
    html = client.get("/rules").get_data(as_text=True)
    nav = html.split('<nav aria-label="Main"')[1].split("</nav>")[0]
    assert 'href="/search"' in nav and 'href="/alerts"' in nav
    assert re.search(r'href="/rules"\s+aria-current="page">Rules<', nav)


def test_search_page_links_to_a_new_rule(client):
    html = client.get("/search").get_data(as_text=True)
    assert 'id="new-rule-link"' in html and "/rules/new?query=" in html
