import hmac
import json
import math
import os
import re
import secrets
from datetime import datetime, timedelta

import babel.dates
import requests
from flask import Flask, abort, redirect, render_template, request, session, url_for
from flask_debugtoolbar import DebugToolbarExtension
from flask_htmx import HTMX

app = Flask(__name__)
# Set MINI_SIEM_SECRET_KEY to keep sessions valid across restarts; otherwise a
# random key is generated each time the process starts.
app.config["SECRET_KEY"] = os.environ.get("MINI_SIEM_SECRET_KEY") or secrets.token_hex(32)
app.config["TEMPLATES_AUTO_RELOAD"] = True
# Sessions: not readable from JavaScript, not sent on cross-site POSTs, and
# expire after 8 hours. Set MINI_SIEM_SECURE_COOKIES=1 when serving over HTTPS.
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("MINI_SIEM_SECURE_COOKIES", "") in ("1", "true")
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
htmx = HTMX(app)
# The toolbar only switches on when the app runs in debug mode.
toolbar = DebugToolbarExtension(app)

# The backend can run on another machine: point MINI_SIEM_API_URL at it,
# e.g. MINI_SIEM_API_URL=http://10.0.0.2:8000
API_URL = os.environ.get("MINI_SIEM_API_URL", "http://localhost:8000").rstrip("/")
API_TIMEOUT = float(os.environ.get("MINI_SIEM_API_TIMEOUT", "10"))
PAGE_SIZE = int(os.environ.get("MINI_SIEM_PAGE_SIZE", "50"))
# Must match the backend's MINI_SIEM_API_KEY.
API_KEY = os.environ.get("MINI_SIEM_API_KEY", "")


def _api(method: str, path: str, **kwargs) -> requests.Response:
    """Calls the backend as the logged-in user.

    Sends the frontend's API key, the user's token when logged in, and the
    user's address so the backend can rate-limit logins per person.
    """
    headers = {"X-API-Key": API_KEY, "X-Client-IP": request.remote_addr or "unknown"}
    if session.get("token"):
        headers["Authorization"] = f"Bearer {session['token']}"
    return requests.request(
        method, f"{API_URL}{path}", headers=headers, timeout=API_TIMEOUT, **kwargs
    )


def _challenge(response: requests.Response) -> str:
    """Which credential a backend 401 rejected: "APIKey" (this frontend's
    configuration) or "Bearer" (the user's login token)."""
    return response.headers.get("WWW-Authenticate", "")


def _session_expired():
    """The backend no longer accepts the user's token: log out and go to login."""
    session.clear()
    if htmx:
        return "", 200, {"HX-Redirect": url_for("login")}
    return redirect(url_for("login"))


# Login and CSRF -------------------------------------------------------------

PUBLIC_ENDPOINTS = {"login", "static"}


def csrf_token() -> str:
    """The session's CSRF token, for hidden fields in POST forms."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.context_processor
def inject_user():
    return {"user": session.get("user")}


def _safe_next(target: str | None) -> str:
    """Only allow redirects to paths on this site, never to another host."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return url_for("search")


@app.before_request
def require_login_and_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not hmac.compare_digest(sent, session.get("csrf", "")) or not sent:
            abort(400, "Invalid or missing CSRF token. Reload the page and try again.")
    if request.endpoint in PUBLIC_ENDPOINTS or session.get("token"):
        return None
    if htmx:
        # An htmx request after the session expired: send the whole page to
        # the login form instead of swapping it into the results area.
        return "", 200, {"HX-Redirect": url_for("login")}
    return redirect(url_for("login", next=request.full_path.rstrip("?")))


@app.route("/login", methods=["GET", "POST"])
def login():
    next_url = _safe_next(request.values.get("next"))
    if session.get("token"):
        return redirect(next_url)
    if request.method == "GET":
        return render_template("login.html", next=next_url)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    error = None
    status = 401
    try:
        response = _api("POST", "/auth/login", json={"username": username, "password": password})
    except requests.RequestException:
        app.logger.exception("Request to the backend failed")
        response = None
        error = "Could not reach the Mini SIEM backend. Try again later."
        status = 503

    if response is not None:
        if response.ok:
            result = response.json()
            # A fresh session on login, so a session id fixed before login
            # can't be reused (and gets a new CSRF token too).
            session.clear()
            session.permanent = True
            session["user"] = result["user"]
            session["token"] = result["token"]
            return redirect(next_url)
        if response.status_code == 429:
            seconds = int(response.headers.get("Retry-After", "60"))
            minutes = max(1, math.ceil(seconds / 60))
            error = (
                "Too many failed login attempts. "
                f"Try again in {minutes} minute{'' if minutes == 1 else 's'}."
            )
            status = 429
        elif response.status_code == 401 and _challenge(response) != "APIKey":
            error = "Wrong username or password."
        else:
            app.logger.error("Login failed: backend returned %s: %s", response.status_code, response.text)
            error = "Login is unavailable: the backend rejected the request. Check the server logs."
            status = 503
    return render_template("login.html", next=next_url, username=username, error=error), status


@app.route("/logout", methods=["POST"])
def logout():
    # Revoke the token on the backend too, so a copy of it stops working.
    # Logging out locally still happens if the backend can't be reached.
    try:
        _api("POST", "/auth/logout")
    except requests.RequestException:
        app.logger.warning("Could not revoke the token on the backend", exc_info=True)
    session.clear()
    return redirect(url_for("login"))


@app.template_filter()
def format_datetime(value, format="medium"):
    if value is None:
        return ""
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if format == "full":
        format = "EEEE, d. MMMM y 'at' HH:mm"
    elif format == "medium":
        format = "dd/MM/y HH:mm:ss"
    return babel.dates.format_datetime(value, format)


_ISO_DATETIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?$")


@app.template_filter()
def stats_value(value):
    """A stats cell: times formatted like event timestamps, numbers grouped,
    nested values as JSON, missing values as a dash."""
    if value is None:
        return "–"
    if isinstance(value, bool) or isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int):
        return "{:,}".format(value)
    if isinstance(value, float):
        return "{:,.2f}".format(value).rstrip("0").rstrip(".")
    if isinstance(value, str) and _ISO_DATETIME.match(value):
        return format_datetime(value)
    return value


@app.template_filter()
def pretty_json(value):
    # Unlike Jinja's tojson, this doesn't turn &, <, > and ' into \uXXXX
    # escapes; autoescaping still makes the output safe inside HTML.
    return json.dumps(value, indent=4, ensure_ascii=False)


def _error(message: str):
    # Rendered with status 200 on purpose: htmx only swaps 2xx responses into
    # the page by default, and the message should replace the results table.
    return render_template("partials/error.html", message=message)


def _backend_detail(response: requests.Response) -> str | None:
    try:
        detail = response.json().get("detail")
    except (ValueError, AttributeError):
        return None
    return detail if isinstance(detail, str) else None


@app.route("/events/search", methods=["GET"])
def search_events():
    query = (request.args.get("query") or "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    params = {"limit": PAGE_SIZE, "offset": (page - 1) * PAGE_SIZE}
    try:
        if query:
            response = _api("GET", "/events/search", params={"query": query, **params})
        else:
            # No query: every event, newest first.
            response = _api("GET", "/events", params=params)
    except requests.RequestException:
        app.logger.exception("Request to the backend failed")
        return _error(f"Could not reach the Mini SIEM backend at {API_URL}.")

    if response.status_code == 400:
        return _error(_backend_detail(response) or "The query is invalid.")
    if response.status_code == 401 and _challenge(response) == "Bearer":
        return _session_expired()
    if response.status_code in (401, 503):
        app.logger.error("Backend refused the API key: %s", response.text)
        return _error("The backend refused this frontend's API key. Check MINI_SIEM_API_KEY on both.")
    if not response.ok:
        app.logger.error("Backend returned %s: %s", response.status_code, response.text)
        return _error(f"The backend returned an error ({response.status_code}).")

    result = response.json()
    total = result["total"]
    first = (page - 1) * PAGE_SIZE + 1
    pages = dict(
        total=total,
        first=first,
        prev_url=url_for("search_events", query=query, page=page - 1) if page > 1 else None,
        next_url=(
            url_for("search_events", query=query, page=page + 1)
            if page * PAGE_SIZE < total
            else None
        ),
    )
    if "columns" in result:  # a `| stats` query: grouped rows
        rows = result["rows"]
        return render_template(
            "partials/stats_table.html",
            columns=result["columns"],
            rows=zip(rows, result.get("row_queries") or [None] * len(rows)),
            count=len(rows),
            last=first + len(rows) - 1,
            prev_label="← Previous",
            next_label="Next →",
            **pages,
        )
    events = result["items"]
    return render_template(
        "partials/events_table.html",
        events=events,
        last=first + len(events) - 1,
        **pages,
    )


@app.route("/", methods=["GET"])
def index():
    return redirect(url_for("search"))


@app.route("/search", methods=["GET"])
def search():
    # ?query= prefills the box (and runs it): drill-down links from stats rows.
    return render_template("search.html", query=request.args.get("query", ""))


# Alerts and rules pages register their routes on `app`.
from mini_siem_frontend import views_rules  # noqa: E402, F401


def main():
    # Debug mode (and the debug toolbar) only when FLASK_DEBUG=1 is set.
    app.run(debug=os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true"))


if __name__ == "__main__":
    main()
