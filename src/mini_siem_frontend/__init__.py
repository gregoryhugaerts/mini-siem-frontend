import json
import os
import secrets
from datetime import datetime

import babel.dates
import requests
from flask import Flask, redirect, render_template, request, url_for
from flask_debugtoolbar import DebugToolbarExtension
from flask_htmx import HTMX

app = Flask(__name__)
# Set MINI_SIEM_SECRET_KEY to keep sessions valid across restarts; otherwise a
# random key is generated each time the process starts.
app.config["SECRET_KEY"] = os.environ.get("MINI_SIEM_SECRET_KEY") or secrets.token_hex(32)
app.config["TEMPLATES_AUTO_RELOAD"] = True
htmx = HTMX(app)
# The toolbar only switches on when the app runs in debug mode.
toolbar = DebugToolbarExtension(app)

# The backend can run on another machine: point MINI_SIEM_API_URL at it,
# e.g. MINI_SIEM_API_URL=http://10.0.0.2:8000
API_URL = os.environ.get("MINI_SIEM_API_URL", "http://localhost:8000").rstrip("/")
API_TIMEOUT = float(os.environ.get("MINI_SIEM_API_TIMEOUT", "10"))
PAGE_SIZE = int(os.environ.get("MINI_SIEM_PAGE_SIZE", "50"))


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
    if not query:
        return _error('Enter a query, for example: data.src_ip = "10.0.0.5"')
    page = max(1, request.args.get("page", 1, type=int))
    try:
        response = requests.get(
            f"{API_URL}/events/search",
            params={"query": query, "limit": PAGE_SIZE, "offset": (page - 1) * PAGE_SIZE},
            timeout=API_TIMEOUT,
        )
    except requests.RequestException:
        app.logger.exception("Request to the backend failed")
        return _error(f"Could not reach the Mini SIEM backend at {API_URL}.")

    if response.status_code == 400:
        return _error(_backend_detail(response) or "The query is invalid.")
    if not response.ok:
        app.logger.error("Backend returned %s: %s", response.status_code, response.text)
        return _error(f"The backend returned an error ({response.status_code}).")

    result = response.json()
    events = result["items"]
    total = result["total"]
    first = (page - 1) * PAGE_SIZE + 1
    return render_template(
        "partials/events_table.html",
        events=events,
        total=total,
        first=first,
        last=first + len(events) - 1,
        prev_url=url_for("search_events", query=query, page=page - 1) if page > 1 else None,
        next_url=(
            url_for("search_events", query=query, page=page + 1)
            if page * PAGE_SIZE < total
            else None
        ),
    )


@app.route("/", methods=["GET"])
def index():
    return redirect(url_for("search"))


@app.route("/search", methods=["GET"])
def search():
    return render_template("search.html")


def main():
    # Debug mode (and the debug toolbar) only when FLASK_DEBUG=1 is set.
    app.run(debug=os.environ.get("FLASK_DEBUG", "").lower() in ("1", "true"))


if __name__ == "__main__":
    main()
