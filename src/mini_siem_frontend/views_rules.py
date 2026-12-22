"""Pages for alerts and detection rules (backend: /alerts and /rules).

Plain HTML forms that POST and redirect back with a message, except the
backtest, which htmx shows under the rule form without saving anything.
"""

import requests
from flask import flash, redirect, render_template, request, url_for

from mini_siem_frontend import API_URL, _api, _challenge, _session_expired, app, htmx

ALERTS_PAGE_SIZE = 25
SEVERITIES = ["low", "medium", "high", "critical"]
STATUS_TABS = {
    "active": ["open", "acknowledged"],
    "open": ["open"],
    "acknowledged": ["acknowledged"],
    "closed": ["closed"],
    "all": [],
}


class BackendError(Exception):
    """The backend couldn't be used: shown instead of the page."""


class SessionExpired(Exception):
    pass


@app.errorhandler(BackendError)
def _backend_error(exc):
    if htmx:
        return render_template("partials/error.html", message=str(exc))
    return render_template("backend_error.html", message=str(exc)), 502


@app.errorhandler(SessionExpired)
def _expired(_exc):
    return _session_expired()


def _backend(method: str, path: str, **kwargs) -> requests.Response:
    """Calls the backend; problems that aren't about the request itself
    (unreachable, wrong API key, expired login, server error) raise."""
    try:
        response = _api(method, path, **kwargs)
    except requests.RequestException as exc:
        app.logger.exception("Request to the backend failed")
        raise BackendError(f"Could not reach the Mini SIEM backend at {API_URL}.") from exc
    if response.status_code == 401 and _challenge(response) == "Bearer":
        raise SessionExpired()
    if response.status_code in (401, 503):
        app.logger.error("Backend refused the API key: %s", response.text)
        raise BackendError("The backend refused this frontend's API key. Check MINI_SIEM_API_KEY on both.")
    if response.status_code >= 500:
        app.logger.error("Backend returned %s: %s", response.status_code, response.text)
        raise BackendError(f"The backend returned an error ({response.status_code}).")
    return response


def _problem(response: requests.Response) -> str:
    """The backend's explanation of a 4xx, as one line."""
    try:
        detail = response.json().get("detail")
    except (ValueError, AttributeError):
        detail = None
    if isinstance(detail, str):
        return detail
    if isinstance(detail, list):  # validation errors
        parts = []
        for err in detail:
            field = (err.get("loc") or ["?"])[-1]
            parts.append(f"{field}: {err.get('msg', 'invalid')}".replace("Value error, ", ""))
        return "; ".join(parts)
    return f"The backend refused this ({response.status_code})."


# Alerts -----------------------------------------------------------------------


@app.route("/alerts", methods=["GET"])
def alerts():
    tab = request.args.get("status", "active")
    if tab not in STATUS_TABS:
        tab = "active"
    page = max(1, request.args.get("page", 1, type=int))
    rule_id = request.args.get("rule_id", type=int)
    params = {"status": STATUS_TABS[tab], "limit": ALERTS_PAGE_SIZE, "offset": (page - 1) * ALERTS_PAGE_SIZE}
    if rule_id:
        params["rule_id"] = rule_id
    result = _backend("GET", "/alerts", params=params).json()
    rule_names = {r["id"]: r["name"] for r in _backend("GET", "/rules").json()}

    def link(**changes):
        args = {"status": tab, "rule_id": rule_id, "page": page} | changes
        return url_for("alerts", **{k: v for k, v in args.items() if v not in (None, "")})

    total = result["total"]
    return render_template(
        "alerts.html",
        alerts=result["items"],
        total=total,
        tab=tab,
        tabs=list(STATUS_TABS),
        rule_id=rule_id,
        rule_name=rule_names.get(rule_id) if rule_id else None,
        link=link,
        first=(page - 1) * ALERTS_PAGE_SIZE + 1,
        prev_url=link(page=page - 1) if page > 1 else None,
        next_url=link(page=page + 1) if page * ALERTS_PAGE_SIZE < total else None,
        prev_label="← Newer",
        next_label="Older →",
        here=request.full_path.rstrip("?"),
        plain_pager=True,
    )


@app.route("/alerts/<int:alert_id>/status", methods=["POST"])
def alert_status(alert_id: int):
    status = request.form.get("status", "")
    response = _backend("PATCH", f"/alerts/{alert_id}", json={"status": status})
    if response.ok:
        flash(f"Alert {alert_id} is now {status}.")
    else:
        flash(f"Couldn't change alert {alert_id}: {_problem(response)}", "error")
    return redirect(_back_to(url_for("alerts")))


def _back_to(default: str) -> str:
    target = request.form.get("next", "")
    if target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return default


# Rules ------------------------------------------------------------------------


@app.route("/rules", methods=["GET"])
def rules():
    return render_template("rules.html", rules=_backend("GET", "/rules").json())


def _form_rule() -> dict:
    form = request.form
    return {
        "name": form.get("name", "").strip(),
        "description": form.get("description", "").strip(),
        "query": form.get("query", "").strip(),
        "severity": form.get("severity", "medium"),
        "interval": form.get("interval", "").strip() or "5m",
        "window": form.get("window", "").strip() or None,
        "enabled": form.get("enabled") == "on",
    }


def _rule_form(rule: dict, rule_id: int | None = None, error: str | None = None, status: int = 200):
    return render_template(
        "rule_form.html", rule=rule, rule_id=rule_id, error=error, severities=SEVERITIES
    ), status


@app.route("/rules/new", methods=["GET", "POST"])
def new_rule():
    if request.method == "GET":
        draft = {"name": "", "description": "", "query": request.args.get("query", ""),
                 "severity": "medium", "interval": "5m", "window": None, "enabled": True}
        return _rule_form(draft)
    rule = _form_rule()
    response = _backend("POST", "/rules", json=rule)
    if not response.ok:
        return _rule_form(rule, error=_problem(response), status=400)
    flash(f"Rule “{rule['name']}” created. It looks at events from now on.")
    return redirect(url_for("rules"))


@app.route("/rules/<int:rule_id>/edit", methods=["GET", "POST"])
def edit_rule(rule_id: int):
    if request.method == "GET":
        response = _backend("GET", f"/rules/{rule_id}")
        if response.status_code == 404:
            flash("That rule doesn't exist any more.", "error")
            return redirect(url_for("rules"))
        return _rule_form(response.json(), rule_id)
    rule = _form_rule()
    response = _backend("PATCH", f"/rules/{rule_id}", json=rule)
    if not response.ok:
        return _rule_form(rule, rule_id, error=_problem(response), status=400)
    flash(f"Rule “{rule['name']}” saved.")
    return redirect(url_for("rules"))


@app.route("/rules/test", methods=["POST"])
def test_rule():
    """The backtest, for the rule form's Test button (htmx)."""
    rule = _form_rule()
    body = {"query": rule["query"], "interval": rule["interval"], "window": rule["window"]}
    response = _backend("POST", "/rules/backtest", json=body)
    if not response.ok:
        return render_template("partials/error.html", message=_problem(response))
    return render_template("partials/backtest.html", result=response.json(), rule=rule)


@app.route("/rules/<int:rule_id>/run", methods=["POST"])
def run_rule(rule_id: int):
    response = _backend("POST", f"/rules/{rule_id}/run")
    if response.ok:
        raised = len(response.json())
        flash(f"Ran the rule: {raised} new alert{'' if raised == 1 else 's'}.")
    else:
        flash(f"The rule failed: {_problem(response)}", "error")
    return redirect(url_for("rules"))


@app.route("/rules/<int:rule_id>/enabled", methods=["POST"])
def toggle_rule(rule_id: int):
    enabled = request.form.get("enabled") == "on"
    response = _backend("PATCH", f"/rules/{rule_id}", json={"enabled": enabled})
    if response.ok:
        flash(f"Rule “{response.json()['name']}” {'enabled' if enabled else 'disabled'}.")
    else:
        flash(_problem(response), "error")
    return redirect(url_for("rules"))


@app.route("/rules/<int:rule_id>/delete", methods=["POST"])
def delete_rule(rule_id: int):
    response = _backend("DELETE", f"/rules/{rule_id}")
    if response.ok:
        flash("Rule deleted, with its alerts.")
    else:
        flash(_problem(response), "error")
    return redirect(url_for("rules"))
