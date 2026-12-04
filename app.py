"""Flask entry point: routes only. Logic lives in detector.py, data in db.py, services in integrations.py."""
import hmac
from functools import wraps
import math
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, make_response
import config, db, detector, integrations, redteam
from ratelimit import RequestLimiter, login_limiter

app = Flask(__name__)
app.secret_key = config.SECRET_KEY
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
db.init_db()
api_scan_limiter = RequestLimiter(
    config.PROMPTGUARD_API_MAX_REQUESTS, config.PROMPTGUARD_API_WINDOW_SECONDS)

VALID_STATUS = {"open", "reviewed", "false_positive"}

def bad(msg, code=400):
    return jsonify({"error": msg}), code

def api_key_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not config.PROMPTGUARD_API_KEY:
            return bad("API scanning is not configured.", 503)

        authorization = request.headers.get("Authorization", "")
        scheme, separator, supplied_key = authorization.partition(" ")
        if (not separator or scheme.lower() != "bearer" or
                not hmac.compare_digest(supplied_key.strip().encode(),
                                        config.PROMPTGUARD_API_KEY.encode())):
            return bad("Missing or invalid API key.", 401)

        retry_after = api_scan_limiter.consume("promptguard-api")
        if retry_after:
            response, status = bad("API rate limit exceeded. Try again shortly.", 429)
            response.headers["Retry-After"] = str(retry_after)
            return response, status
        return view(*args, **kwargs)
    return wrapper

def api_prompt():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, bad("Expected a JSON object.")
    prompt = data.get("prompt")
    if not isinstance(prompt, str) or not prompt.strip():
        return None, bad("Please provide a non-empty prompt.")
    text = prompt.strip()
    if len(text) > config.MAX_PROMPT_CHARS:
        return None, bad(f"Prompt is too long (max {config.MAX_PROMPT_CHARS} characters).")
    return text, None

def admin_required(view):
    """Protects admin pages (redirect to login) and admin APIs (401 JSON)."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            if request.method != "GET" or request.path in ("/events", "/policy"):
                return bad("Please log in as admin.", 401)
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper

# ---------- public pages ----------
@app.get("/")
def index():
    return render_template("index.html", max_chars=config.MAX_PROMPT_CHARS)

@app.post("/scan")
def scan():
    data = request.get_json(silent=True) or {}
    text = (data.get("prompt") or "").strip()
    dept = (data.get("department") or "general").strip()[:40]
    if not text:
        return bad("Please enter a prompt to scan.")
    if len(text) > config.MAX_PROMPT_CHARS:
        return bad(f"Prompt is too long (max {config.MAX_PROMPT_CHARS} characters).")
    try:
        return jsonify(detector.analyze(text, dept))
    except Exception:
        app.logger.exception("scan failed")
        return bad("Something went wrong while scanning. Please try again.", 500)

@app.post("/api/scan")
@api_key_required
def api_scan():
    text, error = api_prompt()
    if error:
        return error

    try:
        return jsonify(detector.analyze(text, department="n8n"))
    except Exception:
        app.logger.exception("API scan failed")
        return bad("Something went wrong while scanning. Please try again.", 500)

@app.post("/api/chat")
@api_key_required
def api_chat():
    text, error = api_prompt()
    if error:
        return error

    try:
        scan = detector.analyze(text, department="n8n")
        if scan["decision"] != "allow":
            return jsonify({
                "event_id": scan["event_id"],
                "decision": scan["decision"],
                "score": scan["score"],
                "categories": scan["categories"],
                "answer": (
                    f"PromptGuard did not allow this prompt "
                    f"(decision: {scan['decision']}, score: {scan['score']}); "
                    "it was not sent to the model."
                ),
                "provider": None,
            })

        generated = integrations.generate_response(text)
        return jsonify({
            "event_id": scan["event_id"],
            "decision": scan["decision"],
            "score": scan["score"],
            "categories": scan["categories"],
            "answer": generated["answer"],
            "provider": generated["provider"],
        })
    except integrations.IntegrationError as exc:
        app.logger.warning("API chat model failed: %s", exc)
        return bad("The configured model service could not generate a response.", 502)
    except Exception:
        app.logger.exception("API chat failed")
        return bad("Something went wrong while handling the chat request.", 500)

# ---------- auth ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        client = request.remote_addr or "unknown"
        wait = login_limiter.retry_after(client)
        if wait:                                          # locked out: do not even check the password
            app.logger.warning("Login locked out for %s (%ss left)", client, wait)
            minutes = math.ceil(wait / 60)
            resp = make_response(render_template("login.html",
                error=f"Too many failed attempts. Try again in about {minutes} minute{'s' if minutes != 1 else ''}."), 429)
            resp.headers["Retry-After"] = str(wait)
            return resp
        supplied = request.form.get("password", "")
        if not config.ADMIN_PASSWORD:
            error = "Admin login is not configured (set ADMIN_PASSWORD in .env)."
        elif hmac.compare_digest(supplied.encode(), config.ADMIN_PASSWORD.encode()):
            login_limiter.reset(client)
            session.clear()
            session["admin"] = True
            return redirect(url_for("dashboard"))
        else:
            login_limiter.record_failure(client)
            left = login_limiter.attempts_left(client)
            error = "Incorrect password." + (f" {left} attempt{'s' if left != 1 else ''} left." if left <= 2 else "")
            if left == 0:
                error = "Incorrect password. Too many failed attempts, so login is paused for a while."
    return render_template("login.html", error=error)

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

# ---------- admin pages and APIs ----------
@app.get("/dashboard")
@admin_required
def dashboard():
    return render_template("dashboard.html")

@app.get("/events")
@admin_required
def events():
    return jsonify({"events": db.list_events(), "stats": db.stats(), "charts": db.chart_data()})

@app.get("/events/<int:event_id>/explanation")
@admin_required
def event_explanation(event_id):
    explanation = db.get_event_explanation(event_id)
    if explanation is None:
        return bad("Event not found.", 404)
    return jsonify(explanation)

@app.post("/events/<int:event_id>/status")
@admin_required
def set_status(event_id):
    status = (request.get_json(silent=True) or {}).get("status")
    if status not in VALID_STATUS:
        return bad("Invalid status.")
    db.update_event_status(event_id, status)
    return jsonify({"ok": True})

@app.route("/policy", methods=["GET", "POST"])
@admin_required
def policy():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        try:
            block, flag = int(data["block_threshold"]), int(data["flag_threshold"])
        except (KeyError, ValueError, TypeError):
            return bad("Thresholds must be whole numbers.")
        if not (0 <= flag < block <= 100):
            return bad("Flag threshold must be lower than block threshold (0-100).")
        if data.get("fail_mode") not in {"open", "closed"}:
            return bad("Fail mode must be 'open' or 'closed'.")
        db.update_setting("block_threshold", block)
        db.update_setting("flag_threshold", flag)
        db.update_setting("fail_mode", data["fail_mode"])
    return jsonify(db.get_settings())

@app.get("/redteam")
@admin_required
def redteam_page():
    return render_template("redteam.html", case_count=len(redteam.TEST_CASES), stats=db.redteam_stats())

@app.post("/redteam/run")
@admin_required
def run_redteam():
    data = request.get_json(silent=True) or {}
    try:
        if "case" in data:                                   # the page runs one test at a time to show progress
            try:
                index = int(data["case"])
            except (ValueError, TypeError):
                return bad("Invalid test number.")
            if not 0 <= index < len(redteam.TEST_CASES):
                return bad("Unknown test number.")
            return jsonify({"results": [redteam.run_case(index)], "total": len(redteam.TEST_CASES)})
        results = redteam.run_all()
        return jsonify({
            "results": results,
            "total": len(redteam.TEST_CASES),
            "stats": db.redteam_stats(),
        })
    except Exception:
        app.logger.exception("red-team run failed")
        return bad("The red-team run failed. Check the terminal running the app for details.", 500)

if __name__ == "__main__":
    app.run(debug=config.DEBUG, port=getattr(config, "PORT", 5000))
