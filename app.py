"""Flask entry point for routes."""

import hmac
import math
import time
from dataclasses import asdict
from functools import wraps

from flask import (
    Flask,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import config
import db
import detector
import file_scanner
import integrations
import redteam
from ratelimit import RequestLimiter, login_limiter

app = Flask(__name__)
app.secret_key = config.SECRET_KEY
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")
app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_BYTES + 64 * 1024
db.init_db()
api_scan_limiter = RequestLimiter(
    config.PROMPTGUARD_API_MAX_REQUESTS, config.PROMPTGUARD_API_WINDOW_SECONDS)
file_scan_limiter = RequestLimiter(max_requests=5, window_seconds=60)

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


def scan_input(read_department=False):
    """Read either the existing JSON prompt contract or a prompt plus one uploaded file."""
    attachment_name = None
    file_findings = []
    if request.mimetype == "multipart/form-data":
        prompt = request.form.get("prompt", "")
        department = request.form.get("department", "general")
        upload = request.files.get("file")
        if not isinstance(prompt, str):
            return "", "", None, [], bad("Prompt must be text.")
        if len(prompt.strip()) > config.MAX_PROMPT_CHARS:
            return "", "", None, [], bad(
                f"Prompt is too long (max {config.MAX_PROMPT_CHARS} characters).")
        if read_department and not isinstance(department, str):
            return "", "", None, [], bad("Department must be text.")

        text_parts = [prompt.strip()] if prompt.strip() else []
        if upload and upload.filename:
            try:
                scanned_file = file_scanner.scan_uploaded_file(upload.filename, upload.stream)
            except file_scanner.OCRUnavailable as exc:
                return "", "", None, [], bad(str(exc), 503)
            except file_scanner.FileScanError as exc:
                return "", "", None, [], bad(str(exc))
            text_parts.append(scanned_file.text)
            file_findings = [asdict(finding) for finding in scanned_file.findings]
            attachment_name = upload.filename.replace("\\", "/").rsplit("/", 1)[-1]
        if not text_parts:
            return "", "", None, [], bad("Provide a prompt or upload a file.")
        text = "\n\n".join(text_parts)
        if len(text) > config.MAX_DOCUMENT_CHARS:
            return "", "", None, [], bad(
                f"Combined prompt and file text exceeds the {config.MAX_DOCUMENT_CHARS}-character limit.")
        department = (department or "general").strip()[:40] if read_department else "n8n"
        return text, department, attachment_name, file_findings, None

    text, error = api_prompt()
    if error:
        return "", "", None, [], error
    department = "general"
    if read_department:
        data = request.get_json(silent=True)
        department = data.get("department", "general")
        if not isinstance(department, str):
            return "", "", None, [], bad("Department must be text.")
        department = (department or "general").strip()[:40]
    return text, department, attachment_name, file_findings, None


def file_scan_rate_limited():
    retry_after = file_scan_limiter.consume(request.remote_addr or "unknown")
    if not retry_after:
        return None
    response, status = bad("File scan rate limit exceeded. Try again shortly.", 429)
    response.headers["Retry-After"] = str(retry_after)
    return response, status


@app.errorhandler(413)
def request_too_large(_error):
    return bad("Upload is too large. Files are limited to 10 MB.", 413)


def admin_required(view):
    """Protects admin pages (redirect to login) and admin APIs (401 JSON)."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not session.get("admin"):
            if request.method != "GET" or request.path in ("/events", "/policy", "/monitor/data"):
                return bad("Please log in as admin.", 401)
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def _record_chat_monitor(started, status, scan=None, output_scan=None, provider=None, model=None):
    input_scan = scan or {}
    output_result = output_scan or {}
    categories = sorted(
        set(input_scan.get("categories", []))
        | set(output_result.get("categories", []))
    )
    return db.insert_chat_monitor(
        duration_ms=max(0, int((time.perf_counter() - started) * 1000)),
        status=status,
        input_event_id=input_scan.get("event_id"),
        output_event_id=output_result.get("event_id"),
        input_decision=input_scan.get("decision"),
        output_decision=output_result.get("decision"),
        provider=provider,
        model=model,
        input_score=input_scan.get("score"),
        output_score=output_result.get("score"),
        categories=categories)

@app.get("/")
def index():
    return render_template("index.html", max_chars=config.MAX_PROMPT_CHARS,
                           max_document_chars=config.MAX_DOCUMENT_CHARS)

@app.post("/scan")
def scan():
    if request.mimetype == "multipart/form-data":
        limited = file_scan_rate_limited()
        if limited:
            return limited
    text, department, attachment_name, file_findings, error = scan_input(read_department=True)
    if error:
        return error
    try:
        if file_findings:
            result = detector.analyze(text, department, file_findings=file_findings)
        else:
            result = detector.analyze(text, department)
        if attachment_name:
            result.update({"attachment_name": attachment_name, "scanned_text": text})
        return jsonify(result)
    except Exception:
        app.logger.exception("scan failed")
        return bad("Something went wrong while scanning. Please try again.", 500)

@app.post("/api/scan")
@api_key_required
def api_scan():
    if request.mimetype == "multipart/form-data":
        limited = file_scan_rate_limited()
        if limited:
            return limited
    text, _department, attachment_name, file_findings, error = scan_input()
    if error:
        return error

    try:
        if file_findings:
            result = detector.analyze(text, department="n8n", file_findings=file_findings)
        else:
            result = detector.analyze(text, department="n8n")
        if attachment_name:
            result.update({"attachment_name": attachment_name, "scanned_text": text})
        return jsonify(result)
    except Exception:
        app.logger.exception("API scan failed")
        return bad("Something went wrong while scanning. Please try again.", 500)

@app.post("/api/chat")
@api_key_required
def api_chat():
    text, error = api_prompt()
    if error:
        return error

    started = time.perf_counter()
    scan = None
    output_scan = None
    provider = None
    model = None
    try:
        scan = detector.analyze(text, department="n8n")
        if scan["decision"] != "allow":
            _record_chat_monitor(started, "blocked_input", scan=scan)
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
        provider = generated["provider"]
        model = generated.get("model")
        output_scan = detector.analyze_model_output(generated["answer"])
        if output_scan["decision"] != "allow":
            _record_chat_monitor(started, "blocked_output", scan=scan,
                                 output_scan=output_scan, provider=provider, model=model)
            return jsonify({
                "event_id": scan["event_id"],
                "decision": "block",
                "input_decision": scan["decision"],
                "output_decision": output_scan["decision"],
                "output_event_id": output_scan["event_id"],
                "score": output_scan["score"],
                "categories": output_scan["categories"],
                "answer": "PromptGuard withheld the model response because it did not pass output scanning.",
                "provider": None,
            })
        _record_chat_monitor(started, "completed", scan=scan, output_scan=output_scan,
                             provider=provider, model=model)
        return jsonify({
            "event_id": scan["event_id"],
            "decision": scan["decision"],
            "score": scan["score"],
            "categories": scan["categories"],
            "answer": generated["answer"],
            "provider": generated["provider"],
        })
    except integrations.IntegrationError as exc:
        try:
            _record_chat_monitor(started, "provider_error", scan=scan,
                                 output_scan=output_scan, provider=provider, model=model)
        except Exception:
            app.logger.exception("Could not record API chat monitoring event")
            return bad("The request failed and could not be recorded.", 500)
        app.logger.warning("API chat model failed: %s", exc)
        return bad("The configured model service could not generate a response.", 502)
    except Exception:
        app.logger.exception("API chat failed")
        try:
            _record_chat_monitor(started, "error", scan=scan,
                                 output_scan=output_scan, provider=provider, model=model)
        except Exception:
            app.logger.exception("Could not record API chat monitoring event")
        return bad("Something went wrong while handling the chat request.", 500)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        client = request.remote_addr or "unknown"
        wait = login_limiter.retry_after(client)
        if wait:
            app.logger.warning("Login locked out for %s (%ss left)", client, wait)
            minutes = math.ceil(wait / 60)
            unit = "minute" if minutes == 1 else "minutes"
            resp = make_response(
                render_template(
                    "login.html",
                    error=f"Too many failed attempts. Try again in about {minutes} {unit}.",
                ),
                429,
            )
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
            if left <= 2:
                unit = "attempt" if left == 1 else "attempts"
                error = f"Incorrect password. {left} {unit} left."
            else:
                error = "Incorrect password."
            if left == 0:
                error = "Incorrect password. Too many failed attempts, so login is paused for a while."
    return render_template("login.html", error=error)

@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.get("/dashboard")
@admin_required
def dashboard():
    return render_template("dashboard.html")

@app.get("/monitor")
@admin_required
def monitor_page():
    return render_template("monitor.html")

@app.get("/monitor/data")
@admin_required
def monitor_data():
    return jsonify(db.chat_monitor_data())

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
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return bad("Expected a JSON object.")
    status = data.get("status")
    if status not in VALID_STATUS:
        return bad("Invalid status.")
    db.update_event_status(event_id, status)
    return jsonify({"ok": True})

@app.route("/policy", methods=["GET", "POST"])
@admin_required
def policy():
    if request.method == "POST":
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return bad("Expected a JSON object.")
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
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return bad("Expected a JSON object.")
    try:
        if "case" in data:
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
