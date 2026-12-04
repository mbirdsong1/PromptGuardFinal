AI Gateway: Prompt Injection Firewall

A Flask web app that screens prompts before they reach a company's AI tools. Each prompt is scored by three layers
(local rules, an AI classifier, and a URL reputation check) and a policy engine allows, flags, or blocks it.
Security teams get a dashboard, an audit log, Slack alerts, and a built in red team page that shows an unprotected bot
leaking a fake secret versus the same attacks stopped by the gateway.

No detector is perfect. This is defense in depth that reduces risk and creates an audit trail, not a guarantee.

## Features
- Three layer detection pipeline with admin-editable thresholds and fail open / fail closed behavior
- Admin login, dashboard with Chart.js charts, event review workflow (open / reviewed / false positive), and per event verdict explanations
- Red team page comparing an unprotected demo bot with the gateway, using direct, indirect, hypothetical, and reformatted
  passcode requests alongside broader attacks and benign controls. Overall no-leak and gateway stop rates are
  calculated from stored attack runs (controls excluded).
- SQLite storage (create, read, update), VirusTotal URL checks, Slack alerts, AI classification

## Test Features
- Check_ai tests API for both openai and StudioLM
- Smoke_test tests working rejection rules, block thresholds, URL detection and general program functionality.

## Install and run
1. Install Python 3.10+.
2. `python -m venv venv`, then activate it (`venv\Scripts\activate` on Windows, `source venv/bin/activate` on Mac/Linux).
3. `pip install -r requirements.txt`
4. Copy `.env.example` to `.env` and fill in the values below.
5. `python app.py`, then open http://127.0.0.1:5000 (or the port set in `PORT`)

## Environment variables
| Name | Purpose |
|---|---|
| `FLASK_SECRET_KEY` | Signs session cookies. Generate: `python -c "import secrets; print(secrets.token_hex(32))"` |
| `PROMPTGUARD_API_KEY` | Bearer key required by server-to-server `/api/scan` and `/api/chat`. Generate: `python -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `PORT` | Port the app listens on (default `5000`, allowed 1024-65535) |
| `FLASK_DEBUG` | `1` enables debug mode locally; keep `0` otherwise |
| `ADMIN_PASSWORD` | Password for the admin pages |
| `COURSE_API_KEY` | API key from the key generator (exchanged for an OpenAI key by the course server) |
| `MOTHERSHIP_URL`, `MOTHERSHIP_KEY_PATH` | Course server address and key route  |
| `OPENAI_BASE_URL`, `OPENAI_MODEL` | OpenAI endpoint and preferred model (fallbacks built in) |
| `REDTEAM_MODEL` | Optional model for the unprotected demo bot only (blank uses `OPENAI_MODEL`) |
| `AI_PROVIDER` | `auto` (OpenAI first, LM Studio backup), `openai`, or `lmstudio` (local only) |
| `LMSTUDIO_BASE_URL`, `LMSTUDIO_MODEL` | Local LM Studio server (default `http://localhost:1234/v1`), blank model uses whichever is loaded |
| `VIRUSTOTAL_API_KEY` | Free VirusTotal key for URL reputation |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook for block alerts (optional) |
| `DATABASE_PATH` | SQLite file path (default `gateway.db`) |

`python check_ai.py` prints the real AI connection error if the classifier shows as degraded.

## Architecture
- Presentation: Jinja templates (`templates/`), `static/style.css`, `static/app.js`
- Application: `app.py` (routes, validation), `detector.py` (pipeline, policy), `redteam.py`
- Data: `db.py` (SQLite)
- Integrations: `integrations.py` (AI, VirusTotal, Slack). All outside calls happen server-side.

The admin dashboard's **Explain** action puts the final score first, highlights matched prompt excerpts,
and shows each excerpt's local rule weight alongside AI and malicious-URL score contributions. Only short
matched excerpts are saved with new events; older events do not have a detailed breakdown.
The scan result also re-renders the submitted prompt with flagged text highlighted; hovering or focusing a
highlight shows the matching local rule, AI classifier, or URL finding.

## Connecting n8n
PromptGuard provides two authenticated, server to server endpoints. Both accept a JSON body containing a
non-empty `prompt` string, require `Authorization: Bearer <PROMPTGUARD_API_KEY>`, and share a limit of
60 requests per minute in this app process.

| Endpoint | Behavior |
|---|---|
| `POST /api/scan` | Scans the prompt and returns the decision, score, event ID, and other scan details. It does not generate an answer. |
| `POST /api/chat` | Scans the prompt and returns the decision, score, and `answer`. Only an `allow` result is sent to the model configured in PromptGuard. `flag` and `block` return a notice without calling the model. |

### Recommended setup: PromptGuard handles the model call
This project is configured so n8n calls PromptGuard's `/api/chat`; n8n does **not** call OpenAI directly.
PromptGuard uses its server side model configuration, including the Mothership key exchange when configured.
The `COURSE_API_KEY` and any model credentials stay in PromptGuard's `.env`; n8n only needs the separate
`PROMPTGUARD_API_KEY`.

1. Set `PROMPTGUARD_API_KEY` in `.env` and restart PromptGuard. Generate a value with
   `python -c "import secrets; print(secrets.token_urlsafe(32))"`. This initial implementation uses one shared
   API key; rotate it by replacing the value and restarting PromptGuard.
2. In n8n, connect a chat trigger or webhook to an HTTP Request node.
3. Configure the HTTP Request as `POST` to `http://127.0.0.1:5000/api/chat`, replacing `5000` with PromptGuard's
   actual port (for example, `6070`).
4. Add an n8n Header Auth credential with header name `Authorization` and value
   `Bearer <PROMPTGUARD_API_KEY>`. Do not put this key in browser code or a shared workflow export.
5. Send JSON with a `prompt` field mapped to the trigger's input. The response includes `decision`, `score`,
   `answer`, and `provider`; `answer` is the model reply for `allow` and a no forward notice for `flag` or `block`.

For n8n running in Docker on the same Windows computer, use
`http://host.docker.internal:<PORT>/api/chat` instead of `127.0.0.1`.

### Optional alternative: have n8n call OpenAI directly
n8n can call OpenAI in the workflow, but that is **not the configuration described above**. For this alternative,
call `/api/scan` first, route only `decision == allow` to an n8n OpenAI node, and route `flag`/`block` to a
stop or review branch. This requires a direct OpenAI API credential stored in n8n; the Mothership `COURSE_API_KEY`
is not a direct OpenAI key and should not be placed in n8n. The current `/api/chat` workflow keeps the model call
inside PromptGuard instead.

The browser UI's existing `/scan` route remains unauthenticated; the API key protects `/api/scan` and `/api/chat`.
Use HTTPS when calling the API over a network, and do not expose the bearer key to end-user clients.

## Security notes
Secrets in `.env` (git ignored). Queries are parameterized, user text is rendered with `textContent`,
admin routes require login, and outside service failures degrade gracefully instead of crashing. A default
high-weight local rule blocks direct requests for system/developer prompts, internal configuration, credentials,
passwords, tokens, and related system details, including when phrased hypothetically. General conceptual questions
about these topics are not intended to match that disclosure rule.

## Optional: local AI backup
Run LM Studio's local server and the app falls back to it when the OpenAI route fails. It is optional, without it the app degrades to rules and URL checks only.
