AI Gateway: Prompt Injection Firewall

A Flask web app that screens prompts before they reach a company's AI tools. Each prompt is scored by three layers
(local rules, an AI classifier, and a URL reputation check) and a policy engine allows, flags, or blocks it.
Security teams get a dashboard, an audit log, Slack alerts, and a built in red team page that shows an unprotected bot
leaking a fake secret versus the same attacks stopped by the gateway.

No detector is perfect. This is defense in depth that reduces risk and creates an audit trail, not a guarantee.

## Features
- Three layer detection pipeline with admin-editable thresholds and fail open / fail closed behavior
- Admin login, dashboard with Chart.js charts, event review workflow (open / reviewed / false positive), and per event verdict explanations
- Admin-protected live LLM traffic monitor for `/api/chat`, with decisions, provider/model, latency, and errors; it stores request metadata only, not conversation text
- Red team page comparing an unprotected demo bot with the gateway, using direct, indirect, hypothetical, and reformatted
  passcode requests alongside broader attacks and benign controls. Overall no-leak and gateway stop rates are
  calculated from stored attack runs (controls excluded).
- SQLite storage (create, read, update), VirusTotal URL checks, Slack alerts, AI classification
- Browser and `/api/scan` uploads for text files, PDFs, DOCX documents, and images; extracted/OCR text and recovered image text use the same detection pipeline

## Test Features
- Check_ai tests the configured OpenAI, LM Studio, or local route
- Smoke_test tests working rejection rules, block thresholds, URL detection and general program functionality.

## Install and run
1. Install Python 3.10+.
2. `python -m venv venv`, then activate it (`venv\Scripts\activate` on Windows, `source venv/bin/activate` on Mac/Linux).
3. `pip install -r requirements.txt`
4. Copy `.env.example` to `.env` and fill in the values below.
5. `python app.py`, then open http://127.0.0.1:5000 (or the port set in `PORT`)

Image OCR requires the Tesseract OCR application in addition to the Python packages. On Windows, install Tesseract OCR and add its installation folder to `PATH`; on macOS, install it with `brew install tesseract`; on Debian or Ubuntu, install it with `sudo apt install tesseract-ocr`. Scanned PDF pages and images embedded in PDF or DOCX files use the same OCR engine.

The scanner accepts `.txt`, `.md`, `.csv`, `.json`, `.html`, `.xml`, `.pdf`, `.docx`, `.png`, `.jpg`, `.jpeg`, `.tif`, `.tiff`, `.bmp`, and `.webp` files. Uploads are processed in memory, limited to 10 MB, 20 PDF pages, and 20,000 extracted characters; file scans are limited to five per minute per client. The extracted text is checked locally and sent to the configured AI classifier in bounded chunks when that service is enabled. Event records retain only a short preview, not the full document.

File scans also report structural anomalies, including data appended after supported image formats, possible low-confidence image least-significant-bit patterns, hidden DOCX text, embedded document files, and active PDF or DOCX content. Readable text after image data is added to OCR text and scanned normally. Embedded files in PDFs and DOCX documents are reported but are not unpacked or scanned. These checks can find suspicious structures but cannot prove that a file uses steganography or is malicious.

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
| `AI_PROVIDER` | `auto` (existing OpenAI/LM Studio fallback), `openai`, `lmstudio`, or `local` (strictly local; no remote fallback) |
| `LMSTUDIO_BASE_URL`, `LMSTUDIO_MODEL` | Local LM Studio server (default `http://localhost:1234/v1`), blank model uses whichever is loaded |
| `LOCAL_BASE_URL`, `LOCAL_MODEL` | Any OpenAI-compatible local server (default `http://localhost:11434/v1`, suitable for Ollama); blank model discovers the first available chat model |
| `VIRUSTOTAL_API_KEY` | Free VirusTotal key for URL reputation |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook for block alerts (optional) |
| `DATABASE_PATH` | SQLite file path (default `gateway.db`) |

`python check_ai.py` prints the real AI connection error if the classifier shows as degraded.

## Architecture
- Presentation: Jinja templates (`templates/`), `static/style.css`, `static/app.js`
- Application: `app.py` (routes, validation), `detector.py` (pipeline, policy), `redteam.py`
- Data: `db.py` (SQLite)
- Integrations: `integrations.py` (AI, VirusTotal, Slack). All outside calls happen server-side.
- Interactive charts:
  - [Database ERD](docs/promptguard-schema.html)
  - [Architecture dependencies](docs/promptguard-dependencies.html)

The admin dashboard's **Explain** action puts the final score first, highlights matched prompt excerpts,
and shows each excerpt's local rule weight alongside AI and malicious-URL score contributions. Only short
matched excerpts are saved with new events; older events do not have a detailed breakdown.
The scan result also re-renders the submitted prompt with flagged text highlighted; hovering or focusing a
highlight shows the matching local rule, AI classifier, or URL finding.

## Connecting n8n
PromptGuard provides two authenticated, server to server endpoints. Both require
`Authorization: Bearer <PROMPTGUARD_API_KEY>` and share a limit of 60 requests per minute in this app process.
`/api/chat` accepts JSON with a non-empty `prompt`; `/api/scan` accepts that JSON format or a file upload.

| Endpoint | Behavior |
|---|---|
| `POST /api/scan` | Scans a JSON prompt or a multipart prompt/file upload and returns the decision, score, event ID, and other scan details. It does not generate an answer. |
| `POST /api/chat` | Scans the prompt and generated response. Only an `allow` input is sent to the configured model; a non-allow output is withheld and returns a block notice. |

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

To scan a document through `/api/scan`, send `multipart/form-data` with a `file` field and an optional `prompt` field; authenticate with the same bearer key. The browser scan accepts the same file types and limits.

For n8n running in Docker on the same Windows computer, use
`http://host.docker.internal:<PORT>/api/chat` instead of `127.0.0.1`.

### Monitoring routed model traffic
Open **LLM Monitor** in the Flask app after signing in. It refreshes every five seconds and shows recent
authorized `/api/chat` calls, input/output decisions, provider and reported model, latency, and errors. To
make a connection visible, configure n8n or another client to call PromptGuard's `/api/chat`; requests sent
directly to an LLM bypass Flask and cannot appear in this monitor.

The monitor is protected by the existing admin login and displays app-wide metadata. This project currently
uses one shared API key and has no customer accounts or tenant-level isolation; do not expose the monitor to
separate customers until per-customer authentication and data scoping are implemented. Prompt and response
text are not recorded in monitor rows.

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

## Local model routing
Set `AI_PROVIDER=local` and configure `LOCAL_BASE_URL` (and optionally `LOCAL_MODEL`) for an OpenAI-compatible local server. In this mode, classifier and chat requests go only to that endpoint; failure returns an error instead of falling back to a hosted provider. For LM Studio specifically, `AI_PROVIDER=lmstudio` remains available. `AI_PROVIDER=auto` preserves the existing hosted-OpenAI-first behavior with LM Studio fallback.

Generated responses are checked locally before they are returned. Detection combines exact matches against configured credentials (including the cached model key), common token formats, labeled credential values, and high-entropy token candidates. The response text and detected values are not sent to another classifier or saved in the event log; the event records a placeholder and the scan outcome. Unknown low-entropy secrets cannot be identified reliably without supplying the secret to the scanner, so this is not a guarantee against every possible credential format.
