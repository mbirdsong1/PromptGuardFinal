# Requirements Checklist

## Presentation Tier
- [x] Flask/Jinja templates with shared base layout (`templates/base.html`)
- [x] Custom CSS with consistent colors and typography (`static/style.css`)
- [x] Meaningful JavaScript: client-side validation, live results, charts (`static/app.js`)
- [x] Usable on computer and phone (responsive CSS)

## Application Tier
- [x] 3+ routes, including POST routes (`/scan`, `/policy`, `/events/<id>/status`, `/redteam/run`, `/login`)
- [x] Business logic in Python (`detector.py`)
- [x] Input validation and friendly error handling (`app.py`, `app.js`)

## Data Tier
- [x] SQLite persistence (`db.py`), with create, read, and update

## Configuration and Security
- [x] Secrets loaded from environment variables (`config.py`)
- [x] `.env` used locally and listed in `.gitignore`
- [x] `.env.example` provided
- [x] No external calls from JavaScript; all go through Flask

## Integration
- [x] AI classifier (class key) with a clear business purpose
- [x] VirusTotal API (bonus), Slack webhook

## GitHub and Documentation
- [ ] New GitHub repository created for this project
- [ ] Repository public or instructor added as collaborator
- [x] README.md

## Bonus
- [x] SQLite database with create/read/update
- [x] Third-party API other than AI (VirusTotal)
