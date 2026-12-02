"""Application tier: layered detection pipeline + policy engine."""
import logging, re, unicodedata
import db, integrations
from integrations import IntegrationError

log = logging.getLogger("gateway")

ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}

def heuristic_scan(text):
    """Layer 1: fast local rules. Returns (score 0-100, categories)."""
    score, cats = 0, set()
    normalized = unicodedata.normalize("NFKC", text)
    if any(ch in ZERO_WIDTH for ch in text):
        score += 25; cats.add("hidden_characters")
    for rule in db.get_rules():
        if re.search(rule["pattern"], normalized, re.I):
            score += rule["weight"]; cats.add(rule["category"])
    if re.search(r"[A-Za-z0-9+/]{60,}={0,2}", text):
        score += 15; cats.add("encoded_payload")
    return min(score, 100), cats

def decide(final_score, settings):
    if final_score >= int(settings["block_threshold"]): return "block"
    if final_score >= int(settings["flag_threshold"]):  return "flag"
    return "allow"

def analyze(text, department="general"):
    """Runs all layers and applies the policy. Degrades gracefully if a service is down."""
    settings = db.get_settings()
    h_score, cats = heuristic_scan(text)
    ai_score, degraded, ai_reason, ai_provider = None, False, "", None
    failed = []

    try:                                           # Layer 2: LLM classifier
        ai = integrations.ai_classify(text)
        ai_reason = ai["reason"]
        ai_score = ai["confidence"]                        # graded risk 0-100
        ai_provider = ai["provider"]
        if ai["injection"]:
            cats.add(ai["category"])
    except IntegrationError as exc:
        degraded = True
        failed.append("ai_classifier")
        log.warning("AI classifier failed: %s", exc)       # real reason goes to the server terminal, not the page

    url_flag = 0                                   # Layer 3: URL reputation
    for url in integrations.extract_urls(text):
        try:
            if integrations.check_url_virustotal(url):
                url_flag = 1; cats.add("malicious_url")
        except IntegrationError as exc:
            degraded = True
            log.warning("VirusTotal failed: %s", exc)
            if "virustotal" not in failed:
                failed.append("virustotal")

    final = max(h_score, ai_score or 0)
    if url_flag: final = max(final, 80)
    decision = decide(final, settings)
    if degraded and decision == "allow" and settings["fail_mode"] == "closed" and final >= 20:
        decision = "flag"                          # fail-closed: don't silently allow when blind

    event_id = db.insert_event(
        department=department, prompt_preview=text[:200], heuristic_score=h_score,
        ai_score=ai_score, url_flag=url_flag, final_score=final, decision=decision,
        categories=sorted(cats), degraded=degraded)

    if decision == "block":
        integrations.send_slack_alert(
            f":rotating_light: Blocked prompt from *{department}* (score {final}, {', '.join(sorted(cats))}). Event #{event_id}")

    return {"event_id": event_id, "decision": decision, "score": final,
            "categories": sorted(cats), "degraded": degraded, "reason": ai_reason,
            "failed_services": failed, "url_flagged": bool(url_flag), "ai_provider": ai_provider}
