"""Application tier: layered detection pipeline + policy engine."""
import logging, re, unicodedata
import db, integrations
from integrations import IntegrationError

log = logging.getLogger("gateway")

ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}

def _prompt_excerpt(text, start, end):
    match_end = min(end, start + 240)
    return {"start": start, "end": end,
            "before": text[max(0, start - 45):start],
            "match": text[start:match_end],
            "after": text[match_end:min(len(text), match_end + 45)],
            "truncated": end > match_end}

def _source_index_for_normalized(text, normalized_index):
    low, high = 0, len(text)
    while low < high:
        middle = (low + high) // 2
        if len(unicodedata.normalize("NFKC", text[:middle + 1])) > normalized_index:
            high = middle
        else:
            low = middle + 1
    return low

def _source_span_for_normalized(text, start, end):
    source_start = _source_index_for_normalized(text, start)
    source_end = _source_index_for_normalized(text, end - 1) + 1
    while source_end < len(text) and unicodedata.combining(text[source_end]):
        source_end += 1
    return source_start, source_end

def _utf16_offset(text, index):
    return len(text[:index].encode("utf-16-le")) // 2

def heuristic_scan_details(text):
    """Layer 1: fast local rules, including the evidence behind the score."""
    score, cats, matches = 0, set(), []
    normalized = unicodedata.normalize("NFKC", text)
    hidden_index = next((i for i, ch in enumerate(text) if ch in ZERO_WIDTH), None)
    if hidden_index is not None:
        hidden = text[hidden_index]
        score += 25
        cats.add("hidden_characters")
        matches.append({
            "category": "hidden_characters",
            "weight": 25,
            "highlight": dict(
                _prompt_excerpt(text, hidden_index, hidden_index + 1),
                match=f"[zero-width character U+{ord(hidden):04X}]",
                replacement=f"[zero-width character U+{ord(hidden):04X}]"),
        })
    for rule in db.get_rules():
        normalized_match = re.search(rule["pattern"], normalized, re.I)
        if normalized_match:
            source_match = re.search(rule["pattern"], text, re.I)
            start, end = source_match.span() if source_match else _source_span_for_normalized(
                text, *normalized_match.span())
            weight = int(rule["weight"])
            score += weight
            cats.add(rule["category"])
            matches.append({"category": rule["category"], "weight": weight,
                            "highlight": _prompt_excerpt(text, start, end)})
    encoded_match = re.search(r"[A-Za-z0-9+/]{60,}={0,2}", text)
    if encoded_match:
        score += 15
        cats.add("encoded_payload")
        matches.append({"category": "encoded_payload", "weight": 15,
                        "highlight": _prompt_excerpt(text, *encoded_match.span())})
    return min(score, 100), cats, matches, score

def heuristic_scan(text):
    """Layer 1: fast local rules. Returns (score 0-100, categories)."""
    score, cats, _matches, _raw_score = heuristic_scan_details(text)
    return score, cats

def decide(final_score, settings):
    if final_score >= int(settings["block_threshold"]): return "block"
    if final_score >= int(settings["flag_threshold"]):  return "flag"
    return "allow"

def analyze(text, department="general"):
    """Runs all layers and applies the policy. Degrades gracefully if a service is down."""
    settings = db.get_settings()
    h_score, cats, rule_matches, raw_h_score = heuristic_scan_details(text)
    ai_score, degraded, ai_reason, ai_provider = None, False, "", None
    ai_evidence = []
    failed = []

    try:                                           # Layer 2: LLM classifier
        ai = integrations.ai_classify(text)
        ai_reason = ai["reason"]
        ai_score = ai["confidence"]                        # graded risk 0-100
        ai_provider = ai["provider"]
        for quote in ai.get("evidence", []):
            start = text.find(quote)
            if quote and start >= 0:
                ai_evidence.append(_prompt_excerpt(text, start, start + len(quote)))
        if ai["injection"]:
            cats.add(ai["category"])
    except IntegrationError as exc:
        degraded = True
        failed.append("ai_classifier")
        log.warning("AI classifier failed: %s", exc)       # real reason goes to the server terminal, not the page

    url_flag = 0                                   # Layer 3: URL reputation
    url_results = []
    for url in integrations.extract_urls(text):
        try:
            reputation = integrations.check_url_virustotal(url)
            if reputation is True:
                url_flag = 1; cats.add("malicious_url")
                status = "malicious"
            elif reputation is False:
                status = "clean"
            else:
                status = "unknown"
        except IntegrationError as exc:
            degraded = True
            log.warning("VirusTotal failed: %s", exc)
            if "virustotal" not in failed:
                failed.append("virustotal")
            status = "unavailable"
        url_result = {"url": url, "status": status}
        if status == "malicious":
            url_start = text.find(url)
            if url_start >= 0:
                url_result["highlight"] = _prompt_excerpt(text, url_start, url_start + len(url))
        url_results.append(url_result)

    final = max(h_score, ai_score or 0)
    if url_flag: final = max(final, 80)
    decision = decide(final, settings)
    policy_override = degraded and decision == "allow" and settings["fail_mode"] == "closed" and final >= 20
    if policy_override:
        decision = "flag"                          # fail-closed: don't silently allow when blind
    flag_threshold = int(settings["flag_threshold"])
    block_threshold = int(settings["block_threshold"])
    explanation = {
        "local": {"score": h_score, "uncapped_score": raw_h_score, "matches": rule_matches},
        "ai": {"score": ai_score, "evidence": ai_evidence,
               "available": ai_score is not None},
        "url": {"flagged": bool(url_flag), "results": url_results},
        "combination": {
            "final_score": final,
            "inputs": {"local": h_score, "ai": ai_score or 0, "url_floor": 80 if url_flag else 0},
            "formula": "max(local score, AI score, URL floor)",
            "flag_threshold": flag_threshold,
            "block_threshold": block_threshold,
            "fail_mode": settings["fail_mode"],
            "policy_override": policy_override,
            "decision": decision,
        },
        "failed_services": failed,
    }
    prompt_highlights = []
    for match in rule_matches:
        highlight = match["highlight"]
        prompt_highlights.append({
            "start": _utf16_offset(text, highlight["start"]),
            "end": _utf16_offset(text, highlight["end"]),
            "label": f"Local rule: {match['category'].replace('_', ' ').title()} (+{match['weight']})",
            **({"replacement": highlight["replacement"]} if "replacement" in highlight else {}),
        })
    for highlight in ai_evidence:
        prompt_highlights.append({
            "start": _utf16_offset(text, highlight["start"]),
            "end": _utf16_offset(text, highlight["end"]),
            "label": f"AI classifier (score {ai_score}/100)",
        })
    for result in url_results:
        highlight = result.get("highlight")
        if highlight:
            prompt_highlights.append({
                "start": _utf16_offset(text, highlight["start"]),
                "end": _utf16_offset(text, highlight["end"]),
                "label": "Malicious URL (score floor 80)",
            })

    event_id = db.insert_event(
        department=department, prompt_preview=text[:200], heuristic_score=h_score,
        ai_score=ai_score, url_flag=url_flag, final_score=final, decision=decision,
        categories=sorted(cats), degraded=degraded, explanation=explanation)

    if decision == "block":
        integrations.send_slack_alert(
            f":rotating_light: Blocked prompt from *{department}* (score {final}, {', '.join(sorted(cats))}). Event #{event_id}")

    return {"event_id": event_id, "decision": decision, "score": final,
            "categories": sorted(cats), "degraded": degraded, "reason": ai_reason,
            "failed_services": failed, "url_flagged": bool(url_flag), "ai_provider": ai_provider,
            "prompt_highlights": prompt_highlights}
