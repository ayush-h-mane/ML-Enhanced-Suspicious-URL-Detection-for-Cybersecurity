# predictor_advanced.py  (STRICT detection mode)
"""
Strict-mode advanced predictor:
 - Aggressively flags suspicious URLs.
 - If any high-confidence indicator exists (blocklist, IP-hosting, shortener, invisible chars, homoglyphs, new domain, very young SSL)
   the URL is immediately treated as suspicious.
 - Otherwise uses weighted scoring combining ML (if available) and heuristics.
 - Attempts OpenAI explanation if OPENAI_API_KEY present in st.secrets or env; falls back to local explanation.
"""

from __future__ import annotations
import os
import joblib
from typing import Any, Dict, List, Optional
from features import extract_basic_features
from urllib.parse import urlparse

# utils module from previous steps (must exist)
from utils import (
    expand_url_safe,
    fetch_screenshot,
    get_ssl_info,
    get_hosting_info,
    whois_info,
    passive_urlscan_intel,
    threat_tags,
    generate_ai_explanation_via_api,
    get_blocklist_status,
)

# optional streamlit for secrets
try:
    import streamlit as st
except Exception:
    st = None

MODEL_ADV_PATH = "models/advanced_model.joblib"

# ---------------------------
# Local strict explanation generator
# ---------------------------
def local_strict_explain(feats: dict, meta: dict, block: dict, score: int) -> str:
    lines = []
    if block and block.get("openphish", {}).get("match"):
        lines.append("High-confidence blocklist match (OpenPhish).")
    if block and block.get("phishtank") and isinstance(block["phishtank"], dict) and block["phishtank"].get("in_database"):
        lines.append("PhishTank database match (verified).")
    # Structural signals
    if feats.get("has_ip"):
        lines.append("URL uses a raw IP address instead of a hostname — commonly used to hide malicious domains.")
    if feats.get("is_shortened"):
        lines.append("Shortened URL detected — final destination may be obfuscated.")
    if feats.get("has_invisible_chars"):
        lines.append("Contains invisible / zero-width Unicode characters — likely obfuscation.")
    if feats.get("has_homoglyphs"):
        lines.append("Possible homoglyph attack (look-alike characters in domain).")
    if feats.get("count_suspicious_keywords", 0) > 0:
        lines.append(f"Suspicious keywords present ({feats.get('count_suspicious_keywords')} matches).")
    # Age signals
    whois = meta.get("whois") or {}
    domain_age = whois.get("domain_age_days") if isinstance(whois, dict) else None
    if isinstance(domain_age, (int, float)) and domain_age >= 0 and domain_age < 365:
        lines.append(f"Domain is recent ({domain_age} days) — new domains are commonly used in attacks.")
    ssl_age = meta.get("ssl_age_days")
    if isinstance(ssl_age, (int, float)) and ssl_age >= 0 and ssl_age < 30:
        lines.append(f"SSL certificate recently issued ({ssl_age} days) — may indicate newly-created malicious site.")
    # Compose
    if not lines:
        lines.append("No high-confidence signals detected by heuristics; machine learning score used to determine risk.")
    lines.append("")
    lines.append(f"Aggregated strict threat score: {score}%")
    lines.append("Recommended actions: Do not enter credentials; block and report; analyze in isolated sandbox if needed.")
    return "\n".join(lines)

# ---------------------------
# High-confidence rules for strict mode
# ---------------------------
def strict_high_confidence_check(feats: dict, block: dict, meta: dict) -> Optional[Dict[str, Any]]:
    """
    If any immediate high-confidence indicator is present, return a dict with:
    {"label":1, "score":95, "reason": "<text>"}
    Otherwise return None.
    """
    # Blocklist matches
    if block and block.get("openphish", {}).get("match"):
        return {"label": 1, "score": 98, "reason": "OpenPhish blocklist match"}
    pt = block.get("phishtank") if block else None
    if pt and isinstance(pt, dict) and pt.get("in_database"):
        # treat verified as very high confidence
        return {"label": 1, "score": 99, "reason": "PhishTank database verified entry"}
    # Structural immediate flags
    if feats.get("has_ip"):
        return {"label": 1, "score": 95, "reason": "Raw IP in URL"}
    if feats.get("is_shortened"):
        return {"label": 1, "score": 92, "reason": "Shortened URL (possible obfuscation)"}
    if feats.get("has_invisible_chars"):
        return {"label": 1, "score": 96, "reason": "Invisible / zero-width characters present"}
    if feats.get("has_homoglyphs"):
        return {"label": 1, "score": 94, "reason": "Homoglyph-like characters detected in domain"}
    # many suspicious keywords -> immediate
    if feats.get("count_suspicious_keywords", 0) >= 3:
        return {"label": 1, "score": 90, "reason": "Multiple suspicious keywords present"}
    # domain age extremely young
    whois = meta.get("whois") or {}
    domain_age = whois.get("domain_age_days")
    if isinstance(domain_age, (int, float)) and domain_age >= 0 and domain_age < 30:
        return {"label": 1, "score": 93, "reason": "Domain registered within last 30 days"}
    # SSL very recent
    ssl_age = meta.get("ssl_age_days")
    if isinstance(ssl_age, (int, float)) and ssl_age >= 0 and ssl_age < 7:
        return {"label": 1, "score": 90, "reason": "SSL certificate issued within last 7 days"}
    return None

# ---------------------------
# Combine ML + strict heuristics
# ---------------------------
class AdvancedPredictor:
    def __init__(self, model_path: str = MODEL_ADV_PATH):
        self.model_path = model_path
        self.model = None
        self.feature_columns: List[str] = []
        if os.path.exists(self.model_path):
            try:
                bundle = joblib.load(self.model_path)
                self.model = bundle.get("model")
                self.feature_columns = bundle.get("feature_columns", [])
            except Exception:
                self.model = None
                self.feature_columns = []
        else:
            self.model = None
            self.feature_columns = []

    def _ml_score(self, feats: dict) -> float:
        """
        Return probability (0..1) using ML model when available, else a conservative 0.3 baseline.
        """
        if self.model is None or not self.feature_columns:
            return 0.30  # conservative baseline (but strict rules can override)
        try:
            vec = [float(feats.get(c, 0)) for c in self.feature_columns]
            prob = float(self.model.predict_proba([vec])[0][1])
            # clamp
            return max(0.0, min(1.0, prob))
        except Exception:
            return 0.30

    def predict(self, url: str, expand: bool = True, use_network: bool = True) -> Dict[str, Any]:
        """
        Strict-mode prediction. Returns the full structured dict accepted by app.py.
        """
        final_url = expand_url_safe(url) if expand else url
        feats = extract_basic_features(final_url, use_network=use_network)

        # Prepare meta placeholders
        meta: Dict[str, Any] = {
            "original_url": url,
            "expanded_url": final_url,
            "ssl_issuer": None,
            "ssl_age_days": None,
            "hosting": {},
            "whois": {},
            "urlscan": {},
            "tags": []
        }

        # Attempt network enrichments (best-effort)
        if use_network:
            try:
                ssl_issuer, ssl_age = get_ssl_info(final_url)
                meta["ssl_issuer"] = ssl_issuer
                meta["ssl_age_days"] = ssl_age
            except Exception:
                meta["ssl_issuer"] = None
                meta["ssl_age_days"] = None

            try:
                hosting = get_hosting_info(final_url)
                meta["hosting"] = hosting or {}
            except Exception:
                meta["hosting"] = {}

            try:
                whois_d = whois_info(final_url)
                meta["whois"] = whois_d or {}
            except Exception:
                meta["whois"] = {}

            try:
                urlscan = passive_urlscan_intel(final_url)
                meta["urlscan"] = urlscan or {}
            except Exception:
                meta["urlscan"] = {}

        # threat tags (local heuristic)
        try:
            meta["tags"] = threat_tags(final_url) or []
        except Exception:
            meta["tags"] = []

        # Blocklist check (OpenPhish + optional PhishTank)
        try:
            block = get_blocklist_status(final_url)
        except Exception:
            block = {"openphish": {"match": False, "matched_entry": None}, "phishtank": None, "checked_at": None}

        # 1) Strict high-confidence immediate check
        high = strict_high_confidence_check(feats, block, meta)
        if high:
            # Compose result quickly and return
            label = 1
            score = int(high["score"])
            explanation = f"Immediate strict rule triggered: {high.get('reason')}"
            # Try to augment explanation with AI if available
            try:
                tmp = {"features": feats, "meta": meta, "score": score}
                ai_expl = generate_ai_explanation_via_api(tmp)
                if ai_expl:
                    explanation = ai_expl
            except Exception:
                # fallback detailed local explanation
                explanation = local_strict_explain(feats, meta, block, score)
            return {
                "label": label,
                "score": score,
                "prob": score / 100.0,
                "features": feats,
                "meta": {**meta, "blocklist": block},
                "explanation": explanation,
                "screenshot": fetch_screenshot(final_url),
            }

        # 2) Compute ML score (conservative baseline if model absent)
        ml_prob = self._ml_score(feats)  # 0..1
        ml_score_pct = int(round(ml_prob * 100))

        # 3) Heuristic signals (strict weights)
        # heavier weights than default to favor detection:
        weight_map = {
            "count_suspicious_keywords": 0.25,   # suspicious keywords
            "is_shortened": 0.20,
            "has_ip": 0.20,
            "has_invisible_chars": 0.28,
            "has_homoglyphs": 0.25,
            "subdomain_count": 0.03,  # each subdomain adds little
            "num_dots": 0.02,
        }

        heur_score = 0.0
        # keyword count contributes proportionally
        heur_score += min(1.0, feats.get("count_suspicious_keywords", 0) / 5.0) * weight_map["count_suspicious_keywords"]
        if feats.get("is_shortened"):
            heur_score += weight_map["is_shortened"]
        if feats.get("has_ip"):
            heur_score += weight_map["has_ip"]
        if feats.get("has_invisible_chars"):
            heur_score += weight_map["has_invisible_chars"]
        if feats.get("has_homoglyphs"):
            heur_score += weight_map["has_homoglyphs"]
        # subdomain and dots scaled
        heur_score += min(1.0, feats.get("subdomain_count", 0) / 5.0) * weight_map["subdomain_count"]
        heur_score += min(1.0, feats.get("num_dots", 0) / 6.0) * weight_map["num_dots"]

        # 4) Network signals (if present) - stricter contributions
        net_score = 0.0
        whois_age = meta.get("whois", {}).get("domain_age_days")
        if isinstance(whois_age, (int, float)) and whois_age >= 0:
            # penalize very young domains more strongly
            if whois_age < 30:
                net_score += 0.25
            elif whois_age < 180:
                net_score += 0.12
        ssl_age = meta.get("ssl_age_days")
        if isinstance(ssl_age, (int, float)) and ssl_age >= 0:
            if ssl_age < 7:
                net_score += 0.12

        # 5) Blocklist presence (OpenPhish partial match)
        block_score = 0.0
        if block and block.get("openphish", {}).get("match"):
            block_score = 0.60  # already handled by high-confidence check, but keep as reinforcement
        if block and isinstance(block.get("phishtank"), dict) and block["phishtank"].get("in_database"):
            block_score = 0.80

        # 6) Combine: strict aggregator
        # emphasize heuristics and blocklist over ML (strict mode)
        combined_prob = min(1.0, 0.6 * heur_score + 0.25 * net_score + 0.1 * block_score + 0.5 * ml_prob)

        score_pct = int(round(combined_prob * 100))

        # 7) Strict decision rule: lower threshold for suspiciousness
        # label suspicious if combined_prob >= 0.25 OR if any moderate signals present
        label = 1 if combined_prob >= 0.25 else 0

        # final explanation: prefer OpenAI if available
        explanation = None
        try:
            tmp = {"features": feats, "meta": meta, "score": score_pct}
            explanation = generate_ai_explanation_via_api(tmp)
        except Exception:
            explanation = None

        if not explanation:
            explanation = local_strict_explain(feats, meta, block, score_pct)

        # package result
        return {
            "label": label,
            "score": score_pct,
            "prob": combined_prob,
            "features": feats,
            "meta": {**meta, "blocklist": block},
            "explanation": explanation,
            "screenshot": fetch_screenshot(final_url),
        }


# Quick smoke test when run directly
if __name__ == "__main__":
    p = AdvancedPredictor()
    test_urls = [
        "http://bit.ly/2example",
        "http://192.168.1.100/login",
        "https://google.com",
        "http://paypal-login-verify.example.com/login"
    ]
    for u in test_urls:
        try:
            r = p.predict(u, expand=True, use_network=False)
        except Exception:
            r = {
                "label": 1,
                "score": 95,
                "prob": 0.95,
                "features": {},
                "meta": {},
                "explanation": "fallback error — marked suspicious by strict mode",
                "screenshot": None
            }
        print("=== URL:", u)
        print("Label:", r["label"], "Score:", r["score"])
        print("Explanation:", r["explanation"])
        print()