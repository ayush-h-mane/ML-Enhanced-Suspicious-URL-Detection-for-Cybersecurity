# app.py
import streamlit as st
import pandas as pd
from predictor_advanced import AdvancedPredictor
from utils import expand_url_safe, load_history_df, save_history_entry, fetch_screenshot

st.set_page_config(page_title="AI URL Threat Scanner", layout="wide")

st.title("🛡️ AI URL Threat Scanner")

# Sidebar options
with st.sidebar:
    st.header("Settings")
    EXPAND_URLS = st.checkbox("Expand shortened URLs", value=True)
    USE_NETWORK = st.checkbox("Enable network intelligence (WHOIS, Geo, Blocklists)", value=True)
    st.markdown("---")
    st.caption("Scan history (most recent first)")
    history_df = load_history_df()
    if history_df is None or history_df.empty:
        st.info("No scan history yet.")
    else:
        st.dataframe(history_df.head(20), use_container_width=True)

# Input row
col1, col2 = st.columns([4, 1])
with col1:
    url = st.text_input("Enter URL to scan (include https://)")
with col2:
    scan_btn = st.button("Scan Now")

# Helper to extract nested meta fields
def meta_get(result: dict, *keys, default=None):
    m = result.get("meta", {}) or {}
    cur = m
    for k in keys:
        if isinstance(cur, dict) and k in cur:
            cur = cur.get(k)
        else:
            return default
    return cur if cur is not None else default

def top_get(result: dict, key, default=None):
    v = result.get(key)
    if v is not None:
        return v

    meta_map = {
        "ip": ("hosting", "ip"),
        "isp": ("hosting", "isp"),
        "asn": ("hosting", "asn"),
        "hosting_country": ("hosting", "country"),
        "ssl_issuer": ("ssl_issuer",),
        "ssl_age": ("ssl_age_days",),
        "domain_age": ("whois", "domain_age_days"),
        "whois_created": ("whois", "created"),
        "whois_expires": ("whois", "expires"),
        "registrar": ("whois", "registrar"),
        "page_title": ("urlscan", "page_title"),
        "urlscan_tags": ("urlscan", "tags"),
    }

    if key in meta_map:
        return meta_get(result, *meta_map[key], default=default)

    return default

# Main scanning logic
if scan_btn:
    if not url.strip():
        st.error("Please enter a URL.")
        st.stop()

    predictor = AdvancedPredictor()
    final_url = expand_url_safe(url) if EXPAND_URLS else url

    with st.spinner("Scanning URL..."):
        try:
            result = predictor.predict(final_url, expand=False, use_network=USE_NETWORK)
        except Exception as e:
            st.error(f"Prediction error: {e}")
            st.stop()

    score_val = result.get("score") or int(result.get("prob", 0) * 100)
    label = int(result.get("label", 0))
    explanation = result.get("explanation", "") or "No explanation available."

    # Results banner
    if label == 1:
        st.markdown(
            f"<div style='padding:16px;border-radius:8px;background:#3a0710;color:#fff;border:2px solid #ff4d4d;text-align:center;'><h2>🔴 SUSPICIOUS — Threat Score: {score_val}%</h2></div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f"<div style='padding:16px;border-radius:8px;background:#062a15;color:#fff;border:2px solid #22ff66;text-align:center;'><h2>🟢 SAFE — Threat Score: {score_val}%</h2></div>",
            unsafe_allow_html=True,
        )

    # Threat meter
    st.subheader("Threat Meter")
    try:
        meter_val = int(score_val)
        st.progress(min(max(meter_val, 0), 100))
    except Exception:
        st.progress(0)

    # Suspicious warning animation
    if label == 1:
        st.markdown(
            """
            <style>
            @keyframes pulseGlow {
                0%{box-shadow:0 0 8px rgba(255,0,0,0.3);}
                50%{box-shadow:0 0 28px rgba(255,0,0,0.05);}
                100%{box-shadow:0 0 8px rgba(255,0,0,0.3);}
            }
            .warning-box{
                padding:14px;border-radius:10px;
                background:linear-gradient(135deg,#2b0000,#1f0000);
                border:1px solid #ff4d4d;color:#ffd5d5;
                text-align:center;animation:pulseGlow 1.6s infinite;
            }
            </style>
            <div class="warning-box"><strong>Warning:</strong> This URL triggered strict detection rules. Avoid entering credentials or downloading files.</div>
            """,
            unsafe_allow_html=True,
        )

    # Explanation
    st.subheader("Explanation")
    st.info(explanation)

    # Screenshot (safe version)
    st.subheader("URL Screenshot")
    raw_screenshot = result.get("screenshot") or top_get(result, "screenshot")

    screenshot_url = None
    if isinstance(raw_screenshot, str):
        screenshot_url = raw_screenshot
    elif isinstance(raw_screenshot, dict):
        screenshot_url = raw_screenshot.get("url")
    elif isinstance(raw_screenshot, list) and raw_screenshot and isinstance(raw_screenshot[0], str):
        screenshot_url = raw_screenshot[0]

    if screenshot_url:
        st.image(screenshot_url, use_container_width=True)
    else:
        st.info("Screenshot not available.")

    # Detailed Analysis
    st.subheader("Detailed Feature Analysis & Intelligence")
    left, right = st.columns(2)

    with left:
        st.markdown("### URL Structure & Features")
        feats = result.get("features", {}) or {}
        if feats:
            st.table(pd.DataFrame(list(feats.items()), columns=["feature", "value"]))
        else:
            st.info("No extracted features available.")

        st.markdown("### Blocklist / Reputation")
        block = meta_get(result, "blocklist", default={}) or {}
        openphish = block.get("openphish") if isinstance(block, dict) else None
        phishtank = block.get("phishtank") if isinstance(block, dict) else None
        st.write("OpenPhish match:", openphish.get("match") if openphish else False)
        st.write("PhishTank:", ("configured" if phishtank else "not configured"))

    with right:
        st.markdown("### Network & Hosting")
        st.write("ISP:", top_get(result, "isp", default="N/A"))
        st.write("ASN:", top_get(result, "asn", default="N/A"))
        st.write("Hosting Country:", top_get(result, "hosting_country", default="N/A"))
        st.write("IP Address:", top_get(result, "ip", default="N/A"))

        st.markdown("### SSL Intelligence")
        st.write("SSL Issuer:", top_get(result, "ssl_issuer", default="N/A"))
        st.write("SSL Age (days):", top_get(result, "ssl_age", default="N/A"))

        st.markdown("### WHOIS Intelligence")
        st.write("Domain Age (days):", top_get(result, "domain_age", default="N/A"))
        st.write("Created On:", top_get(result, "whois_created", default="N/A"))
        st.write("Expires On:", top_get(result, "whois_expires", default="N/A"))
        st.write("Registrar:", top_get(result, "registrar", default="N/A"))

        st.markdown("### URLScan.io")
        st.write("Page Title:", top_get(result, "page_title", default="N/A"))
        st.write("Tags:", top_get(result, "urlscan_tags", default="N/A"))

    with st.expander("Full Raw Result (JSON)"):
        st.json(result)

    save_history_entry(url=url, score=score_val, label=label, explanation=explanation)

# Footer
st.markdown("---")
st.caption("Tip: enable network intelligence for WHOIS/SSL/Hosting data (requires internet access).")