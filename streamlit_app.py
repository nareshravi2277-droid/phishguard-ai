import html
import math
import os
import re
from urllib.parse import parse_qs, urlparse

import joblib
import pandas as pd
import streamlit as st

st.set_page_config(page_title="PhishGuard AI", page_icon="🛡️", layout="centered")

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "update", "secure", "account", "signin",
    "bank", "confirm", "password", "credential", "wallet", "suspend",
    "invoice", "billing", "auth", "token", "free", "bonus"
}

MODEL_CANDIDATES = [
    "phishguard_model.joblib",
    "deploy_phishguard/phishguard_model.joblib",
]

st.markdown(
    "<style>"
    ".stApp { background-color: #030708; color: #e2e8f0; }"
    ".pg-card { background: rgba(6, 13, 16, 0.94); border-radius: 16px; padding: 20px; border: 1px solid rgba(52, 211, 153, 0.3); margin-top: 12px; }"
    ".pg-card-low { border-color: rgba(16, 185, 129, 0.8); }"
    ".pg-card-mod { border-color: rgba(245, 158, 11, 0.8); }"
    ".pg-card-high { border-color: rgba(239, 68, 68, 0.85); }"
    ".pg-meter-bg { width: 100%; height: 10px; background: #0f172a; border-radius: 999px; overflow: hidden; margin: 12px 0; }"
    ".pg-meter-fill { height: 100%; border-radius: 999px; }"
    ".pg-mono { font-family: monospace; font-size: 0.88rem; color: #e2e8f0; word-break: break-word; }"
    "</style>",
    unsafe_allow_html=True,
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def find_suspicious_keywords(url: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+", (url or "").lower())
    seen = []
    for w in words:
        if w in SUSPICIOUS_KEYWORDS and w not in seen:
            seen.append(w)
    return seen


def clean_url_input(url: str) -> str:
    raw = (url or "").strip()
    md_match = re.fullmatch(r"\[([^\]]+)\]\(([^)]+)\)", raw)
    return md_match.group(2).strip() if md_match else raw


def extract_url_features(url: str) -> dict:
    raw = clean_url_input(url)
    candidate = raw if "://" in raw else f"http://{raw}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").lower()
    except ValueError:
        host = ""

    path = raw.split("?", 1)[0]
    query = raw.split("?", 1)[1] if "?" in raw else ""
    lower_raw = raw.lower()
    suspicious_hits = find_suspicious_keywords(raw)
    has_ip = 1 if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host) else 0
    path_segments = [seg for seg in re.sub(r"^[a-z]+://[^/?#]+", "", path).split("/") if seg]

    return {
        "url_length": len(raw),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": raw.count("."),
        "hyphen_count": raw.count("-"),
        "at_count": raw.count("@"),
        "slash_count": raw.count("/"),
        "question_count": raw.count("?"),
        "equal_count": raw.count("="),
        "percent_count": raw.count("%"),
        "digit_count": sum(ch.isdigit() for ch in raw),
        "has_ip": has_ip,
        "is_https": 1 if lower_raw.startswith("https://") else 0,
        "suspicious_word_count": len(suspicious_hits),
        "path_depth": len(path_segments),
        "query_param_count": len(parse_qs(query, keep_blank_values=True)),
        "url_entropy": round(shannon_entropy(raw), 4),
        "host_entropy": round(shannon_entropy(host), 4),
    }


def classify_risk_tier(prob: float, threshold: float = 0.50) -> tuple[str, str, str]:
    low_cutoff = min(0.40, threshold)
    high_cutoff = max(0.75, threshold)
    if prob >= high_cutoff:
        return "Higher Risk", "RISK DETECTED (Phishing)", "pg-card-high"
    if prob >= low_cutoff:
        return "Moderate Risk", "MODERATE RISK (Review Carefully)", "pg-card-mod"
    return "Lower Risk", "NO MAJOR RISK (Legitimate)", "pg-card-low"


def collect_signals(clean_url: str, feats: dict) -> list[str]:
    matched_kw = find_suspicious_keywords(clean_url)
    signals = []
    if feats["has_ip"]:
        signals.append("Uses raw IPv4 host instead of domain")
    if feats["at_count"] > 0:
        signals.append("Contains '@' symbol in URL")
    if feats["hyphen_count"] >= 2:
        signals.append(f"High hyphen count ({feats['hyphen_count']})")
    if matched_kw:
        signals.append(f"Suspicious keywords: {', '.join(matched_kw)}")
    if not feats["is_https"]:
        signals.append("Does not use HTTPS")
    if feats["url_entropy"] >= 4.2:
        signals.append(f"Elevated URL entropy ({feats['url_entropy']})")
    return signals


@st.cache_resource
def load_model_bundle():
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = MODEL_CANDIDATES + [os.path.join(here, "phishguard_model.joblib")]
    for path in candidates:
        if path and os.path.exists(path):
            bundle = joblib.load(path)
            return bundle["model"], bundle["features"], float(bundle.get("threshold", 0.50))
    raise FileNotFoundError("Could not find 'phishguard_model.joblib' in the repository root.")


st.title("PhishGuard AI — URL Risk & Phishing Scanner")
st.caption("Lower Risk (<40%) · Moderate Risk (40%–74%) · Higher Risk (≥75%)")

try:
    model, feat_cols, threshold = load_model_bundle()
except FileNotFoundError as err:
    st.error(str(err))
    st.stop()

tab1, tab2 = st.tabs(["Single URL Scan", "Batch CSV Scan"])

with tab1:
    if "url_box" not in st.session_state:
        st.session_state["url_box"] = "https://www.google.com"

    c1, c2, c3 = st.columns(3)
    if c1.button("Sample: Legitimate", use_container_width=True):
        st.session_state["url_box"] = "https://www.google.com"
    if c2.button("Sample: Moderate", use_container_width=True):
        st.session_state["url_box"] = "https://account-update-check.example.com/status"
    if c3.button("Sample: High Risk", use_container_width=True):
        st.session_state["url_box"] = (
            "http://192.168.10.55/verify-account-login-update-signin.php?token=884920&user=auth@secure-bank.xyz"
        )

    url_val = st.text_input("Enter URL", key="url_box")
    if st.button("Analyze URL", type="primary", use_container_width=True):
        clean_url = clean_url_input(url_val)
        if not clean_url:
            st.warning("Enter a URL first.")
        else:
            feats = extract_url_features(clean_url)
            X_row = pd.DataFrame([[feats[c] for c in feat_cols]], columns=feat_cols)
            prob = float(model.predict_proba(X_row)[0, 1])
            pct = max(0.0, min(100.0, prob * 100.0))
            tier, status, card_cls = classify_risk_tier(prob, threshold)
            verdict = "Phishing" if prob >= threshold else "Legitimate"
            bar_color = "#ef4444" if tier == "Higher Risk" else ("#f59e0b" if tier == "Moderate Risk" else "#10b981")
            signals = collect_signals(clean_url, feats)
            sig_text = ", ".join(signals) if signals else "No major lexical risk flags detected."

            card_html = (
                f"<div class='pg-card {card_cls}'>"
                f"<div class='pg-mono'><strong>{html.escape(tier)}</strong> — {html.escape(status)} ({html.escape(verdict)} · {pct:.2f}%)</div>"
                f"<div class='pg-meter-bg'><div class='pg-meter-fill' style='width:{pct:.1f}%;background:{bar_color};'></div></div>"
                f"<div class='pg-mono'><strong>URL:</strong> {html.escape(clean_url)}</div>"
                f"<div class='pg-mono' style='margin-top:6px;'><strong>Signals:</strong> {html.escape(sig_text)}</div>"
                f"</div>"
            )
            st.markdown(card_html, unsafe_allow_html=True)

with tab2:
    uploaded = st.file_uploader("Upload CSV with a 'url' column", type=["csv"])
    if uploaded is not None and st.button("Scan CSV", type="primary", use_container_width=True):
        df_in = pd.read_csv(uploaded)
        url_col = next((c for c in ["url", "URL", "Url"] if c in df_in.columns), df_in.columns[0])
        urls = df_in[url_col].astype(str).tolist()
        X_batch = pd.DataFrame(
            [[extract_url_features(u)[c] for c in feat_cols] for u in urls],
            columns=feat_cols,
        )
        probs = model.predict_proba(X_batch)[:, 1]
        out_df = pd.DataFrame({
            "url": urls,
            "phish_probability": (probs * 100).round(2),
            "risk_indicator": [classify_risk_tier(float(p), threshold)[0] for p in probs],
            "verdict": ["Phishing" if p >= threshold else "Legitimate" for p in probs],
        })
        st.dataframe(out_df, use_container_width=True)
        st.download_button(
            "Download Scored CSV",
            out_df.to_csv(index=False).encode("utf-8"),
            file_name="phishguard_scanned_urls.csv",
            mime="text/csv",
        )
