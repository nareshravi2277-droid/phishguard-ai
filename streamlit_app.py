import html
import math
import os
import re
from urllib.parse import parse_qs, urlparse

import joblib
import pandas as pd
import streamlit as st

st.set_page_config(
    page_title="PHISHGUARD // THREAT TELEMETRY",
    page_icon="🛡️",
    layout="wide",
)

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "update", "secure", "account", "signin",
    "bank", "confirm", "password", "credential", "wallet", "suspend",
    "invoice", "billing", "auth", "token", "free", "bonus",
}

MODEL_CANDIDATES = [
    "phishguard_model.joblib",
    "deploy_phishguard/phishguard_model.joblib",
]

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Space+Grotesk:wght@600;700&display=swap');

    .stApp {
        background-color: #020607;
        background-image:
            linear-gradient(to right, rgba(0, 255, 163, 0.045) 1px, transparent 1px),
            linear-gradient(to bottom, rgba(0, 255, 163, 0.045) 1px, transparent 1px),
            radial-gradient(circle at 50% -10%, rgba(0, 255, 163, 0.14), transparent 55%),
            radial-gradient(circle at 85% 20%, rgba(16, 185, 129, 0.07), transparent 45%);
        background-size: 36px 36px, 36px 36px, 100% 100%, 100% 100%;
        color: #dcfce7;
        font-family: 'Space Grotesk', sans-serif;
    }

    code, pre, .pg-mono {
        font-family: 'JetBrains Mono', monospace !important;
    }

    .pg-topbar {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 10px;
        background: rgba(4, 13, 15, 0.92);
        border: 1px solid rgba(0, 255, 163, 0.28);
        border-left: 4px solid #00ffa3;
        border-radius: 10px;
        padding: 10px 16px;
        margin-bottom: 14px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.76rem;
        color: #86efac;
        box-shadow: 0 0 24px rgba(0, 255, 163, 0.06);
    }

    .pg-status-dot {
        display: inline-block;
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: #00ffa3;
        box-shadow: 0 0 10px #00ffa3;
        margin-right: 6px;
    }

    .pg-hero {
        background: linear-gradient(125deg, rgba(5, 16, 19, 0.96) 0%, rgba(8, 26, 28, 0.92) 60%, rgba(15, 12, 24, 0.95) 100%);
        border: 1px solid rgba(0, 255, 163, 0.32);
        border-radius: 14px;
        padding: 22px 24px;
        margin-bottom: 18px;
        position: relative;
        overflow: hidden;
    }

    .pg-hero-tag {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.74rem;
        letter-spacing: 0.14em;
        color: #00ffa3;
        text-transform: uppercase;
        margin-bottom: 6px;
    }

    .pg-hero-title {
        font-size: 1.85rem;
        font-weight: 700;
        color: #f0fdf4;
        letter-spacing: -0.02em;
        margin: 0 0 6px 0;
    }

    .pg-hero-sub {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.82rem;
        color: #94a3b8;
        margin: 0;
    }

    .stTextInput > div > div > input {
        background-color: #050d10 !important;
        color: #00ffa3 !important;
        border: 1px solid rgba(0, 255, 163, 0.35) !important;
        border-radius: 8px !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.88rem !important;
    }

    .stTextInput > div > div > input:focus {
        border-color: #00ffa3 !important;
        box-shadow: 0 0 0 1px #00ffa3, 0 0 16px rgba(0, 255, 163, 0.2) !important;
    }

    .stButton > button {
        font-family: 'JetBrains Mono', monospace !important;
        font-weight: 600 !important;
        border-radius: 8px !important;
        border: 1px solid rgba(0, 255, 163, 0.35) !important;
        background: rgba(7, 22, 25, 0.9) !important;
        color: #e2e8f0 !important;
        transition: all 0.18s ease !important;
    }

    .stButton > button:hover {
        border-color: #00ffa3 !important;
        color: #00ffa3 !important;
        box-shadow: 0 0 14px rgba(0, 255, 163, 0.18) !important;
    }

    .stButton > button[kind="primary"] {
        background: linear-gradient(90deg, #059669 0%, #00ffa3 100%) !important;
        color: #020607 !important;
        border: none !important;
        font-weight: 700 !important;
        letter-spacing: 0.04em !important;
    }

    .stButton > button[kind="primary"]:hover {
        box-shadow: 0 0 22px rgba(0, 255, 163, 0.45) !important;
        color: #020607 !important;
    }

    .pg-verdict-box {
        background: rgba(4, 11, 14, 0.95);
        border: 1px solid rgba(148, 163, 184, 0.25);
        border-radius: 14px;
        padding: 20px 22px;
        margin-top: 14px;
    }

    .pg-verdict-low {
        border-color: #00ffa3;
        box-shadow: 0 0 24px rgba(0, 255, 163, 0.12);
    }

    .pg-verdict-mod {
        border-color: #f59e0b;
        box-shadow: 0 0 24px rgba(245, 158, 11, 0.14);
    }

    .pg-verdict-high {
        border-color: #ff2a55;
        box-shadow: 0 0 28px rgba(255, 42, 85, 0.2);
    }

    .pg-badge {
        display: inline-block;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.74rem;
        font-weight: 700;
        padding: 4px 10px;
        border-radius: 6px;
        letter-spacing: 0.08em;
        text-transform: uppercase;
    }

    .pg-badge-low { background: rgba(0, 255, 163, 0.15); color: #00ffa3; border: 1px solid rgba(0, 255, 163, 0.45); }
    .pg-badge-mod { background: rgba(245, 158, 11, 0.15); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.45); }
    .pg-badge-high { background: rgba(255, 42, 85, 0.18); color: #ff4d6d; border: 1px solid rgba(255, 42, 85, 0.55); }

    .pg-track {
        width: 100%;
        height: 11px;
        background: #091318;
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 999px;
        overflow: hidden;
        margin: 14px 0;
    }

    .pg-fill {
        height: 100%;
        border-radius: 999px;
        transition: width 0.35s ease;
    }

    .pg-target-line {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.8rem;
        color: #cbd5e1;
        background: rgba(2, 6, 8, 0.85);
        border: 1px dashed rgba(148, 163, 184, 0.22);
        border-radius: 8px;
        padding: 8px 12px;
        word-break: break-all;
        margin-top: 8px;
    }
    </style>
    """,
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


def classify_risk_tier(prob: float, threshold: float = 0.50) -> tuple[str, str, str, str]:
    low_cutoff = min(0.40, threshold)
    high_cutoff = max(0.75, threshold)
    if prob >= high_cutoff:
        return "Higher Risk", "THREAT CONFIRMED // PHISHING", "pg-verdict-high", "pg-badge-high"
    if prob >= low_cutoff:
        return "Moderate Risk", "ANOMALY DETECTED // PROBE CAREFULLY", "pg-verdict-mod", "pg-badge-mod"
    return "Lower Risk", "CLEAN SIGNATURE // LOW PROBABILITY", "pg-verdict-low", "pg-badge-low"


def collect_signals(clean_url: str, feats: dict) -> list[str]:
    matched_kw = find_suspicious_keywords(clean_url)
    signals = []
    if feats["has_ip"]:
        signals.append("RAW_IPV4_HOST")
    if feats["at_count"] > 0:
        signals.append("AT_SYMBOL_REDIRECT_VECTOR")
    if feats["hyphen_count"] >= 2:
        signals.append(f"HYPHEN_OBFUSCATION(x{feats['hyphen_count']})")
    if matched_kw:
        signals.append(f"LURE_TOKENS[{', '.join(matched_kw)}]")
    if not feats["is_https"]:
        signals.append("PLAINTEXT_HTTP_NO_TLS")
    if feats["url_entropy"] >= 4.2:
        signals.append(f"HIGH_SHANNON_ENTROPY({feats['url_entropy']})")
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


try:
    model, feat_cols, threshold = load_model_bundle()
    model_name = type(model).__name__
except FileNotFoundError as err:
    st.error(str(err))
    st.stop()

st.markdown(
    f"""
    <div class="pg-topbar">
        <div><span class="pg-status-dot"></span>ENGINE ONLINE · {html.escape(model_name.upper())} · {len(feat_cols)} LEXICAL FEATURES</div>
        <div>THRESHOLDS · LOW &lt;40% · MOD 40–74% · HIGH &ge;75%</div>
    </div>
    <div class="pg-hero">
        <div class="pg-hero-tag">// OFFENSIVE &amp; DEFENSIVE URL RECONNAISSANCE</div>
        <div class="pg-hero-title">PhishGuard AI — Adversarial URL Telemetry</div>
        <div class="pg-hero-sub">Real-time entropy profiling, lure-token detection &amp; batch threat scoring</div>
    </div>
    """,
    unsafe_allow_html=True,
)

tab1, tab2 = st.tabs(["⚡ Single Target Recon", "📂 Batch CSV Sweep"])

with tab1:
    if "url_box" not in st.session_state:
        st.session_state["url_box"] = "https://www.google.com"

    c1, c2, c3 = st.columns(3)
    if c1.button("🟢 Preset: Legitimate", use_container_width=True):
        st.session_state["url_box"] = "https://www.google.com"
    if c2.button("🟡 Preset: Moderate", use_container_width=True):
        st.session_state["url_box"] = "https://account-update-check.example.com/status"
    if c3.button("🔴 Preset: High Risk", use_container_width=True):
        st.session_state["url_box"] = (
            "http://192.168.10.55/verify-account-login-update-signin.php?token=884920&user=auth@secure-bank.xyz"
        )

    url_val = st.text_input("Target URL", key="url_box", placeholder="https://target-domain.tld/path?param=value")

    if st.button("▶ Execute Recon Scan", type="primary", use_container_width=True):
        clean_url = clean_url_input(url_val)
        if not clean_url:
            st.warning("Input a target URL before running recon.")
        else:
            feats = extract_url_features(clean_url)
            X_row = pd.DataFrame([[feats[c] for c in feat_cols]], columns=feat_cols)
            prob = float(model.predict_proba(X_row)[0, 1])
            pct = max(0.0, min(100.0, prob * 100.0))
            tier, status, box_cls, badge_cls = classify_risk_tier(prob, threshold)
            verdict = "PHISHING" if prob >= threshold else "LEGITIMATE"
            bar_color = "#ff2a55" if tier == "Higher Risk" else ("#f59e0b" if tier == "Moderate Risk" else "#00ffa3")
            signals = collect_signals(clean_url, feats)
            sig_badges = " · ".join(signals) if signals else "NO_ANOMALOUS_SIGNALS_DETECTED"

            st.markdown(
                f"""
                <div class="pg-verdict-box {box_cls}">
                    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                        <span class="pg-badge {badge_cls}">{html.escape(tier)} · {html.escape(status)}</span>
                        <span class="pg-mono" style="font-size:1.05rem;font-weight:700;color:{bar_color};">
                            {pct:.2f}% RISK ({html.escape(verdict)})
                        </span>
                    </div>
                    <div class="pg-track">
                        <div class="pg-fill" style="width:{pct:.1f}%;background:{bar_color};"></div>
                    </div>
                    <div class="pg-mono" style="font-size:0.78rem;color:#94a3b8;">
                        <strong>INDICATORS:</strong> <span style="color:#f8fafc;">{html.escape(sig_badges)}</span>
                    </div>
                    <div class="pg-target-line"><strong>TARGET:</strong> {html.escape(clean_url)}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("URL Entropy", f"{feats['url_entropy']:.2f}")
            m2.metric("Host Entropy", f"{feats['host_entropy']:.2f}")
            m3.metric("URL Length", f"{feats['url_length']} chars")
            m4.metric("Lure Keywords", f"{feats['suspicious_word_count']}")

            with st.expander("🔬 Inspect All 19 Extracted Lexical & Structural Features"):
                feat_df = pd.DataFrame([feats]).T.reset_index()
                feat_df.columns = ["feature", "value"]
                st.dataframe(feat_df, use_container_width=True, hide_index=True)

with tab2:
    uploaded = st.file_uploader("Drop target CSV (expects a 'url' column)", type=["csv"])
    if uploaded is not None and st.button("▶ Run Batch Threat Sweep", type="primary", use_container_width=True):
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
            "risk_pct": (probs * 100).round(2),
            "tier": [classify_risk_tier(float(p), threshold)[0] for p in probs],
            "verdict": ["Phishing" if p >= threshold else "Legitimate" for p in probs],
            "url_entropy": [extract_url_features(u)["url_entropy"] for u in urls],
        })
        st.dataframe(out_df, use_container_width=True)
        st.download_button(
            "⬇ Export Threat Report CSV",
            out_df.to_csv(index=False).encode("utf-8"),
            file_name="phishguard_threat_report.csv",
            mime="text/csv",
        )
