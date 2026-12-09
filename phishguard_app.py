import html
import math
import os
import re
from urllib.parse import parse_qs, urlparse

import gradio as gr
import joblib
import pandas as pd

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "update", "secure", "account", "signin",
    "bank", "confirm", "password", "credential", "wallet", "suspend",
    "invoice", "billing", "auth", "token", "free", "bonus"
}

MODEL_CANDIDATES = [
    "phishguard_model.joblib",
    "deploy_phishguard/phishguard_model.joblib",
    "/content/drive/MyDrive/PhishGuard_AI/phishguard_model.joblib",
    "/content/drive/MyDrive/PhishGuard_AI/deploy_ready/phishguard_model.joblib",
]

CUSTOM_CSS = """
@keyframes cardReveal {
    0% {
        opacity: 0;
        transform: translateY(12px) scale(0.985);
    }
    100% {
        opacity: 1;
        transform: translateY(0) scale(1);
    }
}

@keyframes pulseDot {
    0%, 100% {
        transform: scale(1);
        opacity: 1;
    }
    50% {
        transform: scale(1.35);
        opacity: 0.65;
    }
}

@keyframes scanSweep {
    0% {
        background-position: -200% 0;
    }
    100% {
        background-position: 200% 0;
    }
}

@keyframes gridDrift {
    0% {
        background-position: 0px 0px, 0px 0px, 50% 0%;
    }
    100% {
        background-position: 48px 48px, 48px 48px, 50% 0%;
    }
}

@keyframes radarLine {
    0% {
        transform: translateY(-100%);
        opacity: 0;
    }
    15% {
        opacity: 0.45;
    }
    85% {
        opacity: 0.45;
    }
    100% {
        transform: translateY(100vh);
        opacity: 0;
    }
}

@keyframes floatGlow {
    0%, 100% {
        box-shadow: 0 12px 32px -12px rgba(16, 185, 129, 0.22);
    }
    50% {
        box-shadow: 0 16px 38px -10px rgba(34, 211, 238, 0.28);
    }
}

.gradio-container {
    position: relative !important;
    overflow-x: hidden !important;
    background-color: #030708 !important;
    background-image:
        linear-gradient(to right, rgba(16, 185, 129, 0.055) 1px, transparent 1px),
        linear-gradient(to bottom, rgba(16, 185, 129, 0.055) 1px, transparent 1px),
        radial-gradient(ellipse at 50% 0%, rgba(16, 185, 129, 0.14) 0%, rgba(6, 78, 59, 0.06) 38%, rgba(3, 7, 8, 0.98) 78%) !important;
    background-size: 48px 48px, 48px 48px, 100% 100% !important;
    animation: gridDrift 18s linear infinite !important;
    color: #e2e8f0 !important;
    max-width: 980px !important;
    margin: auto !important;
}

.gradio-container::before {
    content: "" !important;
    position: fixed !important;
    left: 0 !important;
    right: 0 !important;
    top: 0 !important;
    height: 110px !important;
    background: linear-gradient(
        180deg,
        rgba(16, 185, 129, 0) 0%,
        rgba(16, 185, 129, 0.07) 55%,
        rgba(34, 211, 238, 0.11) 100%
    ) !important;
    pointer-events: none !important;
    z-index: 0 !important;
    animation: radarLine 9s linear infinite !important;
}

.gradio-container > * {
    position: relative;
    z-index: 1;
}

.pg-header {
    position: relative;
    overflow: hidden;
    background: linear-gradient(135deg, rgba(6, 15, 17, 0.95) 0%, rgba(9, 27, 29, 0.92) 55%, rgba(12, 20, 30, 0.95) 100%);
    border: 1px solid rgba(16, 185, 129, 0.34);
    border-radius: 18px;
    padding: 22px 26px;
    margin-bottom: 16px;
    animation: cardReveal 0.45s cubic-bezier(0.22, 1, 0.36, 1) both, floatGlow 5.5s ease-in-out infinite;
}

.pg-header::after {
    content: "";
    position: absolute;
    inset: 0;
    background: linear-gradient(90deg, transparent, rgba(52, 211, 153, 0.08), transparent);
    background-size: 200% 100%;
    animation: scanSweep 5s linear infinite;
    pointer-events: none;
}

.pg-kicker {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.75rem;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: #34d399;
    margin-bottom: 6px;
}

.pg-title {
    font-size: 1.72rem;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: #f8fafc;
    margin: 0 0 6px 0;
}

.pg-subtitle {
    color: #94a3b8;
    font-size: 0.95rem;
    margin: 0 0 14px 0;
}

.pg-badges {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
}

.pg-badge {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.8rem;
    font-weight: 600;
    padding: 5px 12px;
    border-radius: 999px;
    border: 1px solid transparent;
    transition: transform 0.2s ease, filter 0.2s ease;
}

.pg-badge:hover {
    transform: translateY(-2px);
    filter: brightness(1.12);
}

.b-low { background: rgba(16, 185, 129, 0.14); color: #6ee7b7; border-color: rgba(16, 185, 129, 0.42); }
.b-mod { background: rgba(245, 158, 11, 0.14); color: #fcd34d; border-color: rgba(245, 158, 11, 0.42); }
.b-high { background: rgba(239, 68, 68, 0.14); color: #fca5a5; border-color: rgba(239, 68, 68, 0.42); }

.pg-card {
    background: rgba(6, 13, 16, 0.92);
    backdrop-filter: blur(10px);
    border-radius: 18px;
    padding: 22px;
    border: 1px solid rgba(52, 211, 153, 0.2);
    animation: cardReveal 0.38s cubic-bezier(0.22, 1, 0.36, 1) both;
    transition: transform 0.22s ease, box-shadow 0.22s ease;
}

.pg-card:hover {
    transform: translateY(-2px);
}

.pg-card-low {
    border-color: rgba(16, 185, 129, 0.75);
    box-shadow: 0 12px 30px -12px rgba(16, 185, 129, 0.45);
}

.pg-card-mod {
    border-color: rgba(245, 158, 11, 0.8);
    box-shadow: 0 12px 30px -12px rgba(245, 158, 11, 0.45);
}

.pg-card-high {
    border-color: rgba(239, 68, 68, 0.85);
    box-shadow: 0 14px 34px -10px rgba(239, 68, 68, 0.55);
}

.pg-top-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 14px;
}

.pg-status-wrap {
    display: inline-flex;
    align-items: center;
    gap: 10px;
}

.pg-dot {
    width: 11px;
    height: 11px;
    border-radius: 999px;
    display: inline-block;
    animation: pulseDot 1.6s ease-in-out infinite;
}

.pg-tier-label {
    font-size: 1.16rem;
    font-weight: 700;
}

.pg-prob-pill {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.9rem;
    font-weight: 700;
    padding: 6px 13px;
    border-radius: 10px;
    background: rgba(15, 23, 42, 0.95);
    color: #f8fafc;
    border: 1px solid rgba(52, 211, 153, 0.28);
}

.pg-meter-bg {
    width: 100%;
    height: 11px;
    background: rgba(15, 23, 42, 0.95);
    border-radius: 999px;
    overflow: hidden;
    margin-bottom: 14px;
    border: 1px solid rgba(148, 163, 184, 0.14);
}

.pg-meter-fill {
    height: 100%;
    border-radius: 999px;
    background-size: 200% 100%;
    transition: width 0.55s cubic-bezier(0.22, 1, 0.36, 1);
}

.pg-signals {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    color: #e2e8f0;
    font-size: 0.88rem;
    line-height: 1.6;
    word-break: break-word;
}

button {
    transition: transform 0.16s ease, box-shadow 0.2s ease, filter 0.2s ease !important;
    border-radius: 12px !important;
}

button:hover {
    transform: translateY(-2px) !important;
    filter: brightness(1.07) !important;
}

button:active {
    transform: translateY(0px) scale(0.985) !important;
}

button.primary {
    min-height: 52px !important;
    font-weight: 700 !important;
    box-shadow: 0 8px 22px -6px rgba(234, 88, 12, 0.55) !important;
}
"""


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def find_suspicious_keywords(url: str) -> list[str]:
    lower_raw = (url or "").lower()
    words = re.findall(r"[a-z0-9]+", lower_raw)
    seen = []
    for w in words:
        if w in SUSPICIOUS_KEYWORDS and w not in seen:
            seen.append(w)
    return seen


def clean_url_input(url: str) -> str:
    raw = (url or "").strip()
    md_match = re.fullmatch(r"\[([^\]]+)\]\(([^)]+)\)", raw)
    if md_match:
        return md_match.group(2).strip()
    return raw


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


def resolve_model_path(path: str | None = None) -> str:
    candidates = [path] if path else []
    candidates.extend(MODEL_CANDIDATES)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "phishguard_model.joblib"))
    for cand in candidates:
        if cand and os.path.exists(cand):
            return cand
    raise FileNotFoundError(
        "Could not find 'phishguard_model.joblib'. Place 'phishguard_model.joblib' next to 'phishguard_app.py'."
    )


def load_bundle(path: str | None = None):
    resolved = resolve_model_path(path)
    bundle = joblib.load(resolved)
    return bundle["model"], bundle["features"], float(bundle.get("threshold", 0.50))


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


def scan_single_url_html(url: str) -> str:
    clean_url = clean_url_input(url)
    if not clean_url:
        return (
            "<div class='pg-card'>"
            "<div class='pg-status-wrap'><span class='pg-dot' style='background:#34d399;'></span>"
            "<span class='pg-tier-label'>Ready to Scan</span></div>"
            "<div class='pg-signals' style='margin-top:8px;'>Enter a URL above or pick a preset sample to launch live lexical and entropy analysis.</div>"
            "</div>"
        )

    try:
        model, feat_cols, threshold = load_bundle()
        feats = extract_url_features(clean_url)
        X_row = pd.DataFrame([[feats[c] for c in feat_cols]], columns=feat_cols)
        prob = float(model.predict_proba(X_row)[0, 1])
    except Exception as exc:
        return (
            "<div class='pg-card pg-card-high'>"
            "<div class='pg-status-wrap'><span class='pg-dot' style='background:#ef4444;'></span>"
            "<span class='pg-tier-label' style='color:#fca5a5;'>Scan Error</span></div>"
            f"<div class='pg-signals' style='margin-top:8px;'>{html.escape(str(exc))}</div>"
            "</div>"
        )

    pct = max(0.0, min(100.0, prob * 100.0))
    risk_tier, risk_status, card_cls = classify_risk_tier(prob, threshold)
    verdict = "Phishing" if prob >= threshold else "Legitimate"
    bar_gradient = (
        "linear-gradient(90deg, #dc2626, #f87171)"
        if risk_tier == "Higher Risk"
        else (
            "linear-gradient(90deg, #d97706, #fbbf24)"
            if risk_tier == "Moderate Risk"
            else "linear-gradient(90deg, #059669, #34d399)"
        )
    )
    dot_color = "#ef4444" if risk_tier == "Higher Risk" else ("#f59e0b" if risk_tier == "Moderate Risk" else "#10b981")
    accent_color = "#fca5a5" if risk_tier == "Higher Risk" else ("#fcd34d" if risk_tier == "Moderate Risk" else "#6ee7b7")

    signals = collect_signals(clean_url, feats)
    signal_text = ", ".join(signals) if signals else "No major lexical risk flags detected."

    return (
        f"<div class='pg-card {card_cls}'>"
        f"<div class='pg-top-row'>"
        f"<div class='pg-status-wrap'>"
        f"<span class='pg-dot' style='background:{dot_color};'></span>"
        f"<span class='pg-tier-label' style='color:{accent_color};'>{html.escape(risk_tier)} — {html.escape(risk_status)}</span>"
        f"</div>"
        f"<span class='pg-prob-pill'>{html.escape(verdict)} · {pct:.2f}%</span>"
        f"</div>"
        f"<div class='pg-meter-bg'><div class='pg-meter-fill' style='width:{pct:.1f}%;background:{bar_gradient};'></div></div>"
        f"<div class='pg-signals'><strong>URL:</strong> {html.escape(clean_url)}</div>"
        f"<div class='pg-signals' style='margin-top:6px;'><strong>Signals:</strong> {html.escape(signal_text)}</div>"
        f"</div>"
    )


def scan_single_url(url: str) -> str:
    clean_url = clean_url_input(url)
    model, feat_cols, threshold = load_bundle()
    feats = extract_url_features(clean_url)
    X_row = pd.DataFrame([[feats[c] for c in feat_cols]], columns=feat_cols)
    prob = float(model.predict_proba(X_row)[0, 1])
    risk_tier, risk_status, _ = classify_risk_tier(prob, threshold)
    verdict = "Phishing" if prob >= threshold else "Legitimate"
    signals = collect_signals(clean_url, feats)
    signal_text = ", ".join(signals) if signals else "No major lexical risk flags detected."
    return (
        f"Risk Indicator: {risk_tier} — {risk_status} | Verdict: {verdict} ({prob * 100:.2f}%)\n"
        f"Signals: {signal_text}"
    )


def scan_batch_csv(file_obj):
    if file_obj is None:
        return pd.DataFrame(columns=["url", "phish_probability", "risk_indicator", "verdict"]), None
    model, feat_cols, threshold = load_bundle()
    df_in = pd.read_csv(file_obj.name)
    url_col = next((c for c in ["url", "URL", "Url"] if c in df_in.columns), df_in.columns[0])
    urls = df_in[url_col].astype(str).tolist()
    X_batch = pd.DataFrame(
        [[extract_url_features(u)[c] for c in feat_cols] for u in urls],
        columns=feat_cols,
    )
    probs = model.predict_proba(X_batch)[:, 1]
    tiers = [classify_risk_tier(float(p), threshold)[0] for p in probs]
    verdicts = ["Phishing" if p >= threshold else "Legitimate" for p in probs]
    out_df = pd.DataFrame({
        "url": urls,
        "phish_probability": (probs * 100).round(2),
        "risk_indicator": tiers,
        "verdict": verdicts,
    })
    out_path = "phishguard_scanned_urls.csv"
    out_df.to_csv(out_path, index=False)
    return out_df, out_path


def build_app():
    with gr.Blocks(title="PhishGuard AI") as demo:
        gr.HTML(
            "<div class='pg-header'>"
            "<div class='pg-kicker'>// SOC TELEMETRY · LEXICAL & ENTROPY ENGINE</div>"
            "<div class='pg-title'>PhishGuard AI — URL Risk & Phishing Scanner</div>"
            "<div class='pg-subtitle'>CPU-powered lexical, structural, and Shannon entropy analysis with keyword explainability.</div>"
            "<div class='pg-badges'>"
            "<span class='pg-badge b-low'>Lower Risk (&lt;40% · No Major Risk)</span>"
            "<span class='pg-badge b-mod'>Moderate Risk (40%–74% · Caution)</span>"
            "<span class='pg-badge b-high'>Higher Risk (≥75% · Phishing Risk)</span>"
            "</div>"
            "</div>"
        )

        with gr.Tab("Single URL Scan"):
            url_input = gr.Textbox(
                label="Enter URL",
                placeholder="https://www.google.com or http://192.168.10.55/verify-account-login.php",
            )
            with gr.Row():
                sample_low_btn = gr.Button("Sample: Legitimate")
                sample_mod_btn = gr.Button("Sample: Moderate")
                sample_high_btn = gr.Button("Sample: High Risk")
            scan_btn = gr.Button("Analyze URL", variant="primary")
            result_card = gr.HTML(scan_single_url_html(""))

            sample_low_btn.click(lambda: "https://www.google.com", outputs=url_input)
            sample_mod_btn.click(lambda: "https://account-update-check.example.com/status", outputs=url_input)
            sample_high_btn.click(
                lambda: "http://192.168.10.55/verify-account-login-update-signin.php?token=884920&user=auth@secure-bank.xyz",
                outputs=url_input,
            )
            scan_btn.click(fn=scan_single_url_html, inputs=url_input, outputs=result_card)
            url_input.submit(fn=scan_single_url_html, inputs=url_input, outputs=result_card)

        with gr.Tab("Batch CSV Scan"):
            csv_input = gr.File(label="Upload CSV with a 'url' column", file_types=[".csv"])
            batch_btn = gr.Button("Scan CSV", variant="primary")
            table_out = gr.Dataframe(label="Scored URLs")
            file_out = gr.File(label="Download Scored CSV")
            batch_btn.click(fn=scan_batch_csv, inputs=csv_input, outputs=[table_out, file_out])

    return demo


if __name__ == "__main__":
    port = int(os.environ.get("PORT") or os.environ.get("GRADIO_SERVER_PORT") or 7860)
    server_name = os.environ.get("GRADIO_SERVER_NAME", "0.0.0.0")
    build_app().launch(server_name=server_name, server_port=port, css=CUSTOM_CSS, share=False)
