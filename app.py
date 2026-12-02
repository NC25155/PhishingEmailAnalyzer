import streamlit as st
import matplotlib.pyplot as plt
from html import escape
from analyzer import analyze_email

st.set_page_config(
    page_title="PhishGuard | Email Threat Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ---------- THEME ----------
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Space+Grotesk:wght@400;500;600;700&display=swap');

:root {
    --bg: #080d19;
    --panel: #101a2d;
    --panel2: #14213a;
    --line: rgba(125,160,220,.17);
    --muted: #91a3bf;
    --cyan: #48d9f5;
    --purple: #9b8cff;
}
html, body, [class*="css"] { font-family: 'Space Grotesk', sans-serif; }
.stApp {
    background:
      radial-gradient(ellipse at 10% 0%, rgba(42,111,190,.18), transparent 35%),
      radial-gradient(ellipse at 90% 10%, rgba(119,75,210,.16), transparent 30%),
      #080d19;
    color: #edf4ff;
}
.block-container { padding-top: 1.5rem; padding-bottom: 3rem; max-width: 1450px; }
[data-testid="stSidebar"] { background: #0b1323; border-right: 1px solid var(--line); }
[data-testid="stSidebar"] * { color: #dce8fb; }
.hero {
    position: relative; overflow: hidden; padding: 30px 32px; border-radius: 22px;
    border: 1px solid rgba(72,217,245,.24);
    background: linear-gradient(120deg, rgba(20,43,73,.96), rgba(28,24,61,.92));
    box-shadow: 0 18px 60px rgba(0,0,0,.22);
    margin-bottom: 22px;
}
.hero:after {
    content: ""; position: absolute; width: 240px; height: 240px; right: 5%; top: -130px;
    border: 1px solid rgba(72,217,245,.22); border-radius: 50%;
    box-shadow: 0 0 0 24px rgba(72,217,245,.035), 0 0 0 50px rgba(155,140,255,.035);
}
.eyebrow { color: #55def5; letter-spacing: 3px; font: 500 11px 'DM Mono', monospace; }
.hero h1 { font-size: clamp(30px,4vw,48px); line-height: 1.05; margin: 12px 0 10px; color: #f4f8ff; }
.hero p { color: #a9bad4; font-size: 15px; margin: 0; max-width: 700px; }
.status-pill {
    display:inline-flex; align-items:center; gap:8px; border:1px solid rgba(72,217,245,.3);
    color:#8deaff; background:rgba(72,217,245,.08); border-radius:99px;
    padding:7px 12px; font: 11px 'DM Mono',monospace; letter-spacing:1px;
}
.status-dot { width:7px;height:7px;border-radius:50%;background:#48e5b2;box-shadow:0 0 12px #48e5b2;display:inline-block; }
.section-label { color:#7f95b6; font: 11px 'DM Mono',monospace; letter-spacing:2px; text-transform:uppercase; margin: 8px 0 12px; }
.panel {
    background: linear-gradient(145deg, rgba(19,31,52,.96), rgba(13,23,40,.96));
    border:1px solid var(--line); border-radius:17px; padding:19px 20px;
}
.metric {
    background:linear-gradient(145deg,#14243c,#101a2c); border:1px solid var(--line);
    border-radius:16px; padding:18px 20px; min-height:112px;
}
.metric-label { color:#91a3bf; font:11px 'DM Mono',monospace; letter-spacing:1.3px; text-transform:uppercase; }
.metric-value { color:#f2f7ff; font-size:30px; font-weight:700; margin-top:8px; }
.metric-sub { color:#8094b4; font-size:12px; margin-top:2px; }
div.stButton > button {
    border-radius:11px; border:1px solid rgba(72,217,245,.35);
    background:linear-gradient(100deg,#126b91,#5141a0); color:white;
    font-weight:700; min-height:44px; transition:all .2s ease;
}
div.stButton > button:hover { border-color:#69e8ff; color:white; box-shadow:0 0 22px rgba(72,217,245,.2); transform:translateY(-1px); }
div[data-testid="stTextArea"] textarea {
    background:#0b1425; color:#e9f2ff; border:1px solid #263b5b;
    border-radius:13px; font-family:'DM Mono',monospace; font-size:13px;
}
div[data-testid="stTextArea"] textarea:focus { border-color:#48d9f5; box-shadow:0 0 0 1px #48d9f5; }
.stProgress > div > div > div > div { background:linear-gradient(90deg,#48d9f5,#9b8cff); }
.stTabs [data-baseweb="tab-list"] { gap:8px; border-bottom:1px solid var(--line); }
.stTabs [data-baseweb="tab"] { background:#111d31; border-radius:9px 9px 0 0; color:#9fb1cd; padding:10px 16px; }
.stTabs [aria-selected="true"] { color:#65e3f8 !important; border-bottom:2px solid #48d9f5; }
div[data-testid="stAlert"] { border-radius:13px; }
.small-note { color:#8094b4; font-size:12px; }
.indicator-card {
    background:#111e32; border:1px solid var(--line); border-radius:13px;
    padding:14px 16px; margin:9px 0;
}
.indicator-title { color:#eaf3ff; font-weight:700; margin-bottom:8px; }
.tag {
    display:inline-block; background:rgba(255,112,130,.09); color:#ff9ca9;
    border:1px solid rgba(255,112,130,.22); padding:5px 9px; margin:3px;
    border-radius:7px; font:11px 'DM Mono',monospace;
}
.footer { border-top:1px solid var(--line); margin-top:34px; padding-top:17px; color:#7386a5; font-size:11px; }
</style>
""", unsafe_allow_html=True)

SAMPLE_PHISHING = """From: security-alert@account-check.example
Subject: URGENT: Your account will be suspended

Dear Customer,

URGENT! Your account will be suspended within 24 hours.
Verify your account immediately and confirm your password:
http://secure-account-verify.example.com/login

Failure to act now may result in your account being closed.

Thank you,
Account Security Team"""

SAMPLE_NORMAL = """From: newsletter@example.org
Subject: Your weekly product update

Hello,

Here is the weekly update you subscribed to.
You can read the latest news and product information on our
usual website whenever it is convenient.

Thank you,
The Newsletter Team"""

if "email_input" not in st.session_state:
    st.session_state.email_input = ""
if "analysis_result" not in st.session_state:
    st.session_state.analysis_result = None

# ---------- SIDEBAR ----------
with st.sidebar:
    st.markdown("## 🛡️ PHISHGUARD")
    st.caption("EMAIL THREAT INTELLIGENCE")
    st.markdown("---")
    st.markdown("**QUICK GUIDE**")
    st.markdown("1. Paste the email content.")
    st.markdown("2. Include sender details and links if available.")
    st.markdown("3. Run the scan and review each indicator.")
    st.markdown("---")
    st.markdown("**RISK LEVELS**")
    st.markdown("🟢 **LOW** — Score 0–29")
    st.markdown("🟠 **MEDIUM** — Score 30–59")
    st.markdown("🔴 **HIGH** — Score 60–100")
    st.markdown("---")
    st.markdown("**PROJECT INFO**")
    st.caption("NC25155 / NC25150")
    st.caption("Python • Streamlit • Pattern matching")
    st.info("This is an educational tool. Never paste real passwords, private messages, or sensitive personal data.")

# ---------- HERO ----------
st.markdown("""
<div class="hero">
  <div class="eyebrow">SECURITY OPERATIONS CENTER / EMAIL ANALYSIS</div>
  <h1>PhishGuard <span style="color:#55def5">Analyzer</span></h1>
  <p>Inspect suspicious messages, uncover common phishing signals, and understand the risks before you click.</p>
  <div style="margin-top:20px"><span class="status-pill"><span class="status-dot"></span> ANALYSIS ENGINE READY</span></div>
</div>
""", unsafe_allow_html=True)

# ---------- INPUT ----------
st.markdown('<div class="section-label">01 / EMAIL INSPECTION</div>', unsafe_allow_html=True)
input_col, info_col = st.columns([1.65, 1], gap="large")

with input_col:
    st.markdown('<div class="panel">', unsafe_allow_html=True)
    st.markdown("### ✉️ Email content")
    sample_choice = st.selectbox("Try a test email", ["Choose a sample...", "Phishing example", "Normal example"])
    load_col, clear_col = st.columns(2)
    with load_col:
        if st.button("＋ Load selected sample", use_container_width=True):
            if sample_choice == "Phishing example":
                st.session_state.email_input = SAMPLE_PHISHING
                st.session_state.analysis_result = None
                st.rerun()
            elif sample_choice == "Normal example":
                st.session_state.email_input = SAMPLE_NORMAL
                st.session_state.analysis_result = None
                st.rerun()
            else:
                st.info("Choose one of the sample emails first.")
    with clear_col:
        if st.button("↺ Clear workspace", use_container_width=True):
            st.session_state.email_input = ""
            st.session_state.analysis_result = None
            st.rerun()
    email_text = st.text_area(
        "Paste the message to inspect",
        key="email_input",
        height=245,
        placeholder="Paste the email here...\n\nTip: include the From address, subject, message, and any links."
    )
    st.caption(f"{len(email_text):,} characters • {len(email_text.split()):,} words")
    scan = st.button("⚡  SCAN EMAIL FOR THREATS", type="primary", use_container_width=True)
    st.markdown('</div>', unsafe_allow_html=True)

with info_col:
    st.markdown('<div class="panel">', unsafe_allow_html=True)
    st.markdown("### 🔎 What gets checked?")
    checks = [
        ("01", "Urgency & pressure", "Threats, deadlines and urgent requests"),
        ("02", "Sensitive information", "Password, account and payment requests"),
        ("03", "Suspicious links", "Unusual URL patterns and website names"),
        ("04", "Sender patterns", "Potentially questionable sender addresses"),
    ]
    for number, heading, description in checks:
        st.markdown(
            f'<div style="display:flex;gap:13px;margin:17px 0;align-items:flex-start">'
            f'<span style="font:12px DM Mono;color:#55def5;background:#17334a;padding:7px 9px;border-radius:8px">{number}</span>'
            f'<div><div style="font-weight:700;color:#eaf3ff">{heading}</div>'
            f'<div class="small-note">{description}</div></div></div>',
            unsafe_allow_html=True
        )
    st.markdown("---")
    st.markdown("**Designed for awareness.**")
    st.markdown('<div class="small-note">The analyzer looks for known warning signs. It does not open links, contact senders, or send your email anywhere.</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

if scan:
    if not email_text.strip():
        st.warning("Paste an email first, then run the scan.")
    else:
        st.session_state.analysis_result = analyze_email(email_text)

# ---------- RESULTS ----------
result = st.session_state.analysis_result
if result is not None:
    st.markdown("---")
    st.markdown('<div class="section-label">02 / THREAT INTELLIGENCE REPORT</div>', unsafe_allow_html=True)
    score = result["score"]
    level = result["level"]
    colors = {"High": "#ff6b7f", "Medium": "#ffbd5c", "Low": "#4de0b2"}
    color = colors.get(level, "#48d9f5")
    count = len(result["indicators"])

    st.markdown(
        f'<div class="panel" style="border-color:{color}55;margin-bottom:16px">'
        f'<div style="display:flex;justify-content:space-between;gap:20px;align-items:center;flex-wrap:wrap">'
        f'<div><div class="metric-label">SCAN COMPLETE / RISK CLASSIFICATION</div>'
        f'<div style="font-size:30px;font-weight:700;color:{color};margin-top:6px">{level.upper()} RISK</div>'
        f'<div class="small-note">Based on the warning signs detected in this message.</div></div>'
        f'<div style="text-align:right"><div class="metric-label">RISK SCORE</div>'
        f'<div style="font-size:42px;font-weight:700;color:#f2f7ff">{score}<span style="font-size:17px;color:#91a3bf"> / 100</span></div></div>'
        f'</div></div>',
        unsafe_allow_html=True
    )
    m1, m2, m3 = st.columns(3)
    with m1:
        st.markdown(f'<div class="metric"><div class="metric-label">RISK SCORE</div><div class="metric-value">{score}<span style="font-size:16px;color:#8498b8"> / 100</span></div><div class="metric-sub">Overall rule-based score</div></div>', unsafe_allow_html=True)
    with m2:
        st.markdown(f'<div class="metric"><div class="metric-label">INDICATORS FOUND</div><div class="metric-value">{count}</div><div class="metric-sub">Categories with matches</div></div>', unsafe_allow_html=True)
    with m3:
        st.markdown(f'<div class="metric"><div class="metric-label">SUSPICIOUS LINKS</div><div class="metric-value">{len(result["suspicious_urls"])}</div><div class="metric-sub">URLs flagged for review</div></div>', unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)
    st.markdown("**Risk score meter**")
    st.progress(score / 100)
    st.caption("0–29 Low  •  30–59 Medium  •  60–100 High")

    if level == "High":
        st.error("🚨 High risk: several warning signs were detected. Do not click links or share personal information.")
    elif level == "Medium":
        st.warning("⚠️ Medium risk: review the sender and links carefully using a separate trusted channel.")
    else:
        st.success("✓ Low risk: few matching warning signs were detected. This does not prove the email is safe.")

    tab_overview, tab_indicators, tab_links, tab_advice = st.tabs([
        "📊 Overview", "🧩 Indicators", "🔗 Links & sender", "🛡️ Recommended action"
    ])

    with tab_overview:
        chart_col, summary_col = st.columns([1, 1.2], gap="large")
        with chart_col:
            st.markdown("#### Indicator distribution")
            if result["indicators"]:
                labels = [item["category"] for item in result["indicators"]]
                values = [item["points"] for item in result["indicators"]]
                fig, ax = plt.subplots(figsize=(5, 3.6), facecolor="#101a2d")
                ax.set_facecolor("#101a2d")
                wedges, _ = ax.pie(values, startangle=90, wedgeprops={"width": .38, "edgecolor": "#101a2d"})
                ax.text(0, 0, str(count), ha="center", va="center", color="#f2f7ff", fontsize=25, fontweight="bold")
                ax.text(0, -.18, "signals", ha="center", va="center", color="#91a3bf", fontsize=9)
                legend = ax.legend(wedges, labels, loc="lower center", bbox_to_anchor=(.5, -0.25), ncol=1, frameon=False, fontsize=8)
                for text_item in legend.get_texts():
                    text_item.set_color("#c5d3e8")
                st.pyplot(fig, use_container_width=True)
                plt.close(fig)
            else:
                st.info("No matching indicators were found.")
        with summary_col:
            st.markdown("#### Scan summary")
            st.markdown('<div class="panel">', unsafe_allow_html=True)
            st.markdown(f"**Classification:** {level}")
            st.markdown(f"**Score:** {score} / 100")
            st.markdown(f"**Indicator categories:** {count}")
            st.markdown(f"**Flagged URLs:** {len(result['suspicious_urls'])}")
            st.markdown(f"**Flagged sender addresses:** {len(result['suspicious_senders'])}")
            st.markdown('</div>', unsafe_allow_html=True)

    with tab_indicators:
        st.markdown("#### Why did the analyzer flag this email?")
        if result["indicators"]:
            for item in result["indicators"]:
                tags = "".join(f'<span class="tag">{escape(str(match))}</span>' for match in item["matches"])
                st.markdown(
                    f'<div class="indicator-card"><div class="indicator-title">{escape(item["category"])}</div>'
                    f'{tags}<div class="small-note" style="margin-top:10px">Score contribution: up to {item["points"]} points</div></div>',
                    unsafe_allow_html=True
                )
        else:
            st.info("No matching phishing indicators were found in the message.")

    with tab_links:
        link_col, sender_col = st.columns(2, gap="large")
        with link_col:
            st.markdown("#### 🔗 Suspicious links")
            if result["suspicious_urls"]:
                for item in result["suspicious_urls"]:
                    st.markdown(f'<div class="indicator-card"><div style="font-family:DM Mono;color:#ff9ca9;overflow-wrap:anywhere">{escape(item["url"])}</div>', unsafe_allow_html=True)
                    for reason in item["reasons"]:
                        st.caption("⚠️ " + reason)
                    st.markdown("</div>", unsafe_allow_html=True)
            else:
                st.success("No suspicious URL patterns were detected.")
        with sender_col:
            st.markdown("#### ✉️ Sender address checks")
            if result["suspicious_senders"]:
                for sender in result["suspicious_senders"]:
                    st.markdown(f'<div class="indicator-card" style="font-family:DM Mono;color:#ffbd5c">{escape(sender)}</div>', unsafe_allow_html=True)
            else:
                st.success("No sender-address warning pattern was detected.")

    with tab_advice:
        st.markdown("#### Your next steps")
        if level == "High":
            advice = [
                "Do not click links or open unexpected attachments.",
                "Never provide passwords, payment details, or verification codes.",
                "Contact the organisation through its official website or known phone number.",
                "Report the message to your email provider or IT/security team."
            ]
        elif level == "Medium":
            advice = [
                "Check the full sender address carefully.",
                "Do not use links in the message; visit the official website yourself.",
                "Verify unexpected requests through a separate trusted channel.",
                "Be cautious with attachments and requests for personal information."
            ]
        else:
            advice = [
                "Stay cautious even when the score is low.",
                "Check the sender and destination of links before interacting.",
                "Be careful with unexpected attachments or requests.",
                "When in doubt, verify through an official channel."
            ]
        for item in advice:
            st.markdown(f"- {item}")
        st.info("A low score does not guarantee that an email is safe. Attackers can write convincing messages that do not match these rules.")

    st.caption("Detection is rule-based and educational. Results may include false positives or false negatives.")

st.markdown('<div class="footer">PHISHGUARD ANALYZER · NC25155 / NC25150 · BUILT WITH PYTHON + STREAMLIT · EDUCATIONAL CYBERSECURITY PROJECT</div>', unsafe_allow_html=True)
