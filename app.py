import streamlit as st
import matplotlib.pyplot as plt
from html import escape
from analyzer import analyze_email

st.set_page_config(page_title="Phishing Email Analyzer", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.main {background-color: #f5f7fb;}
.block-container {padding-top: 2rem; padding-bottom: 2rem;}
.metric-card {
    background: white; padding: 18px; border-radius: 12px;
    border: 1px solid #e5e9f2; min-height: 115px;
}
.risk-high {color: #b42318; font-weight: 800;}
.risk-medium {color: #b54708; font-weight: 800;}
.risk-low {color: #067647; font-weight: 800;}
.tag {
    display: inline-block; background: #fff0ed; color: #b42318;
    padding: 5px 9px; border-radius: 6px; margin: 3px;
    border: 1px solid #ffd5cc; font-size: 0.9rem;
}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Phishing Email Analyzer")
st.caption("NC25155 / NC25150 • Email security analysis dashboard")
st.write("Paste an email below to check for common phishing warning signs.")

sample_email = """Dear Customer,

URGENT: Your account will be suspended within 24 hours.
Please verify your account and confirm your password immediately:
http://secure-account-verify.example.com/login

Failure to act now may result in your account being closed.

Thank you,
Account Security Team
"""

with st.expander("Load a sample phishing email"):
    st.code(sample_email)

email_text = st.text_area(
    "Email content",
    height=230,
    placeholder="Paste the full email here, including its sender and links if available..."
)

if st.button("🔍 Analyze Email", type="primary", use_container_width=True):
    if not email_text.strip():
        st.warning("Please paste an email before clicking Analyze Email.")
    else:
        result = analyze_email(email_text)
        st.divider()
        st.subheader("Analysis results")

        score_col, level_col, count_col = st.columns(3)
        with score_col:
            st.metric("Risk score", f"{result['score']} / 100")
        with level_col:
            st.markdown(
                f'<div class="metric-card"><p>Risk level</p>'
                f'<h2 class="risk-{result["level"].lower()}">{result["level"].upper()}</h2></div>',
                unsafe_allow_html=True
            )
        with count_col:
            st.metric("Indicators detected", len(result["indicators"]))

        st.progress(result["score"] / 100)

        if result["level"] == "High":
            st.error("High risk: this email contains several phishing warning signs. Do not click its links or share personal information.")
        elif result["level"] == "Medium":
            st.warning("Medium risk: this email contains warning signs. Check the sender and website independently before taking action.")
        else:
            st.success("Low risk: few common warning signs were detected. This does not guarantee that the email is safe.")

        left, right = st.columns(2)
        with left:
            st.subheader("Suspicious keywords and indicators")
            if result["indicators"]:
                for item in result["indicators"]:
                    st.markdown(f"**{item['category']}**")
                    for match in item["matches"]:
                        st.markdown(f'<span class="tag">{escape(match)}</span>', unsafe_allow_html=True)
                    st.caption(f"Contribution to score: up to {item['points']} points")
            else:
                st.info("No matching phishing indicators were found.")

        with right:
            st.subheader("Indicator breakdown")
            if result["indicators"]:
                labels = [item["category"] for item in result["indicators"]]
                values = [item["points"] for item in result["indicators"]]
                fig, ax = plt.subplots(figsize=(6, 4))
                ax.pie(values, labels=labels, autopct="%1.0f%%", startangle=90)
                ax.axis("equal")
                st.pyplot(fig, use_container_width=True)
                plt.close(fig)
            else:
                st.info("The chart will appear when indicators are detected.")

        st.subheader("Suspicious links")
        if result["suspicious_urls"]:
            for item in result["suspicious_urls"]:
                st.markdown(f"- `{item['url']}`")
                for reason in item["reasons"]:
                    st.caption(f"Warning: {reason}")
        else:
            st.write("No suspicious URL patterns were detected.")

        st.subheader("Sender address checks")
        if result["suspicious_senders"]:
            for sender in result["suspicious_senders"]:
                st.write(f"- `{sender}`")
        else:
            st.write("No sender-address warning pattern was detected.")

        st.subheader("Recommended action")
        if result["level"] == "High":
            st.write("Do not click links, open unexpected attachments, reply, or provide passwords or verification codes. Contact the organization using its official website or phone number.")
        elif result["level"] == "Medium":
            st.write("Be careful. Verify the sender through a separate trusted channel and inspect links without opening them.")
        else:
            st.write("Continue to be cautious. Check the sender address and destination of any link before interacting.")

        st.caption("Educational project: this analyzer uses simple rules and pattern matching. It can produce false positives and false negatives; it cannot prove that an email is safe.")

st.divider()
st.caption("Phishing Email Analyzer • Built with Python, Streamlit, regular expressions and Matplotlib")
