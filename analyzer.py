import re
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = {
    "Urgent language": [
        "urgent", "immediately", "act now", "right now", "within 24 hours",
        "final warning", "account will be suspended", "limited time"
    ],
    "Password or personal information request": [
        "password", "confirm your identity", "verify your account",
        "social security", "credit card", "bank details", "login details",
        "personal information", "one-time code", "otp"
    ],
    "Threatening language": [
        "account will be closed", "account has been locked", "legal action",
        "suspended", "terminated", "unusual activity"
    ],
    "Prize or payment lure": [
        "you have won", "claim your prize", "free gift", "cash prize",
        "refund waiting", "payment failed", "you are eligible"
    ],
}

URL_PATTERN = re.compile(r"""https?://[^\s<>"']+|www\.[^\s<>"']+""", re.IGNORECASE)
EMAIL_PATTERN = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)

SUSPICIOUS_URL_PATTERNS = [
    re.compile(r"@", re.IGNORECASE),
    re.compile(r"xn--", re.IGNORECASE),
    re.compile(r"\d{1,3}(?:\.\d{1,3}){3}"),
    re.compile(r"(login|verify|secure|account|update|password)", re.IGNORECASE),
]

SUSPICIOUS_SENDER_PATTERNS = [
    re.compile(r"@(gmail|yahoo|outlook|hotmail)\.(com|net)$", re.IGNORECASE),
    re.compile(r"(support|security|admin|billing)[._-]?\d+@", re.IGNORECASE),
]


def find_indicators(email_text):
    text = email_text.lower()
    indicators = []

    for category, phrases in SUSPICIOUS_KEYWORDS.items():
        matches = sorted({phrase for phrase in phrases if phrase in text})
        if matches:
            indicators.append({
                "category": category,
                "matches": matches,
                "points": min(25, 8 + 4 * len(matches))
            })

    urls = URL_PATTERN.findall(email_text)
    suspicious_urls = []
    for raw_url in urls:
        cleaned = raw_url.rstrip(".,);!?]")
        candidate = cleaned if cleaned.lower().startswith(("http://", "https://")) else "http://" + cleaned
        host = urlparse(candidate).hostname or ""
        reasons = []

        if not host:
            reasons.append("Could not identify the website address")
        if any(pattern.search(cleaned) for pattern in SUSPICIOUS_URL_PATTERNS):
            reasons.append("Contains a URL pattern commonly worth checking")
        if host and (host.count("-") >= 3 or len(host.split(".")[0]) > 25):
            reasons.append("Unusually formatted website name")

        if reasons:
            suspicious_urls.append({"url": cleaned, "reasons": reasons})

    if suspicious_urls:
        indicators.append({
            "category": "Suspicious links",
            "matches": [item["url"] for item in suspicious_urls],
            "points": min(30, 15 + 5 * (len(suspicious_urls) - 1))
        })

    sender_addresses = EMAIL_PATTERN.findall(email_text)
    suspicious_senders = [
        address for address in sender_addresses
        if any(pattern.search(address) for pattern in SUSPICIOUS_SENDER_PATTERNS)
    ]

    if suspicious_senders:
        indicators.append({
            "category": "Sender address warning",
            "matches": suspicious_senders,
            "points": 15
        })

    return indicators, suspicious_urls, suspicious_senders


def analyze_email(email_text):
    indicators, suspicious_urls, suspicious_senders = find_indicators(email_text)
    score = min(100, sum(item["points"] for item in indicators))

    if score >= 60:
        level = "High"
    elif score >= 30:
        level = "Medium"
    else:
        level = "Low"

    return {
        "score": score,
        "level": level,
        "indicators": indicators,
        "suspicious_urls": suspicious_urls,
        "suspicious_senders": suspicious_senders,
    }
