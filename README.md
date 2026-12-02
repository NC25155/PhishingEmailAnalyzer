# Phishing Email Analyzer (NC25155 / NC25150)

A beginner-friendly educational project that checks email text for common phishing warning signs and displays a risk score in a Streamlit dashboard.

## Features
- Email text input
- Low, Medium, or High risk classification
- Risk score from 0 to 100
- Detection of suspicious keywords, links, and sender-address patterns
- Indicator breakdown pie chart
- Safety recommendations

## Requirements
- Python 3
- Internet connection for the first installation

## Run on Kali Linux

Open a terminal in this folder and run:

```bash
python3 -m pip install -r requirements.txt
python3 -m streamlit run app.py
```

Streamlit will show a local address. Open that address in your browser.

## Project files
- `app.py`: Streamlit dashboard and chart.
- `analyzer.py`: phishing indicator detection and risk scoring.
- `requirements.txt`: Python libraries.

## How it works
The analyzer uses regular expressions and keyword matching to identify common warning signs, assigns points to detected indicators, and calculates a capped score.

## Important limitation
This is an educational, rule-based analyzer. It is not a full machine-learning or NLP detection system. It can produce false positives and false negatives, and a low score does not prove an email is safe.