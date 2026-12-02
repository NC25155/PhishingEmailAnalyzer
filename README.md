# Phishing Email Analyzer (NC25155 / NC25150)

An educational Python project that checks email text for common phishing warning signs. It includes two graphical interfaces:
- **Streamlit web GUI** — opens in a browser.   https://phishing-emailanalyzer.streamlit.app/
- **Tkinter desktop GUI** — opens as a normal desktop window.

## Features
- Risk score from 0 to 100
- Low, Medium, or High risk classification
- Detection of suspicious keywords, links, and sender-address patterns
- Indicator breakdown and safety recommendations
- Sample email button and clear button in the desktop GUI

## 1. Download the project in Kali Linux

Open Terminal and enter these commands one by one:

    sudo apt update
    sudo apt install -y git python3 python3-pip python3-venv python3-tk
    git clone https://github.com/NC25155/PhishingEmailAnalyzer.git
    cd PhishingEmailAnalyzer

If you already downloaded the ZIP from GitHub, extract it, open Terminal in the extracted PhishingEmailAnalyzer folder, and continue below.

## 2. Install the Python libraries

Run these commands inside the project folder:

    python3 -m venv venv
    source venv/bin/activate
    python -m pip install --upgrade pip
    pip install -r requirements.txt

When the environment is active, the terminal usually shows (venv) at the start of the line.

## 3. Start the Streamlit GUI (browser)

    streamlit run app.py

Streamlit normally opens the browser automatically. If it does not, copy the Local URL printed in the terminal (usually http://localhost:8501) into Firefox.

To stop it, click the terminal and press Ctrl + C.

## 4. Start the desktop GUI (normal application window)

Keep the virtual environment active, then run:

    python gui.py

A desktop window will open. Paste an email, click Analyze Email, or click Load Sample to test it. Click Clear to start again.

To close it, close the window.

## 5. Run it again later

Open Terminal and enter:

    cd PhishingEmailAnalyzer
    source venv/bin/activate
    streamlit run app.py

For the desktop window, use python gui.py instead of streamlit run app.py.

## Project files
- app.py: Streamlit browser dashboard.
- gui.py: Tkinter desktop application.
- analyzer.py: shared phishing detection and scoring logic.
- requirements.txt: Python libraries.

## How it works
The analyzer uses regular expressions and keyword matching to identify common warning signs, assigns points to detected indicators, and calculates a capped score.

## Important limitation
This is an educational, rule-based analyzer, not a full machine-learning or NLP detection system. It can produce false positives and false negatives. A low score does not prove an email is safe. Never enter real passwords or sensitive personal information into a test email.
