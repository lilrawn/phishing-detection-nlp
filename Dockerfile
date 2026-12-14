# Phishing Detector: the detection engine and the local API (port 9877) that
# the browser extension talks to. The desktop dashboard (Tkinter window, tray
# icon, pop-up alerts) isn't included: a container has no screen.
# How to use it: "Run with Docker" in README.md.
FROM python:3.11-slim

ENV PYTHONUTF8=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MPLBACKEND=Agg

WORKDIR /app

# desktop_app/backend/permission_manager.py imports tkinter even when no
# window is shown. The slim image has Python's tkinter module but not the Tk
# library it loads, so add that, then check the import works.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libtk8.6 \
    && rm -rf /var/lib/apt/lists/* \
    && python -c "import tkinter"

# Dependencies first, so editing the code doesn't redo this slow step.
# The extras are what the background service uses from the desktop list
# (desktop_app/installers/requirements_desktop.txt, same versions):
# cryptography for the saved settings, python-whois and tldextract for the
# sender-domain checks.
COPY requirements.txt .
RUN pip install -r requirements.txt \
        cryptography==50.0.0 python-whois==0.9.6 tldextract==5.3.2

# NLTK data goes in a system-wide folder NLTK searches by default, so the app
# needn't download it at start-up. The downloader leaves wordnet.zip readable
# by root only, so open the folder up for the non-root user below.
RUN python -m nltk.downloader -d /usr/local/share/nltk_data \
        stopwords punkt punkt_tab wordnet \
    && chmod -R a+rX /usr/local/share/nltk_data

# Run as an ordinary user, not root. Its home is /data, so the scan history,
# the settings folder (~/.phishing_detector) and caches all live in /data,
# which compose.yaml keeps in a volume.
RUN useradd --uid 10001 --home-dir /data --create-home --shell /usr/sbin/nologin app

COPY . .

# The app creates these folders inside its own folder when it starts (see
# config.py and desktop_app/main.py). Make them now, owned by the app user;
# models/ too, so a retrain inside the container can save its results.
RUN mkdir -p data/raw data/processed results desktop_app/data desktop_app/logs \
        desktop_app/backend/browser_extension/icons \
    && chown -R app:app data results models desktop_app/data desktop_app/logs \
        desktop_app/backend/browser_extension/icons

USER app
ENV HOME=/data \
    PHISHING_DB_PATH=/data/phishing.db \
    PHISHING_API_BIND=0.0.0.0

EXPOSE 9877

# desktop_app/main.py shuts down cleanly on Ctrl+C, which is SIGINT.
STOPSIGNAL SIGINT

HEALTHCHECK --interval=30s --timeout=5s --start-period=90s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:9877/api/health', timeout=4)"

CMD ["python", "desktop_app/main.py", "--background"]
