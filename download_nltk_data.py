"""
Script to download NLTK data.
Run this BEFORE running main.py

HTTPS certificate verification stays ON. If this Python has no CA bundle
(common with the python.org installers on macOS), certifi's bundle is used
instead -- see use_certifi_if_no_system_ca() below. On macOS you can also run
"Install Certificates.command" from your Python folder once.
"""
import os
import ssl

import nltk


def use_certifi_if_no_system_ca():
    paths = ssl.get_default_verify_paths()
    if paths.cafile or paths.capath:
        return  # the system CA store is usable
    try:
        import certifi
    except ImportError:
        return
    if os.path.exists(certifi.where()):
        os.environ.setdefault('SSL_CERT_FILE', certifi.where())


use_certifi_if_no_system_ca()

# Download required NLTK data
print("Downloading NLTK data...")
nltk.download('stopwords')
nltk.download('punkt')
nltk.download('wordnet')
nltk.download('averaged_perceptron_tagger')
print("NLTK data downloaded successfully!")
