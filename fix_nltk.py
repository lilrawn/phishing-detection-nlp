#!/usr/bin/env python3
"""
Fix NLTK data download issues caused by a missing CA certificate bundle,
without switching certificate verification off
"""
import ssl
import nltk
import os

def fix_ssl_and_download():
    """Make HTTPS verification work, then download NLTK data"""
    # If this Python has no CA bundle (common with python.org builds on
    # macOS), use certifi's. Verification stays ON either way.
    paths = ssl.get_default_verify_paths()
    if not (paths.cafile or paths.capath):
        try:
            import certifi
            if os.path.exists(certifi.where()):
                os.environ.setdefault('SSL_CERT_FILE', certifi.where())
        except ImportError:
            print("⚠️ No CA bundle found. Run: pip install certifi "
                  "(or on macOS, 'Install Certificates.command' in your Python folder)")

    # Create nltk_data directory if it doesn't exist
    nltk_data_dir = os.path.expanduser('~/nltk_data')
    os.makedirs(nltk_data_dir, exist_ok=True)
    
    # Add to nltk path
    nltk.data.path.append(nltk_data_dir)
    
    # Download required packages
    packages = ['punkt', 'punkt_tab', 'stopwords', 'wordnet']
    
    for package in packages:
        try:
            print(f"Downloading {package}...")
            nltk.download(package, quiet=False, download_dir=nltk_data_dir)
            print(f"✅ {package} downloaded successfully")
        except Exception as e:
            print(f"❌ Error downloading {package}: {e}")
    
    print("\n" + "="*60)
    print("📦 NLTK Data Installation Complete")
    print("="*60)
    print(f"Data installed at: {nltk_data_dir}")
    
    # Test tokenization
    try:
        from nltk.tokenize import word_tokenize
        test_text = "This is a test sentence."
        tokens = word_tokenize(test_text)
        print(f"✅ Tokenization test passed: {tokens}")
    except Exception as e:
        print(f"❌ Tokenization test failed: {e}")

if __name__ == "__main__":
    fix_ssl_and_download()