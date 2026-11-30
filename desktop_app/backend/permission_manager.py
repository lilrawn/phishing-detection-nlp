"""
Permission manager - Handles user permissions and system integration
"""
import os
import sys
import json
import platform
import ctypes
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, simpledialog
from cryptography.fernet import Fernet, MultiFernet

# Where the encryption key for saved passwords/API keys lives. It used to be
# a plain file next to config.json, so anyone who could read config.json
# could usually read the key too -- that's obfuscation, not protection.
# The OS keyring (Windows Credential Manager, macOS Keychain, Linux Secret
# Service) stores it encrypted under the user's login instead. If no
# keyring is available (e.g. a headless Linux box), the old key file is
# still used, so nothing breaks.
KEYRING_SERVICE = 'PhishingDetector'
KEYRING_USERNAME = 'credential-encryption-key'


def _keyring_module():
    try:
        import keyring
        return keyring
    except Exception:
        return None


class PermissionManager:
    """Manage user permissions for email access and system integration"""

    def __init__(self):
        self.os_name = platform.system()
        self.config_dir = Path.home() / '.phishing_detector'
        self.config_file = self.config_dir / 'config.json'
        self.key_file = self.config_dir / '.key'
        self.permissions = self.load_permissions()
        
    def load_permissions(self):
        """Load saved permissions"""
        if self.config_file.exists():
            try:
                with open(self.config_file, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, OSError) as e:
                print(f"⚠️ Could not read {self.config_file} ({e}); using defaults")
                return self.get_default_permissions()
        return self.get_default_permissions()
    
    def get_default_permissions(self):
        """Default permission structure"""
        return {
            'gmail_access': False,
            'browser_monitoring': False,
            'notifications': True,
            'background_running': False,
            'gmail_accounts': [],
            'gemini_api_key': None,  # encrypted like gmail_accounts[].password; see encrypt_password()
            'settings': {
                'check_interval': 30,  # seconds
                'auto_scan': True,
                'show_notifications': True,
                'sound_alerts': True,
                'ml_weight': 0.7  # fraction of the score from the ML model vs. rule-based checks
            }
        }
    
    def save_permissions(self):
        """Save permissions to config file"""
        self.config_dir.mkdir(exist_ok=True)
        with open(self.config_file, 'w') as f:
            json.dump(self.permissions, f, indent=2)
    
    def request_gmail_permission(self):
        """Request Gmail access permission"""
        root = tk.Tk()
        root.withdraw()
        
        message = (
            "🔐 Gmail Access Required\n\n"
            "Phishing Detector needs access to your Gmail account to:\n"
            "• Scan incoming emails for phishing attempts\n"
            "• Protect you from malicious links\n"
            "• Alert you about suspicious messages\n\n"
            "Your email credentials will be stored locally and encrypted.\n"
            "No data is ever sent to external servers.\n\n"
            "Do you want to grant access?"
        )
        
        result = messagebox.askyesno("Permission Required", message)
        
        if result:
            # Get Gmail credentials
            email = simpledialog.askstring("Gmail Login", "Enter your Gmail address:", parent=root)
            if email:
                password = simpledialog.askstring("Gmail Login", "Enter your App Password:", 
                                                 parent=root, show='*')
                if password:
                    self.permissions['gmail_access'] = True
                    self.permissions['gmail_accounts'].append({
                        'email': email,
                        'password': self.encrypt_password(password),
                        'enabled': True
                    })
                    self.save_permissions()
                    messagebox.showinfo("Success", "✅ Gmail access granted!")
                    return True
        
        return False
    
    def request_browser_permission(self):
        """Request browser monitoring permission"""
        root = tk.Tk()
        root.withdraw()
        
        message = (
            "🌐 Browser Monitoring Permission\n\n"
            "Phishing Detector can monitor your browser tabs to:\n"
            "• Detect when you're on Gmail\n"
            "• Scan emails you're reading\n"
            "• Alert you about phishing websites\n\n"
            "This requires browser extension installation.\n\n"
            "Do you want to enable browser monitoring?"
        )
        
        result = messagebox.askyesno("Permission Required", message)
        
        if result:
            self.permissions['browser_monitoring'] = True
            self.save_permissions()
            self.show_browser_extension_instructions()
            return True
        return False
    
    def show_browser_extension_instructions(self):
        """Show instructions for browser extension"""
        root = tk.Tk()
        root.withdraw()
        
        message = (
            "📦 Browser Extension Setup\n\n"
            "To enable browser monitoring:\n\n"
            "1. Open Chrome/Edge/Firefox\n"
            "2. Go to extensions page\n"
            "3. Enable 'Developer Mode'\n"
            "4. Load unpacked extension from:\n"
            f"   {self.config_dir / 'extension'}\n\n"
            "The extension files have been copied to this location."
        )
        
        messagebox.showinfo("Browser Extension", message)
    
    def request_background_permission(self):
        """Request permission to run in background"""
        root = tk.Tk()
        root.withdraw()
        
        message = (
            "🔄 Background Running Permission\n\n"
            "Phishing Detector can run in the background to:\n"
            "• Continuously monitor for threats\n"
            "• Show real-time notifications\n"
            "• Start automatically with your computer\n\n"
            "Do you want to enable background running?"
        )
        
        result = messagebox.askyesno("Permission Required", message)
        
        if result:
            self.permissions['background_running'] = True
            self.save_permissions()
            self.setup_autostart()
            return True
        return False
    
    def setup_autostart(self):
        """Setup application to start with system"""
        if self.os_name == 'Windows':
            self.setup_windows_autostart()
        elif self.os_name == 'Darwin':
            self.setup_macos_autostart()
        elif self.os_name == 'Linux':
            self.setup_linux_autostart()
    
    def setup_windows_autostart(self):
        """Add to Windows startup"""
        import winreg
        
        key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
        app_path = sys.executable
        script_path = Path(__file__).parent.parent / 'main.py'
        
        try:
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path, 0, winreg.KEY_SET_VALUE)
            winreg.SetValueEx(key, 'PhishingDetector', 0, winreg.REG_SZ, f'"{app_path}" "{script_path}" --background')
            winreg.CloseKey(key)
        except Exception as e:
            print(f"Failed to set autostart: {e}")
    
    def setup_macos_autostart(self):
        """Add to macOS startup items"""
        plist_path = Path.home() / 'Library/LaunchAgents/com.phishingdetector.plist'
        app_path = sys.executable
        script_path = Path(__file__).parent.parent / 'main.py'
        
        plist_content = f'''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.phishingdetector</string>
    <key>ProgramArguments</key>
    <array>
        <string>{app_path}</string>
        <string>{script_path}</string>
        <string>--background</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
</dict>
</plist>'''
        
        plist_path.write_text(plist_content)
        os.system(f'launchctl load {plist_path}')

    def setup_linux_autostart(self):
        """Add to Linux startup via the XDG autostart spec (works across
        GNOME/KDE/XFCE etc. without needing systemd)."""
        autostart_dir = Path.home() / '.config' / 'autostart'
        autostart_dir.mkdir(parents=True, exist_ok=True)
        desktop_entry_path = autostart_dir / 'phishingdetector.desktop'

        app_path = sys.executable
        script_path = Path(__file__).parent.parent / 'main.py'

        desktop_entry = f'''[Desktop Entry]
Type=Application
Name=Phishing Detector
Comment=Real-time phishing email detection
Exec="{app_path}" "{script_path}" --background
Icon=phishingdetector
Terminal=false
X-GNOME-Autostart-enabled=true
'''
        desktop_entry_path.write_text(desktop_entry)
        os.chmod(desktop_entry_path, 0o755)

    def _keyring_get(self):
        """Return (keyring_usable, key or None)."""
        keyring = _keyring_module()
        if keyring is None:
            return False, None
        try:
            value = keyring.get_password(KEYRING_SERVICE, KEYRING_USERNAME)
        except Exception as e:  # e.g. keyring.errors.NoKeyringError
            print(f"⚠️ OS keyring unavailable ({e}); using the local key file")
            return False, None
        return True, (value.encode() if value else None)

    def _keyring_set(self, key):
        """Store the key in the OS keyring; True only if it reads back intact."""
        keyring = _keyring_module()
        if keyring is None:
            return False
        try:
            keyring.set_password(KEYRING_SERVICE, KEYRING_USERNAME, key.decode())
            return keyring.get_password(KEYRING_SERVICE, KEYRING_USERNAME) == key.decode()
        except Exception as e:
            print(f"⚠️ Could not save the key to the OS keyring ({e}); using the local key file")
            return False

    def _read_key_file(self):
        try:
            return self.key_file.read_bytes().strip() or None
        except OSError:
            return None

    def _write_key_file(self, key):
        self.config_dir.mkdir(exist_ok=True)
        self.key_file.write_bytes(key)
        os.chmod(self.key_file, 0o600)

    def _get_or_create_key(self):
        """Return the Fernet key used for new encryptions, creating it on
        first use. Prefers the OS keyring; a key found in the old key file
        is moved into the keyring (and the file deleted) once the keyring
        is confirmed to hold it."""
        if getattr(self, '_key_cache', None):
            return self._key_cache

        keyring_usable, key = self._keyring_get()
        if not key:
            file_key = self._read_key_file()
            if file_key:
                key = file_key
                if keyring_usable and self._keyring_set(file_key):
                    try:
                        self.key_file.unlink()
                        print("🔐 Moved the credential encryption key into the OS keyring")
                    except OSError:
                        pass  # harmless: _fernet() still accepts this key
            else:
                key = Fernet.generate_key()
                if not (keyring_usable and self._keyring_set(key)):
                    self._write_key_file(key)

        self._key_cache = key
        return key

    def _fernet(self):
        """Encrypts with the current key; decrypts with it or, if a key file
        is still around (keyring was briefly unavailable on some run), with
        that key too, so no saved password becomes unreadable."""
        primary = self._get_or_create_key()
        keys = [primary]
        file_key = self._read_key_file()
        if file_key and file_key != primary:
            keys.append(file_key)
        return MultiFernet([Fernet(k) for k in keys])

    def encrypt_password(self, password):
        """Encrypt a password for local storage."""
        return self._fernet().encrypt(password.encode()).decode()

    def decrypt_password(self, encrypted):
        """Decrypt a password previously stored via encrypt_password."""
        return self._fernet().decrypt(encrypted.encode()).decode()
    
    def check_permission(self, permission_name):
        """Check if specific permission is granted"""
        return self.permissions.get(permission_name, False)