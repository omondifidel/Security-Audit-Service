import os
import sys
import hashlib
import requests
from plyer import notification
from datetime import datetime

# --- CONFIGURATION (Senior Dev Tip: Keep paths absolute for background tasks) ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PASSWORD_FILE = os.path.join(BASE_DIR, "passwords.txt")
LOG_FILE = os.path.join(BASE_DIR, "audit_log.txt")

# --- UTILITY FUNCTIONS ---

def log_event(message):
    """Writes status updates to a file since we can't see the console in background mode."""
    with open(LOG_FILE, "a") as f:
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        f.write(f"[{timestamp}] {message}\n")

def load_passwords():
    """Reads the passwords.txt file safely."""
    if not os.path.exists(PASSWORD_FILE):
        log_event("ERROR: passwords.txt was not found in the directory.")
        return []
    with open(PASSWORD_FILE, 'r') as f:
        # .strip() cleans up any hidden spaces or new lines
        return [line.strip() for line in f if line.strip()]

# --- YOUR CORE LOGIC ---

def pass_hashing(password):
    """Converts plain text to SHA-1 Hash."""
    return hashlib.sha1(password.encode('utf-8')).hexdigest().upper()

def prefix_suffix(hashed_password):
    """Splits hash for k-Anonymity (Security best practice)."""
    return hashed_password[:5], hashed_password[5:]

def sending_to_API(prefix):
    """Queries the Pwned Passwords API."""
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    try:
        response = requests.get(url, timeout=10)
        if response.status_code != 200:
            log_event(f"API Error: Received status code {response.status_code}")
            return None
        return response.text
    except requests.exceptions.RequestException as e:
        log_event(f"Connection Error: {e}")
        return None

def check_for_match(hashes_text, suffix):
    """Searches the API results for our specific password 'tail'."""
    hashes = (line.split(":") for line in hashes_text.splitlines())
    for i, count in hashes:
        if i == suffix:
            return count 
    return 0

# --- THE SYSTEM RUNNER ---

def run_audit():
    passwords = load_passwords()
    
    if not passwords:
        log_event("Audit skipped: No passwords found in file.")
        return
    
    log_event(f"Starting audit for {len(passwords)} passwords...")

    for pwd in passwords:
        full_hash = pass_hashing(pwd)
        head, tail = prefix_suffix(full_hash)
        api_data = sending_to_API(head)
        
        if api_data:
            match_count = check_for_match(api_data, tail)
            
            # This triggers the Windows "Ding" and Notification
            if int(match_count) > 0:
                title = "🚨 BREACH DETECTED"
                msg = f"One of your passwords was found {match_count} times!"
            else:
                title = "✅ Password Secure"
                msg = "No leaks found for this password."

            notification.notify(
                title=title,
                message=msg,
                app_name="Python Security Auditor",
                timeout=5
            )
            
    log_event("Audit finished successfully.")

if __name__ == "__main__":
    run_audit()