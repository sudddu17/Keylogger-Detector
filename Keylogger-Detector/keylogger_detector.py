import psutil

SUSPICIOUS_KEYWORDS = ["keylog", "spy", "logger", "record", "capture"]

def detect_keylogger():
    print("🔍 Scanning running processes for possible keyloggers...\n")
    found_suspicious = False

    for process in psutil.process_iter(['pid', 'name']):
        try:
            process_name = process.info['name'].lower()
            process_id = process.info['pid']

            for keyword in SUSPICIOUS_KEYWORDS:
                if keyword in process_name:
                    print(f"⚠️ ALERT: Suspicious process detected - {process_name} (PID: {process_id})")
                    found_suspicious = True

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

    if not found_suspicious:
        print("✅ No suspicious processes found. Your system looks clean!")

if __name__ == "__main__":
    detect_keylogger()
