

def count_failed_logins(events):
    failed_logins = {}

    for event in events:
        if event["status"] == "FAILED":
            ip = event["ip"]
            if ip in failed_logins:
                failed_logins[ip]+= 1
            else:
                failed_logins [ip] = 1
    return failed_logins


def detect_brute_force(failed_logins, threshold=5):
    suspicious_ips = {}

    for ip, count in failed_logins.items():
        if count >= threshold:
            suspicious_ips[ip] = count
    return suspicious_ips

def detect_suspicious_logins(events, threshold = 5):
    failed_attempts = {}
    suspicious_logins = []

    for event in events:
        ip = event["ip"]
        username = event["username"]
        key = (ip, username)
        if event["status"] == "FAILED":
            if key in failed_attempts:
                failed_attempts[key] += 1
            else:
                failed_attempts[key] = 1
        elif event["status"] == "SUCCESS":
            count = failed_attempts.get(key, 0)
            if count >= threshold:
                suspicious_logins.append(event)
            failed_attempts[key] = 0
    return suspicious_logins

