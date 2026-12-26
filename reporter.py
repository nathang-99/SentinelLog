def generate_report(events, suspicious_ips, suspicious_logins):
    print("================================================")
    print("SENTINELLOG SECURITY REPORT")
    print("================================================")

    total_events = len(events)

    success_count = 0
    failure_count = 0
    for event in events:
        if event["status"] == "SUCCESS":
            success_count += 1
        if event["status"] == "FAILED":
            failure_count += 1


    print("\n[LOG SUMMARY]")
    print(f"Total events: {total_events}")
    print(f"Success count: {success_count}")
    print(f"Failure count: {failure_count}")
    print("\n[BRUTE-FORCE DETECTION]")
    if not suspicious_ips:
        print("No potential brute-force attacks detected.")
    else:
        for ip, count in suspicious_ips.items():
            print(f"IP address: {ip} \nFailed attempts: {count}")

    print("\n[SUSPICIOUS SUCCESSFUL LOGINS]")
    if len(suspicious_logins) == 0:
        print("No suspicious successful logins detected.")
    else:
        for event in suspicious_logins:
            print(f"Username: {event["username"]}\nIP address: {event["ip"]}\nTimestamp: {event["date"]}, {event["time"]}")

    print("================================================")
    print("END OF REPORT")
    print("================================================")



