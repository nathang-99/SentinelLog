def parse_logs(file_path):
    events = []
    with open(file_path, "r") as file:
        for line in file:
            clean_line = line.strip()
            parts = clean_line.split()
            if len(parts) != 5:
                print("Warning: Invalid log entry")
                continue
            event = {
                "date": parts[0],
                "time": parts[1],
                "status": parts[2],
                "username": parts[3],
                "ip": parts[4]
            }
            events.append(event)
    return events

if __name__ == "__main__":
    result = parse_logs("logs/auth.log")
    print(result)
    print(len(result))


