import argparse
from parser import parse_logs
from analyzer import count_failed_logins
from analyzer import detect_brute_force
from analyzer import detect_suspicious_logins
from reporter import generate_report

argument_parser = argparse.ArgumentParser(
    description="SentinelLog - Security Log Analysis Tool"
)
argument_parser.add_argument(
    "logfile",
    help="Path to the log file"
)
argument_parser.add_argument(
    "--threshold",
    type=int,
    default=5,
    help="Number of failed attempts required to trigger an alert"
)
args = argument_parser.parse_args()

if args.threshold <= 0:
    argument_parser.error("Threshold must be greater than 0.")

try:
    events = parse_logs(args.logfile)
except FileNotFoundError:
    argument_parser.error(f"The file does not exist: {args.logfile}")
except PermissionError:
    argument_parser.error(f"Permission denied: {args.logfile}")
except IsADirectoryError:
    argument_parser.error(f"Expected file, not a directory: {args.logfile}")

failed_logins = count_failed_logins(events)
suspicious_ips = detect_brute_force(failed_logins, args.threshold)
suspicious_logins = detect_suspicious_logins(events, args.threshold)

generate_report(events, suspicious_ips, suspicious_logins)