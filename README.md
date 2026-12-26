# SentinelLog

SentinelLog is a Python-based log analyzer that detects
suspicious authentication patterns.

I developed this project to gain practical experience in
Python, log analysis and cybersecurity, with a particular
interest in security monitoring and threat detection.

## Features

- Parsing and basic validation of authentication logs
- Counting failed login attempts by IP address
- Potential brute-force attack detection
- Detection of successful logins after repeated failed attempts
- Configurable detection threshold
- Security report generation
- Error handling and automated unit tests

## Usage

The project was developed using Python 3.13 and requires
no external libraries.

Clone the repository:

```bash
git clone https://github.com/nathang-99/SentinelLog.git
cd SentinelLog
```

Run the program:

```bash
python main.py logs/auth.log
```

Set a custom detection threshold:

```bash
python main.py logs/auth.log --threshold 6
```

View available arguments:

```bash
python main.py --help
```

## Example Output

```text
[LOG SUMMARY]
Total events: 11
Success count: 5
Failure count: 6

[BRUTE-FORCE DETECTION]
IP address: 203.0.113.45
Failed attempts: 5

[SUSPICIOUS SUCCESSFUL LOGINS]
Username: root
IP address: 203.0.113.45
Timestamp: 2026-12-21, 10:01:12
```

## Project Structure

- `main.py` - Program entry point and command-line interface
- `parser.py` - Log parsing and basic validation
- `analyzer.py` - Detection logic
- `reporter.py` - Report generation
- `logs/` - Simulated authentication logs
- `tests/` - Automated unit tests

## Testing

The project includes 14 automated tests covering detection
logic, log parsing and edge cases.

```bash
python -m unittest discover -s tests -v
```

## Limitations and Future Improvements

The current version uses simulated authentication logs
and assumes that events are in chronological order.
Detection is based on the number of failed attempts
rather than a specific time window.

Potential alerts indicate suspicious activity, not
confirmed attacks.

Planned improvements include:

- Time-based detection
- Support for real Linux authentication logs
- Improved log validation
- Additional detection rules
- JSON and CSV report export

## Author

Nathan Girma

Computer and Systems Sciences student at Stockholm University.