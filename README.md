
![SSHGuardX Banner](assets/banner.png)

# SSHGuardX

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![Platform](https://img.shields.io/badge/Platform-Linux-orange)
![Version](https://img.shields.io/badge/Version-1.0.0-blue)
![Tests](https://img.shields.io/badge/Tests-12%2F12-brightgreen)
![Dependencies](https://img.shields.io/badge/Dependencies-None-brightgreen)

## Overview

SSHGuardX is a lightweight Python-based SSH brute force
detection tool designed for security monitoring,
authentication log analysis, and threat detection.

It analyzes SSH authentication logs and identifies
suspicious patterns using a sliding time window
detection algorithm.

## Features

- SSH failed authentication detection
- Sliding time window algorithm
- Configurable detection threshold
- Configurable time window
- IPv4 and IPv6 validation
- UTC timestamp normalization
- Source IP event correlation
- Terminal-based security alerts
- Scan summary
- Automated unit tests
- No external dependencies

## Installation

```bash
git clone https://github.com/Rush-pent/SSHGuardX.git
cd SSHGuardX
```

## Requirements

- Python 3.10 or higher
- Linux
- SSH authentication logs

No additional Python packages are required.

## Usage

Export SSH authentication logs:

```bash
sudo journalctl -u ssh.service -o short-iso --no-pager > ssh.log
```

Run a standard scan:

```bash
python3 main.py ssh.log
```

Customize detection parameters:

```bash
python3 main.py ssh.log -t 10 -w 120
```

Display available arguments:

```bash
python3 main.py --help
```

Display the current version:

```bash
python3 main.py --version
```

## Command-Line Arguments

| Argument | Description | Default |
|----------|-------------|---------|
| file | Path to the SSH log file | Required |
| -t, --threshold | Failed authentication threshold | 5 |
| -w, --window | Detection window in seconds | 60 |
| -h, --help | Display help | - |
| -v, --version | Display version | - |

## Detection Methodology

SSHGuardX groups failed authentication events by source
IP address and evaluates their timestamps within a
configurable sliding time window.

When the number of failed attempts reaches the defined
threshold, a security alert is generated.

The default configuration detects five failed
authentication attempts from the same source IP
within 60 seconds.

## Project Structure

```text
SSHGuardX/
├── assets/
│   └── banner.png
├── tests/
│   └── test_detector.py
├── detector.py
├── log_parser.py
├── main.py
├── README.md
├── LICENSE
└── .gitignore
```

## Unit Testing

Run the automated test suite:

```bash
python3 -m unittest discover -s tests -v
```

Detector test results:

| Metric | Result |
|--------|--------|
| Total tests | 12 |
| Passed | 12 |
| Errors | 0 |
| Success rate | 100% |

## MITRE ATT&CK

The detection logic is relevant to the following technique:

- T1110 - Brute Force
- T1110.001 - Password Guessing

## Limitations

- Supports ISO-formatted timestamps with timezone information.
- Detects failed SSH password authentication events.
- Performs file-based analysis rather than real-time monitoring.
- Does not automatically block suspicious IP addresses.
- Alerts indicate suspicious activity, not confirmed attacks.

## Roadmap

- Real-time log monitoring
- JSON and CSV report export
- Password spraying detection
- Successful login correlation
- Legacy syslog timestamp support
- Alert severity classification

## Disclaimer

SSHGuardX is intended for defensive security monitoring,
educational purposes, and authorized security investigations.

## Author

**Rush-pent**

GitHub: https://github.com/Rush-pent

## License

This project is distributed under the MIT License.
