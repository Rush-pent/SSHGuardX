
import argparse
import sys

from pathlib import Path

from detector import (
    detect_bruteforce,
    DEFAULT_THRESHOLD,
    DEFAULT_TIME_WINDOW
)

from log_parser import parse_logs


VERSION = "1.0.0"


def positive_integer(value: str) -> int:

    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Value must be an integer."
        )

    if number < 1:
        raise argparse.ArgumentTypeError(
            "Value must be greater than zero."
        )

    return number


def main() -> int:

    parser = argparse.ArgumentParser(
        prog="SSHGuardX",
        description="SSH Brute Force Detection Tool"
    )

    parser.add_argument(
        "file",
        type=Path,
        help="Path to the SSH log file."
    )

    parser.add_argument(
        "-t",
        "--threshold",
        type=positive_integer,
        default=DEFAULT_THRESHOLD,
        help="Minimum number of failed authentication attempts."
    )

    parser.add_argument(
        "-w",
        "--window",
        type=positive_integer,
        default=DEFAULT_TIME_WINDOW,
        help="Detection time window in seconds."
    )

    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}"
    )

    args = parser.parse_args()

    print("=" * 60)
    print(f"SSHGuardX v{VERSION}")
    print("SSH Brute Force Detection Tool")
    print("=" * 60)

    print(f"\n[*] Log file: {args.file}")
    print(f"[*] Detection threshold: {args.threshold}")
    print(f"[*] Time window: {args.window} seconds")
    print("[*] Analyzing SSH logs...\n")

    try:
        events = parse_logs(args.file)

        alerts = detect_bruteforce(
            events,
            threshold=args.threshold,
            time_window=args.window
        )

    except (OSError, ValueError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    if not events:
        print("[WARNING] No supported failed login events found.")

    elif not alerts:
        print("[OK] No brute force patterns detected.")

    else:
        for index, alert in enumerate(alerts, start=1):

            print(f"[!] BRUTE FORCE ALERT #{index}")
            print("-" * 60)
            print(f"Source IP       : {alert.source_ip}")
            print(f"Failed attempts : {alert.failed_attempts}")
            print(f"First seen      : {alert.first_seen.isoformat()}")
            print(f"Last seen       : {alert.last_seen.isoformat()}")
            print("-" * 60)
            print()

    print("\n" + "=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)
    print(f"Failed authentication events : {len(events)}")
    print(f"Generated security alerts    : {len(alerts)}")
    print("=" * 60)

    return 0


if __name__ == "__main__":
    sys.exit(main())
