import re


from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path



SSH_PATTERN = re.compile(
    r"^(?P<timestamp>\S+)\s+.*?"
    r"\bsshd(?:-session|-auth)?\[\d+\]:\s+"
    r"Failed password for .+? "
    r"from (?P<source_ip>\S+) port \d+\b"
)


def parse_line(line: str) -> tuple[datetime, str] | None:

    match = SSH_PATTERN.search(line)

    if match is None:
        return None


    try:
        # Extract and normalze the timestamp.
        timestamp = datetime.fromisoformat(
            match.group("timestamp")
        )

        if timestamp.tzinfo is None:
            return None

        timestamp = timestamp.astimezone(timezone.utc)

        # validate and normalize the source IP address.
        source_ip = str(
            ip_address(match.group("souce_ip"))
        )



    except ValueError:
        return None

    return timestamp, source_ip




def parse_logs(
        file_path: str | Path
) -> list[tuple[datetime, str]]:

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(
            f"log file not found or not a regular file: {path}"
        )

    events = []

    with path.open(
        "r",
        encoding="utf-8",
        errors="replace"
    ) as log_file:

        for line in log_file:
            event = parse_line(line)

            if event is not None:
                events.append(event)

    return events


