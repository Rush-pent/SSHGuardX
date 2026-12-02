
from collections import defaultdict, deque
from datetime import datetime, timedelta
from dataclasses import dataclass


DEFAULT_THRESHOLD = 5
DEFAULT_TIME_WINDOW = 60


@dataclass(frozen=True)
class BruteForceAlert:
    source_ip: str
    failed_attempts: int
    first_seen: datetime
    last_seen: datetime


def detect_bruteforce(
    events: list[tuple[datetime, str]],
    threshold: int = DEFAULT_THRESHOLD,
    time_window: int = DEFAULT_TIME_WINDOW
) -> list[BruteForceAlert]:

    if threshold < 1:
        raise ValueError("Threshold must be greater than zero.")

    if time_window < 1:
        raise ValueError("Time window must be greater than zero.")

    attempts_by_ip = defaultdict(deque)
    alerts = []

    window = timedelta(seconds=time_window)

    sorted_events = sorted(events, key=lambda event: event[0])

    for timestamp, source_ip in sorted_events:

        attempts = attempts_by_ip[source_ip]

        # Remove attempts outside the detection window.
        while attempts and timestamp - attempts[0] > window:
            attempts.popleft()

        # Register the current failed authentication attempt.
        attempts.append(timestamp)

        # Generate an alert when the threshold is reached.
        if len(attempts) == threshold:
            alert = BruteForceAlert(
                source_ip=source_ip,
                failed_attempts=len(attempts),
                first_seen=attempts[0],
                last_seen=timestamp
            )

            alerts.append(alert)

    return alerts