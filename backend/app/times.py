from datetime import datetime, timezone


def utc(value: datetime) -> datetime:
    """SQLite loses timezone offsets when reading our UTC columns."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)
