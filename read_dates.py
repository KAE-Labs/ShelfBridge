"""Parse a book's reading history from a Calibre custom column.

Two column types are supported:

- a **date** column, holding one finish date;
- a **text** column, holding any number of reads as ``start,finish`` pairs
  separated by semicolons. The start may be blank, and a date on its own counts
  as a finish date::

      2022-08-24,2022-08-25;,2023-02-19;2024-04-06
"""
import datetime
import re

DEFAULT_COLUMN = "#read_date"

_DATE_RE = re.compile(r"^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$")


def is_supported_column(meta):
    """True if a column with this Calibre metadata can hold a reading history.

    Tag-like text columns are excluded: Calibre splits their values on commas,
    which breaks up the start/finish pairs.
    """
    datatype = meta.get("datatype")
    if datatype == "text":
        return not meta.get("is_multiple")
    return datatype in ("datetime", "comments")


def local_iso_date(value):
    """``YYYY-MM-DD`` for a date or datetime, in the user's own time zone.

    Calibre stores dates in UTC, so local midnight can fall on the previous
    UTC day. Convert before dropping the time.
    """
    if isinstance(value, datetime.datetime):
        if value.tzinfo is not None:
            try:
                from calibre.utils.date import as_local_time
                value = as_local_time(value)
            except ImportError:  # outside Calibre (tests)
                value = value.astimezone()
        value = value.date()
    return value.isoformat()


def _parse_date(text):
    match = _DATE_RE.match(text)
    if not match:
        raise ValueError(f"not a date: {text!r}")
    return datetime.date(*map(int, match.groups())).isoformat()


def parse_sessions(value):
    """Return ``(sessions, skipped)`` for a raw custom column value.

    ``sessions`` is a list of ``(start, finish)`` ISO dates, oldest first, with
    ``""`` for a missing side. ``skipped`` lists entries that aren't dates.
    """
    if not value:
        return [], []
    if isinstance(value, datetime.date):  # includes datetime
        return [("", local_iso_date(value))], []

    # Imported here because the adapters package imports this module.
    from calibre_plugins.shelf_bridge.adapters.csv_schema import strip_html
    entries = value if isinstance(value, (list, tuple)) else strip_html(str(value)).split(";")
    sessions, skipped = [], []
    for entry in entries:
        entry = str(entry).strip()
        if not entry:
            continue
        parts = [p.strip() for p in entry.split(",")]
        try:
            if len(parts) > 2:
                raise ValueError("too many dates")
            dates = [_parse_date(p) if p else "" for p in parts]
        except ValueError:
            skipped.append(entry)
            continue
        start, finish = dates if len(dates) == 2 else ("", dates[0])
        if start or finish:
            sessions.append((start, finish))
    sessions.sort(key=lambda s: s[1] or s[0])
    return sessions, skipped


def finish_dates(sessions):
    """Finish dates, most recent first. Unfinished reads are left out."""
    return sorted((finish for _, finish in sessions if finish), reverse=True)


def format_sessions(sessions):
    """The inverse of :func:`parse_sessions`: ``start,finish;start,finish``."""
    return ";".join(f"{start},{finish}" for start, finish in sessions)
