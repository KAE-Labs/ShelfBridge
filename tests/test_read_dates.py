"""Reading history: parsing, and what each export does with it."""
import datetime
import sys
import types

import pytest

from calibre_plugins.shelf_bridge import read_dates as R

# The example from GitHub issue #1.
HISTORY = ("2022-08-24,2022-08-25;2023-02-18,2023-02-19;2024-04-05,2024-04-06;"
           "2025-02-15,2025-02-15;2026-01-16,2026-01-18")


def _book(value):
    sessions, _ = R.parse_sessions(value)
    return {"title": "Dune", "read_sessions": sessions,
            "read_dates": R.finish_dates(sessions)}


def test_history_round_trips():
    sessions, skipped = R.parse_sessions(HISTORY)
    assert len(sessions) == 5 and not skipped
    assert sessions[0] == ("2022-08-24", "2022-08-25")
    assert R.format_sessions(sessions) == HISTORY


@pytest.mark.parametrize("value, expected", [
    (",2024-04-06", [("", "2024-04-06")]),
    ("2024-04-06", [("", "2024-04-06")]),
    ("2024/4/6 , 2024/4/7 ;", [("2024-04-06", "2024-04-07")]),
    ("<p>2024-04-05,2024-04-06</p>", [("2024-04-05", "2024-04-06")]),
    ("2024-04-05,", [("2024-04-05", "")]),
    (("2024-04-06", "2023-01-02"), [("", "2023-01-02"), ("", "2024-04-06")]),
    (datetime.date(2024, 4, 6), [("", "2024-04-06")]),
    (datetime.datetime(2024, 4, 6, 23, 0), [("", "2024-04-06")]),
    (None, []), ("", []), (";,;", []),
])
def test_accepted_formats(value, expected):
    assert R.parse_sessions(value) == (expected, [])


def test_bad_entries_are_reported_and_good_ones_kept():
    sessions, skipped = R.parse_sessions("soon;2024-13-01;2024-01-01,2024-01-02,2024-01-03;,2024-04-06")
    assert sessions == [("", "2024-04-06")]
    assert skipped == ["soon", "2024-13-01", "2024-01-01,2024-01-02,2024-01-03"]


def test_utc_datetime_uses_the_local_day(monkeypatch):
    # Midnight on 1 May in Sydney is still 30 April in UTC.
    sydney = datetime.timezone(datetime.timedelta(hours=10))
    fake = types.ModuleType("calibre.utils.date")
    fake.as_local_time = lambda value: value.astimezone(sydney)
    monkeypatch.setitem(sys.modules, "calibre.utils.date", fake)
    stored = datetime.datetime(2023, 4, 30, 14, 0, tzinfo=datetime.timezone.utc)
    assert R.local_iso_date(stored) == "2023-05-01"


def test_sheet_columns():
    from calibre_plugins.shelf_bridge.columns import column_value
    # Out of order on purpose: "Date Read" is the latest, not the first listed.
    book = _book("2026-01-16,2026-01-18;2022-08-24,2022-08-25;2026-02-01,")
    assert column_value(book, "read_dates") == "2026-01-18"
    assert column_value(book, "read_sessions") == (
        "2022-08-24,2022-08-25;2026-01-16,2026-01-18;2026-02-01,")
    assert column_value(book, "read_count") == "2"      # unfinished read not counted
    assert column_value({}, "read_sessions") == column_value({}, "read_count") == ""


def test_new_columns_are_off_by_default():
    from calibre_plugins.shelf_bridge.columns import default_columns
    enabled = {c["field"]: c["enabled"] for c in default_columns()}
    assert enabled["read_dates"]
    assert not enabled["read_sessions"] and not enabled["read_count"]


def test_goodreads_gets_latest_date_and_count():
    from calibre_plugins.shelf_bridge.adapters.csv_schema import goodreads_row
    row = goodreads_row(_book(HISTORY))
    assert (row["Date Read"], row["Read Count"], row["Exclusive Shelf"]) == ("2026/01/18", "5", "read")


def test_extract_books_reads_the_chosen_text_column():
    from test_books import MockDb, _Meta
    from calibre_plugins.shelf_bridge.books import extract_books

    class Db(MockDb):
        def field_for(self, col, bid):
            return HISTORY if col == "#shelf" else None

    db = Db({1: _Meta(title="Dune")})
    assert len(extract_books(db, read_dates_column="#shelf")[0]["read_sessions"]) == 5
    assert extract_books(db)[0]["read_dates"] == []


@pytest.mark.parametrize("meta, ok", [
    ({"datatype": "datetime", "is_multiple": {}}, True),
    ({"datatype": "text", "is_multiple": {}}, True),
    ({"datatype": "comments", "is_multiple": {}}, True),
    ({"datatype": "text", "is_multiple": {"ui_to_list": ","}}, False),
    ({"datatype": "bool", "is_multiple": {}}, False),
])
def test_supported_columns(meta, ok):
    assert R.is_supported_column(meta) is ok
