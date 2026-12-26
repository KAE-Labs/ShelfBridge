"""Goodreads-import CSV schema — a pure mapping with no I/O.

Extracted so the Goodreads file adapter and the OneDrive upload adapter both
depend on this schema rather than on each other. (review C3: OneDrive previously
reached into ``GoodreadsAdapter._map_book``, a private sibling method.)

StoryGraph accepts this exact format, so it reuses it unchanged.
"""
import re
from html.parser import HTMLParser

GOODREADS_COLUMNS = [
    "Title", "Author", "ISBN", "ISBN13", "My Rating", "Average Rating",
    "Publisher", "Binding", "Number of Pages", "Year Published",
    "Original Publication Year", "Date Read", "Date Added", "Bookshelves",
    "Bookshelves with positions", "Exclusive Shelf", "My Review",
    "Spoiler", "Private Notes", "Read Count", "Owned Copies",
]


class _TagStripper(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._parts = []

    def handle_data(self, data):
        self._parts.append(data)

    def text(self):
        return "".join(self._parts)


def strip_html(value):
    """Strip HTML tags and decode entities using stdlib only. (review M2)"""
    if not value:
        return ""
    parser = _TagStripper()
    try:
        parser.feed(value)
        parser.close()
    except Exception:
        # Malformed markup: fall back to returning what was parsed so far.
        pass
    return parser.text().strip()


# Leading characters that make a spreadsheet interpret a cell as a formula.
# Book metadata often originates from untrusted sources (fetched online, embedded
# in downloaded ebooks), so a title/comment like ``=cmd|'/c calc'!A1`` would run
# as a formula (or trigger DDE) when the exported CSV is opened in Excel /
# LibreOffice / Google Sheets. (CWE-1236 — CSV formula injection.)
# Full-width variants count too: Excel treats them like the ASCII characters.
_FORMULA_START = re.compile(r"[\t\r\n]|\s*[=+\-@＝＋－＠]")
# Where ";" is the list separator, Excel splits a comma-separated file on
# semicolons and ignores our quoting, so a formula can also start after a
# semicolon, tab or line break inside a value. "+" and "-" are left alone in
# plain text such as ";-)" or a "- item" list.
_FORMULA_AFTER_SEPARATOR = re.compile(
    r"([;\t\r\n][\s\"]*)"
    r"(?=[=@＝＠]"
    r"|[+\-＋－](?!\s*\)|\s+[^;\t\r\n|!(=@]*(?:[;\t\r\n]|$)))")


def escape_csv_formula(value):
    """Neutralize CSV/DDE formula injection for a single cell.

    Prefixes a leading formula character with a single quote, which forces the
    spreadsheet app to treat the cell as literal text. Non-string values (ints,
    None) can't carry a formula payload and are returned unchanged.

    Only applied when *writing CSV files*. The Google Sheets adapter writes via
    the API with ``valueInputOption=RAW`` (values stored as literal text), so it
    must NOT be double-escaped there.
    """
    if not isinstance(value, str):
        return value
    start = _FORMULA_START.match(value)
    lead = start.group() if start else ""
    rest = _FORMULA_AFTER_SEPARATOR.sub(r"\1'", value[len(lead):])
    return ("'" if start else "") + lead + rest


def _gr_date(iso_date):
    """Goodreads wants YYYY/MM/DD, not ISO YYYY-MM-DD. (review C4)"""
    if not iso_date:
        return ""
    return str(iso_date)[:10].replace("-", "/")


def goodreads_row(b):
    """Map one BookDict to a Goodreads CSV row dict."""
    rating_calibre = b.get("rating") or 0
    rating_gr = round(rating_calibre / 2) if rating_calibre else 0
    read_dates = b.get("read_dates") or []
    shelf = "read" if (rating_calibre or read_dates) else "to-read"
    review = strip_html(b.get("comments"))
    read_date = _gr_date(read_dates[0] if read_dates else "")

    row = {
        "Title": b.get("title", ""),
        "Author": "; ".join(b.get("authors", [])),
        "ISBN": b.get("isbn") or "",
        "ISBN13": b.get("isbn13") or "",
        "My Rating": rating_gr,
        "Average Rating": "",
        "Publisher": b.get("publisher") or "",
        "Binding": "",
        "Number of Pages": "",
        "Year Published": (b.get("pub_date") or "")[:4],
        "Original Publication Year": "",
        "Date Read": read_date,
        "Date Added": "",
        "Bookshelves": ", ".join(b.get("tags", [])),
        "Bookshelves with positions": "",
        "Exclusive Shelf": shelf,
        "My Review": review,
        "Spoiler": "",
        "Private Notes": "",
        "Read Count": str(len(read_dates)) if (shelf == "read" and read_dates) else ("1" if shelf == "read" else ""),
        "Owned Copies": "1",
    }
    return {k: escape_csv_formula(v) for k, v in row.items()}
