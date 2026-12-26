"""Goodreads-import CSV schema — a pure mapping with no I/O.

Extracted so the Goodreads file adapter and the OneDrive upload adapter both
depend on this schema rather than on each other. (review C3: OneDrive previously
reached into ``GoodreadsAdapter._map_book``, a private sibling method.)

StoryGraph accepts this exact format, so it reuses it unchanged.
"""
import unicodedata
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


# Book metadata often comes from untrusted sources (fetched online, embedded in
# downloaded ebooks), so a title like ``=cmd|'/c calc'!A1`` could run as a
# formula when the exported CSV is opened in a spreadsheet. (CWE-1236)
_FORMULA_LEADERS = "=+-@＝＋－＠"
# Characters that can start a new cell or row. Where ";" is the list separator,
# Excel splits our file on semicolons and ignores the quoting around a value, so
# a formula can start in the middle of one.
_CELL_BREAKS = ";\t\r\n"


def _is_ignorable(ch):
    """True for characters that may sit between a cell's start and a formula."""
    return ch == '"' or ch.isspace() or unicodedata.category(ch) in ("Cc", "Cf")


def escape_csv_formula(value):
    """Neutralize CSV/DDE formula injection in a single cell.

    Wherever a spreadsheet could start a cell, a formula character gets a single
    quote in front, which makes the cell literal text. Two common pieces of
    plain text are treated separately: the hyphen of a "- item" list becomes an
    en dash, and ";-)" is kept, since "-)" can't begin a valid formula.

    Only applied when *writing CSV files*. The Google Sheets adapter writes via
    the API with ``valueInputOption=RAW`` (values stored as literal text), so it
    must NOT be escaped there. Non-string values are returned unchanged.
    """
    if not isinstance(value, str):
        return value
    out = []
    at_start = True
    for i, ch in enumerate(value):
        if at_start and ch in _FORMULA_LEADERS:
            following = value[i + 1:i + 2]
            if ch == "-" and following == " ":
                ch = "–"
            elif not (ch in "+-" and following == ")"):
                out.append("'")
            at_start = False
        elif ch in _CELL_BREAKS:
            at_start = True
        elif at_start:
            at_start = _is_ignorable(ch)
        out.append(ch)
    return "".join(out)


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
