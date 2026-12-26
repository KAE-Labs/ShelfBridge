"""Security regression tests — CSV formula injection, path traversal, and
spreadsheet-ID validation. Pure logic, no network."""


# ── CSV formula / DDE injection (CWE-1236) ───────────────────────────────────

def test_escape_csv_formula_neutralizes_leaders():
    from calibre_plugins.shelf_bridge.adapters.csv_schema import escape_csv_formula
    for payload in ("=cmd|'/c calc'!A1", "+1+2", "-2+3", "@SUM(A1)", "\t=1", "\r=1"):
        out = escape_csv_formula(payload)
        assert out.startswith("'"), f"{payload!r} was not neutralized"
        assert out == "'" + payload


def test_escape_csv_formula_leaves_safe_values_untouched():
    from calibre_plugins.shelf_bridge.adapters.csv_schema import escape_csv_formula
    assert escape_csv_formula("The Pragmatic Programmer") == "The Pragmatic Programmer"
    assert escape_csv_formula("") == ""
    assert escape_csv_formula(None) is None
    assert escape_csv_formula(5) == 5          # ints can't carry a formula payload


def test_goodreads_row_neutralizes_malicious_metadata():
    from calibre_plugins.shelf_bridge.adapters.csv_schema import goodreads_row
    row = goodreads_row({
        "title": "=HYPERLINK(\"http://evil\",\"x\")",
        "authors": ["@AtAuthor"],
        "comments": "=1+1",
        "tags": ["=WEBSERVICE(\"http://evil\")"],
    })
    assert row["Title"].startswith("'=")
    assert row["Author"].startswith("'@")
    assert row["My Review"].startswith("'=")
    assert row["Bookshelves"].startswith("'=")


def test_onedrive_csv_neutralizes_formula_cells():
    from calibre_plugins.shelf_bridge.adapters.onedrive import OneDriveAdapter
    a = OneDriveAdapter({"export_columns": [
        {"field": "title", "header": "Title", "enabled": True},
    ]})
    data = a._build_csv_bytes([{"title": "=cmd|'/c calc'!A1"}]).decode("utf-8-sig")
    lines = [ln for ln in data.splitlines() if ln]
    # The value must be prefixed with an apostrophe so a spreadsheet treats the
    # cell as literal text rather than executing it as a formula / DDE call.
    assert "'=cmd" in lines[1]


# ── OneDrive path traversal (defense-in-depth at point of use) ───────────────

def test_onedrive_remote_path_rejects_traversal():
    from calibre_plugins.shelf_bridge.adapters.onedrive import OneDriveAdapter
    for bad in ("/Calibre/../../secret.csv", "..\\evil.csv", "/etc/pa$$wd.csv"):
        a = OneDriveAdapter({"onedrive_path": bad})
        result = a.export([{"title": "x"}], {})
        assert not result.success
        assert result.errors


def test_onedrive_remote_path_accepts_valid():
    from calibre_plugins.shelf_bridge.adapters.onedrive import OneDriveAdapter
    a = OneDriveAdapter({"onedrive_path": "/Calibre/catalog.csv"})
    assert a._remote_path() == "Calibre/catalog.csv"


# ── Google spreadsheet_id validation ─────────────────────────────────────────

def test_google_sheets_rejects_invalid_spreadsheet_id():
    from calibre_plugins.shelf_bridge.adapters.google_sheets import GoogleSheetsAdapter
    a = GoogleSheetsAdapter({"google_spreadsheet_id": "abc/../../evil?x=1"})
    result = a.export([{"title": "x", "authors": []}], {})
    assert not result.success
    assert any("invalid" in e.lower() for e in result.errors)


def test_google_sheets_validate_flags_bad_id():
    import importlib
    importlib.import_module(
        "calibre_plugins.shelf_bridge.auth.credential_store")._keyring_ok = False
    from calibre_plugins.shelf_bridge.adapters.google_sheets import GoogleSheetsAdapter
    errs = GoogleSheetsAdapter({
        "google_client_id": "cid", "google_client_secret": "sec",
        "google_spreadsheet_id": "has spaces & slashes/",
    }).validate_prefs()
    assert any("invalid characters" in e for e in errs)


# ── Error-body secret redaction (data exposure) ──────────────────────────────

def test_redact_secrets_removes_token_like_runs():
    from calibre_plugins.shelf_bridge.adapters.http import redact_secrets
    tok = "AQAB" + "x" * 50
    out = redact_secrets(f"api said: bad token {tok} here")
    assert tok not in out
    assert "[REDACTED]" in out


def test_google_sheets_export_error_body_is_redacted(monkeypatch):
    import io
    import urllib.error
    from calibre_plugins.shelf_bridge.adapters.google_sheets import GoogleSheetsAdapter
    import calibre_plugins.shelf_bridge.adapters.google_sheets as gs

    monkeypatch.setattr(gs, "get_valid_token", lambda cid, cs, prefs: "tok")
    leaked = "refresh" + "Z" * 60

    class Stub(GoogleSheetsAdapter):
        def _request(self, method, url, token, payload=None):
            raise urllib.error.HTTPError(
                url, 400, "Bad Request", {}, io.BytesIO(f"error: {leaked}".encode()))

    a = Stub({"google_client_id": "c", "google_client_secret": "s",
              "google_spreadsheet_id": "sheet123"})
    result = a.export([{"title": "x", "authors": []}], {})
    assert not result.success
    joined = " ".join(result.errors)
    assert leaked not in joined            # raw API body did not leak to the caller/UI
    assert "[REDACTED]" in joined


def test_escape_csv_formula_covers_disguised_leaders():
    from calibre_plugins.shelf_bridge.adapters.csv_schema import escape_csv_formula
    for payload in ("  =1+1", "\n=1+1", "＝1+1", "＠SUM(A1)"):
        assert escape_csv_formula(payload) == "'" + payload


def test_escape_csv_formula_covers_semicolon_locales():
    from calibre_plugins.shelf_bridge.adapters.csv_schema import escape_csv_formula
    assert escape_csv_formula("Dune;=cmd|'/c calc'!A1") == "Dune;'=cmd|'/c calc'!A1"
    assert escape_csv_formula("Dune; -2+3") == "Dune; '-2+3"
    for text in ("Loved it ;-)", "2022-08-24,2022-08-25;,2023-02-19", "a; b", "x = y"):
        assert escape_csv_formula(text) == text


def test_no_formula_cells_when_csv_is_split_on_semicolons():
    """Read the file the way Excel does where ";" is the list separator."""
    import csv
    import io
    from calibre_plugins.shelf_bridge.adapters.csv_schema import escape_csv_formula
    formulas = ("=1+1", "@SUM(A1)", "+1+2", "-2+3", "-.5+1", "-$A$1", "-{1}", "＝1+1",
                "- cmd|'/c calc'!A1", "+ SUM(A1)")
    for formula in formulas:
        for before in ("", "x;", "x; ", "x\t", "x\n", "x\r\n", 'x;"', 'x\n "', "x;;"):
            buf = io.StringIO()
            csv.writer(buf).writerow(["first", escape_csv_formula(before + formula + ";end"), "last"])
            for delimiter in (",", ";", "\t"):
                for row in csv.reader(io.StringIO(buf.getvalue(), newline=""), delimiter=delimiter):
                    for cell in row:
                        assert cell.lstrip(' \t\r\n"')[:1] not in tuple("=+-@＝＋－＠"), (before + formula, cell)


def test_plain_text_lists_are_not_altered():
    from calibre_plugins.shelf_bridge.adapters.csv_schema import escape_csv_formula
    for text in ("Pros:\n- great plot\n- short", "good; - mostly", "fun ;-)"):
        assert escape_csv_formula(text) == text
