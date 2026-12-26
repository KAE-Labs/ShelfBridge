"""Security tests for vendored-dependency extraction in __init__.py.

The extracted dir is placed on sys.path ahead of the stdlib, so extraction must
(a) refuse to run when there is no user-private cache dir, and (b) never write a
file outside that cache (zip-slip). __init__.py is loaded directly here because
conftest replaces the package object with a synthetic alias."""
import importlib.util
import pathlib
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load_init():
    """Exec the real __init__.py under a throwaway name, restoring sys.path."""
    saved = list(sys.path)
    spec = importlib.util.spec_from_file_location("sb_init_under_test", ROOT / "__init__.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    sys.path[:] = saved  # undo the top-level vendor/ sys.path insert
    return mod


def test_zip_slip_is_blocked(tmp_path, monkeypatch):
    sb = _load_init()
    cache = tmp_path / "cache"
    monkeypatch.setattr(sb, "_safe_vendor_cache", lambda: str(cache))

    zpath = tmp_path / "plugin.zip"
    with zipfile.ZipFile(zpath, "w") as z:
        z.writestr("vendor/pkg/mod.py", b"x = 1\n")
        z.writestr("vendor/../evil.py", b"PWNED\n")  # traversal member

    saved = list(sys.path)
    try:
        sb._extract_vendor_from_zip(str(zpath))
    finally:
        sys.path[:] = saved

    assert (cache / "pkg" / "mod.py").is_file()      # legit member extracted
    assert not (tmp_path / "evil.py").exists()       # traversal escape blocked


def test_no_extraction_without_safe_cache(tmp_path, monkeypatch):
    sb = _load_init()
    monkeypatch.setattr(sb, "_safe_vendor_cache", lambda: None)  # e.g. hijacked /tmp dir

    zpath = tmp_path / "plugin.zip"
    with zipfile.ZipFile(zpath, "w") as z:
        z.writestr("vendor/pkg/mod.py", b"x = 1\n")

    saved = list(sys.path)
    try:
        result = sb._extract_vendor_from_zip(str(zpath))
    finally:
        sys.path[:] = saved

    assert result is None                            # refuses rather than using an unsafe dir


def test_update_replaces_outdated_files(tmp_path, monkeypatch):
    """A new plugin version must not keep running the old bundled libraries."""
    sb = _load_init()
    cache = tmp_path / "cache"
    monkeypatch.setattr(sb, "_safe_vendor_cache", lambda: str(cache))
    zpath = tmp_path / "plugin.zip"
    saved = list(sys.path)
    try:
        for content in (b"old certificates", b"new certificates"):
            with zipfile.ZipFile(zpath, "w") as z:
                z.writestr("vendor/certifi/cacert.pem", content)
            assert sb._extract_vendor_from_zip(str(zpath)) == str(cache)
            assert (cache / "certifi" / "cacert.pem").read_bytes() == content
    finally:
        sys.path[:] = saved
    assert [p.name for p in (cache / "certifi").iterdir()] == ["cacert.pem"]
