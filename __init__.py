"""ShelfBridge plugin entry point & metadata."""
import sys
import pathlib

# When the plugin runs from an unzipped checkout (e.g. tests), a sibling
# ``vendor/`` is a real directory we can add to sys.path directly. When it runs
# as an installed Calibre zip, that path is virtual — so :meth:`initialize`
# extracts the vendored deps to a cache dir instead.
_vendor = pathlib.Path(__file__).parent / "vendor"
if _vendor.is_dir() and str(_vendor) not in sys.path:
    sys.path.insert(0, str(_vendor))

from calibre.customize import InterfaceActionBase


def _safe_vendor_cache():
    """Return a user-private cache dir for extracted vendored deps, or None.

    Security: the extracted dir is placed on ``sys.path`` *ahead of the stdlib*,
    so it must not be attacker-writable. A world-writable shared location like
    ``/tmp`` lets a local attacker pre-plant e.g. ``keyring.py`` and have it
    imported into the victim's Calibre process. We therefore prefer Calibre's
    per-user config dir, fall back to a per-uid temp dir created ``0700``, and
    refuse a pre-existing dir that is a symlink or not owned by us.
    """
    import os
    import tempfile

    try:
        from calibre.constants import config_dir
        base = os.path.join(config_dir, "plugins", "shelf_bridge-vendor")
    except Exception:
        uid = getattr(os, "getuid", lambda: "user")()
        base = os.path.join(tempfile.gettempdir(), "shelf_bridge_vendor_%s" % uid)
    try:
        if os.path.islink(base):
            return None  # refuse to follow a planted symlink
        if os.path.isdir(base) and hasattr(os, "getuid"):
            if os.stat(base).st_uid != os.getuid():
                return None  # dir exists but is owned by someone else
        os.makedirs(base, mode=0o700, exist_ok=True)
        if hasattr(os, "chmod"):
            os.chmod(base, 0o700)
    except Exception:
        return None
    return base


def _matches_crc(path, crc):
    """True if ``path`` exists and its contents have this CRC-32."""
    import zlib
    try:
        with open(path, "rb") as f:
            return zlib.crc32(f.read()) == crc
    except OSError:
        return False


def _extract_vendor_from_zip(zip_path):
    """Extract bundled vendor/ from the plugin zip to a cache dir, add to path.

    Calibre loads plugins from the zip in memory, so an in-zip ``vendor/`` can't
    be placed on ``sys.path`` directly. We extract it to a user-private dir
    (see :func:`_safe_vendor_cache`). Returns the cache dir, or None if there is
    nothing to extract / no safe location.
    """
    import os
    import zipfile

    cache = _safe_vendor_cache()
    if cache is None:
        return None
    cache_root = os.path.realpath(cache)
    try:
        with zipfile.ZipFile(zip_path) as z:
            members = [n for n in z.namelist()
                       if n.startswith("vendor/") and not n.endswith("/")]
            if not members:
                return None
            for m in members:
                parts = m.split("/")[1:]  # strip 'vendor/'
                if not parts:
                    continue
                target = os.path.join(cache, *parts)
                # zip-slip guard: the resolved target must stay inside cache.
                if not os.path.realpath(target).startswith(cache_root + os.sep):
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                # Replace files that differ, so plugin updates also update the
                # bundled libraries (including the CA certificates).
                if not _matches_crc(target, z.getinfo(m).CRC):
                    partial = "%s.%d.tmp" % (target, os.getpid())
                    with open(partial, "wb") as dst:
                        dst.write(z.read(m))
                    os.replace(partial, target)
    except Exception:
        return None
    if cache not in sys.path:
        sys.path.insert(0, cache)
    return cache


class ShelfBridgePlugin(InterfaceActionBase):
    name = 'ShelfBridge'
    description = 'Export your Calibre library to reading-tracker services'
    supported_platforms = ['windows', 'osx', 'linux']
    author = 'Kayla Ehman'
    version = (0, 1, 5)
    minimum_calibre_version = (6, 0, 0)
    actual_plugin = 'calibre_plugins.shelf_bridge.main:ShelfBridgeAction'

    def initialize(self):
        # Make vendored deps (keyring, certifi, httpx …) importable when running
        # as an installed zip. Best-effort: the credential store falls back to
        # plain prefs if extraction fails.
        if getattr(self, "plugin_path", None):
            _extract_vendor_from_zip(self.plugin_path)
        try:
            super().initialize()
        except Exception:
            pass
