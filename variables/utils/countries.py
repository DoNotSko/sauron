"""Index of the bundled country IP datasets: (code, name), read once.

Each `variables/utils/country/<cc>/aggregated.json` begins with a "country"
field, so the name is pulled from the head of the file without parsing the
(often large) prefix list.
"""

import re
from pathlib import Path

_DIR     = Path(__file__).resolve().parent / "country"
_NAME_RE = re.compile(rb'"country"\s*:\s*"([^"]+)"')
_cache   = None


def list_countries():
    """Return [(code, name)] for every bundled country, sorted by name."""
    global _cache
    if _cache is not None:
        return _cache

    out = []
    if _DIR.is_dir():
        for p in sorted(_DIR.iterdir()):
            agg = p / "aggregated.json"
            if not agg.is_file():
                continue
            name = p.name.upper()
            try:
                m = _NAME_RE.search(agg.read_bytes()[:400])
                if m:
                    name = m.group(1).decode("utf-8", "ignore")
            except Exception:
                pass
            out.append((p.name, name))

    out.sort(key=lambda t: t[1].lower())
    _cache = out
    return out
