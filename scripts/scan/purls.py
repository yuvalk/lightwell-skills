"""Shared PURL helpers for the Lightwell scan scripts. Stdlib only."""

import json
import urllib.parse


def parse_purl(purl: str) -> dict:
    """Split a package URL into type, namespace, name, and version.

    Qualifiers and subpaths are dropped. Components are percent-decoded.
    """
    if not purl.startswith("pkg:"):
        raise ValueError(f"not a purl: {purl!r}")
    rest = purl[4:].split("#", 1)[0].split("?", 1)[0]
    version = None
    if "@" in rest:
        rest, version = rest.rsplit("@", 1)
        version = urllib.parse.unquote(version)
    parts = [urllib.parse.unquote(p) for p in rest.strip("/").split("/")]
    if len(parts) < 2:
        raise ValueError(f"purl has no name: {purl!r}")
    ptype, *ns, name = parts
    return {
        "type": ptype.lower(),
        "namespace": "/".join(ns) or None,
        "name": name,
        "version": version,
    }


def build_purl(ptype: str, namespace: str | None, name: str, version: str) -> str:
    """Build a canonical purl string, percent-encoding each component."""
    q = lambda s: urllib.parse.quote(s, safe="")  # noqa: E731
    path = "/".join(q(p) for p in namespace.split("/")) + "/" if namespace else ""
    return f"pkg:{ptype}/{path}{q(name)}@{q(version)}"


def canonical(purl: str) -> str:
    """Normalise a purl so equal packages compare equal as strings."""
    p = parse_purl(purl)
    return build_purl(p["type"], p["namespace"], p["name"], p["version"] or "")


def read_purls(path: str) -> list[str]:
    """Read purls from a .lst file (one per line) or package-versions --json output."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if stripped.startswith("[") or stripped.startswith("{"):
        data = json.loads(text)
        rows = data.get("data", data) if isinstance(data, dict) else data
        return [r["purl"] for r in rows if r.get("purl")]
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]
