#!/usr/bin/env python3
"""Turn Lightwell advisories into an OpenVEX document that marks backported CVEs fixed.

Each Lightwell advisory is one cumulative release: `upstream` lists the CVEs it
addresses and `fixed_versions` lists the exact published builds. Public scanners
order an rhlw build like its upstream version, so they still report those CVEs.
This emits one `fixed` statement per (build, CVE) so `grype --vex` can drop them.

Grype matches a statement only on the id it reports. For Maven that is usually
the GHSA id, not the CVE. Pass the JSON of a scan without --vex through
--aliases-from to list each CVE's GHSA ids as OpenVEX aliases.

    python3 scripts/fetch_lightwell_packages.py advisories --json > advisories.json
    grype sbom:remediated.cdx.json -o json > remediated.raw.json
    python3 scripts/scan/advisories_to_openvex.py advisories.json \
        --aliases-from remediated.raw.json -o lightwell.openvex.json
"""

import argparse
import datetime
import json
import os
import sys
import re
import uuid
from collections.abc import Iterable

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from purls import build_purl, canonical, parse_purl  # noqa: E402

# Advisory `repository` names look like lightwell/java/remediated.
ECOSYSTEM_TO_PURL_TYPE = {
    "java": "maven",
    "maven": "maven",
    "python": "pypi",
    "pypi": "pypi",
    "npm": "npm",
    "javascript": "npm",
}


def purl_type(advisory: dict) -> str | None:
    parts = (advisory.get("repository") or "").lower().split("/")
    for part in parts:
        if part in ECOSYSTEM_TO_PURL_TYPE:
            return ECOSYSTEM_TO_PURL_TYPE[part]
    # Maven package names are group:artifact; nothing else uses a colon.
    if ":" in (advisory.get("package_name") or ""):
        return "maven"
    return None


def split_name(ptype: str, package_name: str) -> tuple[str | None, str]:
    if ptype == "maven":
        group, _, artifact = package_name.partition(":")
        return group, artifact
    if ptype == "npm" and package_name.startswith("@") and "/" in package_name:
        scope, _, name = package_name.partition("/")
        return scope, name
    return None, package_name


def load_advisories(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data.get("data", data) if isinstance(data, dict) else data


def load_aliases(paths: list[str]) -> dict[str, set[str]]:
    """Map each CVE to the other ids Grype reported for it in raw scan output."""
    aliases: dict[str, set[str]] = {}
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            matches = json.load(fh).get("matches", [])
        for m in matches:
            vid = m["vulnerability"]["id"]
            for rel in m.get("relatedVulnerabilities") or []:
                rid = rel.get("id", "")
                if rid.upper().startswith("CVE-") and rid != vid:
                    aliases.setdefault(rid.upper(), set()).add(vid)
    return aliases


PREDISCLOSURE_SUFFIX = re.compile(r"(rhlw[.\-]\d+)[.\-]n[.\-]\d+$")


def baseline_of(version: str) -> str | None:
    """The remediated baseline a predisclosure build sits on, or None.

    Java 1.2.3.rhlw-00003-n-00001, Python 1.2.3+rhlw.1.n.1, npm 1.2.4-rhlw.3.n.1.
    """
    base = PREDISCLOSURE_SUFFIX.sub(r"\1", version)
    return base if base != version else None


def fixed_cves_by_build(
    advisories: list[dict], inventory: Iterable[str] = ()
) -> tuple[dict[str, set[str]], list[str]]:
    """Map each build purl to the CVEs Lightwell says it fixes.

    Advisories give each build its own `upstream` list. A predisclosure build sits on
    a remediated baseline and carries that baseline's backports, but its advisory
    lists only LW- novels, so each predisclosure purl in `inventory` also gets the
    CVEs of its baseline. Returns the map and the ids of advisories with no usable
    CVE list or builds.
    """
    fixed: dict[str, set[str]] = {}
    skipped = []
    for adv in advisories:
        ptype = purl_type(adv)
        name = adv.get("package_name")
        cves = {u.upper() for u in adv.get("upstream") or [] if u.upper().startswith(("CVE-", "GHSA-"))}
        builds = adv.get("fixed_versions") or []
        if not ptype or not name or not cves or not builds:
            skipped.append(adv.get("advisory_id") or "?")
            continue
        namespace, pkg = split_name(ptype, name)
        for build in builds:
            fixed.setdefault(build_purl(ptype, namespace, pkg, build), set()).update(cves)

    for purl in {canonical(p) for p in inventory}:
        p = parse_purl(purl)
        base = baseline_of(p["version"] or "")
        if not base:
            continue
        inherited = fixed.get(build_purl(p["type"], p["namespace"], p["name"], base))
        if inherited:
            fixed.setdefault(purl, set()).update(inherited)
    return fixed, skipped


def build_vex(
    fixed: dict[str, set[str]], author: str, aliases: dict[str, set[str]] | None = None
) -> dict:
    """Return an OpenVEX document with one `fixed` statement per CVE."""
    products_by_cve: dict[str, set[str]] = {}
    for purl, cves in fixed.items():
        for cve in cves:
            products_by_cve.setdefault(cve, set()).add(purl)

    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    aliases = aliases or {}
    statements = []
    for cve, purls in sorted(products_by_cve.items()):
        vuln = {"name": cve}
        if aliases.get(cve):
            vuln["aliases"] = sorted(aliases[cve])
        statements.append(
            {
                "vulnerability": vuln,
                "products": [{"@id": p} for p in sorted(purls)],
                "status": "fixed",
                "status_notes": "Listed in the Lightwell advisory for this build or its baseline.",
            }
        )
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"urn:uuid:{uuid.uuid4()}",
        "author": author,
        "timestamp": now,
        "version": 1,
        "statements": statements,
    }


def sbom_purls(paths: list[str]) -> list[str]:
    out = []
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            out += [c["purl"] for c in json.load(fh).get("components", []) if c.get("purl")]
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("advisories", help="output of `advisories --json`")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--author", default="Lightwell advisories (generated)")
    ap.add_argument(
        "--aliases-from", nargs="*", default=[], metavar="GRYPE_JSON",
        help="grype -o json output from scans without --vex, used for CVE-to-GHSA aliases",
    )
    ap.add_argument(
        "--sbom", nargs="*", default=[], metavar="CYCLONEDX_JSON",
        help="SBOMs being scanned; predisclosure builds in them inherit their baseline's CVEs",
    )
    args = ap.parse_args()

    fixed, skipped = fixed_cves_by_build(load_advisories(args.advisories), sbom_purls(args.sbom))
    doc = build_vex(fixed, args.author, load_aliases(args.aliases_from))
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
    pairs = sum(len(s["products"]) for s in doc["statements"])
    print(
        f"{args.output}: {len(doc['statements'])} CVEs, {pairs} (build, CVE) pairs; "
        f"{len(skipped)} advisories with no CVE list (LW-only), ecosystem, or builds",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()
