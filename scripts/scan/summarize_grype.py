#!/usr/bin/env python3
"""Summarise Grype scans of Lightwell SBOMs against the Lightwell advisories.

Takes the `grype -o json` output of each stream scanned with --vex, plus
`advisories --json`, and writes:

  findings.tsv   one row per (build, vulnerability): open or suppressed by VEX,
                 and for open rows, the Lightwell builds of the same upstream
                 version whose advisory lists the CVE.
  unmatched.tsv  (build, CVE) pairs a Lightwell advisory claims fixed but that
                 Grype never reported for that build.
  summary.md     counts per stream and severity, and the top open packages.

    python3 scripts/scan/summarize_grype.py advisories.json \\
        --scan remediated=remediated.vex.json --sbom remediated=remediated.cdx.json \\
        -o report/
"""

import argparse
import collections
import csv
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from advisories_to_openvex import fixed_cves_by_build, load_advisories  # noqa: E402
from purls import canonical, parse_purl  # noqa: E402

SEVERITIES = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
# Strip the Lightwell suffix from a build to get the upstream version.
# Java: 1.2.3.rhlw-00003[-n-00001], 1.2.5.Final-rhlw-00001. Python: 1.2.3+rhlw.1.
RHLW_SUFFIX = re.compile(r"(?:[.\-]rhlw[.\-].*|\+rhlw\..*|\.rhlw\..*)$")


def stream_of(version: str) -> str:
    if "rhlw" not in version:
        return "validated"
    tail = version.split("rhlw", 1)[1]
    if re.search(r"[.\-]xp[.\-]", tail):
        return "ex-patch"
    if re.search(r"[.\-]n[.\-]", tail):
        return "predisclosure"
    return "remediated"


def upstream_version(ptype: str, version: str) -> str:
    """Upstream version a build patches. npm bumps the patch number; undo that."""
    if ptype == "npm" and "-rhlw." in version:
        base = version.split("-rhlw.", 1)[0]
        major, minor, patch = (base.split(".") + ["0", "0"])[:3]
        return f"{major}.{minor}.{max(int(patch) - 1, 0)}" if patch.isdigit() else base
    return RHLW_SUFFIX.sub("", version)


def pin(ptype: str, ns: str | None, name: str, upstream: str) -> tuple:
    """Key for one upstream version. Maven treats 1.9 and 1.9.0 as the same version."""
    if ptype == "maven":
        upstream = re.sub(r"(?:\.0)+$", "", upstream) or upstream
    return (ptype, ns, name, upstream)


def pkg_key(purl: str) -> tuple[str, str | None, str]:
    p = parse_purl(purl)
    return p["type"], p["namespace"], p["name"]


def display(ptype: str, ns: str | None, name: str) -> str:
    if not ns:
        return name
    return f"{ns}:{name}" if ptype == "maven" else f"{ns}/{name}"


def cves_of(match: dict) -> set[str]:
    ids = {match["vulnerability"]["id"].upper()}
    ids |= {r["id"].upper() for r in match.get("relatedVulnerabilities") or [] if r.get("id")}
    return {i for i in ids if i.startswith("CVE-")}


class Claims:
    """What the Lightwell advisories say about each build."""

    def __init__(self, fixed: dict[str, set[str]]):
        self.fixed = fixed  # build purl -> CVE ids, incl. inherited baseline CVEs
        self.by_pin: dict[tuple, set[str]] = collections.defaultdict(set)
        # (type, namespace, build version) -> CVEs claimed by any module of that build.
        self.by_project_build: dict[tuple, set[str]] = collections.defaultdict(set)
        for purl, cves in fixed.items():
            p = parse_purl(purl)
            version = p["version"] or ""
            self.by_pin[pin(p["type"], p["namespace"], p["name"], upstream_version(p["type"], version))].add(purl)
            if p["namespace"]:
                self.by_project_build[(p["type"], p["namespace"], version)] |= cves

    def fixed_in(self, purl: str, ids: set[str]) -> list[str]:
        """Other builds of the same upstream version that list one of `ids`."""
        ptype, ns, name = pkg_key(purl)
        up = upstream_version(ptype, parse_purl(purl)["version"] or "")
        return [
            parse_purl(b)["version"] or ""
            for b in sorted(self.by_pin.get(pin(ptype, ns, name, up), ()))
            if b != purl and ids & self.fixed[b]
        ]

    def reason(self, purl: str, ids: set[str], build_stream: str) -> str:
        if build_stream == "validated":
            return "upstream rebuild"
        p = parse_purl(purl)
        project = self.by_project_build.get((p["type"], p["namespace"], p["version"]))
        if project is not None and ids & project:
            return "listed for a sibling module of this build"
        if purl in self.fixed:
            return "advisory does not list it"
        if project is not None:
            return "no advisory for this module; sibling advisories do not list it"
        return "no advisory for this build"


def row_for(stream, match, status, claims: Claims) -> dict:
    art, vuln = match["artifact"], match["vulnerability"]
    purl = canonical(art["purl"])
    ptype, ns, name = pkg_key(purl)
    cves = cves_of(match)
    ids = cves | {vuln["id"].upper()}
    build_stream = stream_of(art["version"])
    open_ = status == "open"
    return {
        "stream": stream,
        "build_stream": build_stream,
        "package": display(ptype, ns, name),
        "upstream_version": upstream_version(ptype, art["version"]),
        "version": art["version"],
        "vulnerability": vuln["id"],
        "cves": ",".join(sorted(cves)),
        "severity": vuln.get("severity") or "Unknown",
        "status": status,
        "reason": claims.reason(purl, ids, build_stream) if open_ else "fixed per Lightwell advisory",
        "upstream_fix": ",".join((vuln.get("fix") or {}).get("versions") or []),
        "lightwell_fixed_in": ",".join(claims.fixed_in(purl, ids)) if open_ else "",
        "purl": purl,
    }


def write_tsv(path: str, rows: list[dict], fields: list[str]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields, delimiter="\t", extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def main() -> None:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("advisories", help="output of `advisories --json`")
    ap.add_argument("--scan", action="append", required=True, metavar="STREAM=GRYPE_JSON")
    ap.add_argument("--sbom", action="append", default=[], metavar="STREAM=CYCLONEDX_JSON",
                    help="SBOM scanned for STREAM, so builds with no findings count as scanned")
    ap.add_argument("-o", "--outdir", required=True)
    args = ap.parse_args()
    sboms = dict(spec.partition("=")[::2] for spec in args.sbom)
    os.makedirs(args.outdir, exist_ok=True)

    sbom_purls_by_stream: dict[str, set[str]] = {}
    for stream, path in sboms.items():
        with open(path, encoding="utf-8") as fh:
            sbom_purls_by_stream[stream] = {
                canonical(c["purl"]) for c in json.load(fh).get("components", []) if c.get("purl")
            }
    inventory = set().union(*sbom_purls_by_stream.values()) if sbom_purls_by_stream else set()
    fixed, _ = fixed_cves_by_build(load_advisories(args.advisories), inventory)
    claims = Claims(fixed)

    rows, unmatched = [], []
    scanned = {}
    for spec in args.scan:
        stream, _, path = spec.partition("=")
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        seen: dict[str, set[str]] = collections.defaultdict(set)
        for status, key in (("open", "matches"), ("suppressed", "ignoredMatches")):
            for m in doc.get(key) or []:
                row = row_for(stream, m, status, claims)
                rows.append(row)
                seen[row["purl"]] |= cves_of(m) | {m["vulnerability"]["id"].upper()}
        components = set(seen) | sbom_purls_by_stream.get(stream, set())
        scanned[stream] = components
        for purl in sorted(fixed.keys() & components):
            for cve in sorted(fixed[purl] - seen.get(purl, set())):
                ptype, ns, name = pkg_key(purl)
                unmatched.append({
                    "stream": stream, "package": display(ptype, ns, name),
                    "version": parse_purl(purl)["version"], "cve": cve, "purl": purl,
                })

    fields = list(rows[0].keys()) if rows else ["stream"]
    write_tsv(os.path.join(args.outdir, "findings.tsv"), rows, fields)
    write_tsv(os.path.join(args.outdir, "unmatched.tsv"), unmatched,
              ["stream", "package", "version", "cve", "purl"])

    out = ["# Lightwell Grype scan summary", ""]
    out += ["| Stream | Status | " + " | ".join(SEVERITIES) + " | Total | Builds affected |",
            "|---|---|" + "---:|" * (len(SEVERITIES) + 2)]
    for stream in scanned:
        for status in ("open", "suppressed"):
            sel = [r for r in rows if r["stream"] == stream and r["status"] == status]
            c = collections.Counter(r["severity"] for r in sel)
            builds = len({r["purl"] for r in sel})
            out.append(f"| {stream} | {status} | " + " | ".join(str(c.get(s, 0)) for s in SEVERITIES)
                       + f" | {len(sel)} | {builds} |")
    out += ["", "Open validated findings with a Lightwell build of the same upstream version that "
            f"fixes them: {sum(1 for r in rows if r['status'] == 'open' and r['lightwell_fixed_in'])}",
            f"Advisory (build, CVE) pairs Grype never reported: {len(unmatched)}", "",
            "## Why patched-build findings are open", "",
            "| Stream | Reason | Findings | Critical/High |", "|---|---|---:|---:|"]
    reasons = collections.Counter((r["stream"], r["reason"]) for r in rows
                                  if r["status"] == "open" and r["build_stream"] != "validated")
    for (stream, reason), n in sorted(reasons.items()):
        ch = sum(1 for r in rows if r["status"] == "open" and r["stream"] == stream
                 and r["reason"] == reason and r["severity"] in ("Critical", "High"))
        out.append(f"| {stream} | {reason} | {n} | {ch} |")
    out += [""]
    for stream in scanned:
        sel = [r for r in rows if r["stream"] == stream and r["status"] == "open"
               and r["severity"] in ("Critical", "High")]
        if not sel:
            continue
        top = collections.Counter(r["package"] for r in sel).most_common(15)
        out += [f"## {stream}: packages with the most open Critical/High findings", "",
                "| Package | Findings |", "|---|---:|"] + [f"| {p} | {n} |" for p, n in top] + [""]
    with open(os.path.join(args.outdir, "summary.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))
    print("\n".join(out))


if __name__ == "__main__":
    main()
