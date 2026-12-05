#!/usr/bin/env python3
"""Turn a list of Lightwell package URLs into a CycloneDX 1.5 SBOM for Grype.

Input is a .lst file (one purl per line) or the output of
`fetch_lightwell_packages.py package-versions --json`.

    python3 scripts/scan/purls_to_cyclonedx.py remediated.lst -o remediated.cdx.json
"""

import argparse
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from purls import canonical, parse_purl, read_purls  # noqa: E402


def to_component(purl: str) -> dict:
    p = parse_purl(purl)
    ref = canonical(purl)
    comp = {"type": "library", "bom-ref": ref, "name": p["name"], "version": p["version"] or "", "purl": ref}
    if p["namespace"]:
        comp["group"] = p["namespace"]
    return comp


def build_sbom(purls: list[str], name: str) -> dict:
    seen, components = set(), []
    for purl in purls:
        comp = to_component(purl)
        if comp["bom-ref"] in seen:
            continue
        seen.add(comp["bom-ref"])
        components.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": name, "bom-ref": name}},
        "components": components,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("input", help=".lst of purls, or package-versions --json output")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--name", help="SBOM root component name (default: input file stem)")
    args = ap.parse_args()

    purls = read_purls(args.input)
    name = args.name or os.path.splitext(os.path.basename(args.input))[0]
    sbom = build_sbom(purls, f"lightwell-{name}")
    with open(args.output, "w", encoding="utf-8") as fh:
        json.dump(sbom, fh, indent=1)
    print(f"{args.output}: {len(sbom['components'])} components", file=sys.stderr)


if __name__ == "__main__":
    main()
