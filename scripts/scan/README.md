# Scan Lightwell packages with Grype

These scripts scan every published Lightwell package version with [Grype](https://github.com/anchore/grype). They use the Lightwell advisories so that CVEs backported into a build are not reported as open.

## Why a plain scan is wrong

A scanner compares version ranges, and a Lightwell build sorts like the upstream version it patches:

| Ecosystem | Build | Sorts as |
|-----------|-------|----------|
| Maven | `5.3.39.rhlw-00003` | between `5.3.39` and `5.3.40` |
| Python | `1.2.3+rhlw.1` | `1.2.3` (the local segment is ignored) |
| npm | `1.2.4-rhlw.3` | before `1.2.4`, so like `1.2.3`, the version it patches |

So a scanner reports every CVE that the upstream version has, including the ones Lightwell backported. The Lightwell advisories list those CVEs: `upstream` is the CVE list and `fixed_versions` holds the exact builds. The scripts turn them into [OpenVEX](https://openvex.dev) `fixed` statements, and Grype drops the matching findings.

## Requirements

- Python 3.10 or later. The scripts use the standard library only.
- `grype` on `PATH`. Install a release from <https://github.com/anchore/grype/releases> and check it against the release checksums file.
- Lightwell API credentials with the **Repositories Viewer** role. Setup is in the [network-api skill](../../.claude/skills/network-api/SKILL.md). Without the predisclosure entitlement, the predisclosure stream comes back empty.

## Run it

From the repository root:

```bash
export LW_CLIENT_ID=... LW_CLIENT_SECRET=...     # or LW_OFFLINE_TOKEN=...
scripts/scan/run_scan.sh                         # writes to scan-output/
```

Alternatively, keep the credentials in a private file and point `LW_ENV_FILE` at it. The script reads `KEY=VALUE` lines literally. It strips one outer pair of quotes and does no shell expansion, so a secret that contains `"` or `$` still works.

```bash
install -m600 /dev/null ~/.config/lightwell.env   # then add LW_CLIENT_ID=... and LW_CLIENT_SECRET=...
LW_ENV_FILE=~/.config/lightwell.env scripts/scan/run_scan.sh
```

| Variable | Effect |
|----------|--------|
| `SKIP_FETCH=1` | Reuse `inventory/*.json` and `advisories.json` from an earlier run. Only the scans and the report run again. |
| `STREAMS="remediated predisclosure"` | Scan a subset of `validated remediated predisclosure`. |
| first argument | Output directory. The default is `scan-output/`, which git ignores. |

A full run takes about an hour. Most of that is fetching around 142k validated package versions, at 100 per page. The fetch client refreshes its token during the pull. Each stream is scanned twice, and the two validated scans take about 6 minutes each.

## What it does

1. Fetches `package-versions --security-level <stream> --json` for each stream, plus every advisory, using `scripts/fetch_lightwell_packages.py`.
2. Builds one CycloneDX SBOM per stream from the API's `purl` field (`purls_to_cyclonedx.py`).
3. Scans each SBOM without VEX. This first scan supplies the alias mapping for the next step.
4. Writes `lightwell.openvex.json` (`advisories_to_openvex.py`). There is one `fixed` statement for each CVE, listing every build whose advisory names that CVE.
   - Grype matches VEX on the id it reports, and for Maven and Python that is usually a GHSA id rather than the CVE. The GHSA ids from step 3 are added as `aliases`. Without them, nothing is suppressed.
   - Predisclosure advisories list only `LW-` novels. A predisclosure build such as `1.2.3.rhlw-00003-n-00001` inherits the CVEs of its baseline, `1.2.3.rhlw-00003`.
5. Scans each SBOM again with `--vex`.
6. Writes the report (`summarize_grype.py`).

## Output

| Path | Contents |
|------|----------|
| `report/summary.md` | Open and suppressed counts per stream and severity, why patched-build findings are open, and top packages. |
| `report/findings.tsv` | One row per (build, vulnerability). See the columns below. |
| `report/unmatched.tsv` | (build, CVE) pairs that a Lightwell advisory lists but Grype never reported for that build. |
| `inventory/`, `advisories.json` | Raw API data. Reuse it with `SKIP_FETCH=1`. |
| `sbom/`, `grype/`, `lightwell.openvex.json` | Intermediate files: SBOMs, Grype JSON with and without VEX, and the VEX document. |

`findings.tsv` columns:

- `stream`: the repository stream scanned. `build_stream`: the stream parsed from the version string.
- `status`: `open`, or `suppressed` when a Lightwell advisory lists the CVE for this build or its baseline.
- `reason`, for open rows on `rhlw` builds:
  - `advisory does not list it`: the build has an advisory, and the CVE is not in it.
  - `no advisory for this build`: no advisory names this build. Older baselines are often in this group.
  - `no advisory for this module; sibling advisories do not list it`: other modules of the same project build have advisories, and none lists this CVE.
  - `listed for a sibling module of this build`: another module of the same build lists the CVE. It is probably fixed.
- `lightwell_fixed_in`: other Lightwell builds of the same upstream version whose advisory lists the CVE. For validated rows, this shows where a backport exists.
- `upstream_fix`: upstream versions that fix the vulnerability, according to Grype.

Example queries:

```bash
# Open Critical/High findings on builds whose own advisory omits the CVE
awk -F'\t' 'NR==1 || ($9=="open" && $10=="advisory does not list it" && ($8=="Critical" || $8=="High"))' \
  scan-output/report/findings.tsv | column -t -s$'\t' | less -S

# Validated findings that a Lightwell build of the same version fixes
awk -F'\t' 'NR==1 || ($2=="validated" && $12!="")' scan-output/report/findings.tsv | cut -f3,5,7,12
```

## Limits

- **The open counts are a lower bound.** Grype matches Java and Python packages by package name, not by CPE. CVEs that exist in its database only as NVD CPE entries are invisible for every version. These show up in `unmatched.tsv`.
- **Only declared coordinates are scanned.** Shaded or bundled dependencies inside a jar or wheel are not seen. Scanning the downloaded artifacts would catch them.
- **Multi-module projects can be over-reported.** Public advisories sometimes list every module of a project, such as Netty or CXF, as affected, even when only one contains the vulnerable code.
- **`LW-` novels are not in public databases.** The scan cannot confirm or refute them.

## Use the scripts on their own

```bash
python3 scripts/scan/purls_to_cyclonedx.py remediated.lst -o remediated.cdx.json   # .lst or package-versions --json
grype sbom:remediated.cdx.json -o json > remediated.raw.json
python3 scripts/scan/advisories_to_openvex.py advisories.json \
  --aliases-from remediated.raw.json --sbom remediated.cdx.json -o lightwell.openvex.json
grype sbom:remediated.cdx.json --vex lightwell.openvex.json -o json > remediated.vex.json
python3 scripts/scan/summarize_grype.py advisories.json \
  --scan remediated=remediated.vex.json --sbom remediated=remediated.cdx.json -o report/
```
