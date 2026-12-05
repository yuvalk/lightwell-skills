#!/usr/bin/env bash
# Scan every published Lightwell package version with Grype, using the Lightwell
# advisories as OpenVEX so backported CVEs are not reported as open.
#
# Usage: scripts/scan/run_scan.sh [OUTDIR]        (default: scan-output)
#
# Needs Lightwell credentials (see .claude/skills/network-api/SKILL.md) and grype.
# Set SKIP_FETCH=1 to reuse OUTDIR/inventory/*.json and OUTDIR/advisories.json.
# Set STREAMS="remediated predisclosure" to scan a subset.
#
# Set LW_ENV_FILE to a file of KEY=VALUE lines to load credentials from it. Values
# are read literally (one outer pair of matching quotes is stripped, nothing is
# expanded), so secrets that contain quotes or $ are safe.
set -euo pipefail

if [[ -n "${LW_ENV_FILE:-}" ]]; then
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'\r'}
    [[ "$line" =~ ^[[:space:]]*(export[[:space:]]+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]] || continue
    key=${BASH_REMATCH[2]} val=${BASH_REMATCH[3]}
    if [[ ${#val} -ge 2 && ( ( "$val" == \"*\" ) || ( "$val" == \'*\' ) ) ]]; then
      val=${val:1:${#val}-2}
    fi
    export "$key=$val"
  done < "$LW_ENV_FILE"
  unset line key val
fi

repo=$(cd "$(dirname "$0")/../.." && pwd)
out=$(realpath -m "${1:-$repo/scan-output}")
streams=${STREAMS:-"validated remediated predisclosure"}
fetch="python3 $repo/scripts/fetch_lightwell_packages.py"
here="$repo/scripts/scan"
mkdir -p "$out/inventory" "$out/sbom" "$out/grype" "$out/report"

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*" >&2; }

if [[ "${SKIP_FETCH:-0}" != 1 ]]; then
  for s in $streams; do
    log "fetching $s package versions"
    $fetch package-versions --security-level "$s" --json > "$out/inventory/$s.json"
  done
  log "fetching advisories"
  $fetch advisories --json > "$out/advisories.json"
fi

log "updating grype database"
grype db update -q >/dev/null || log "grype db update failed; using the cached database"

raw=() scans=() sboms=()
for s in $streams; do
  python3 "$here/purls_to_cyclonedx.py" "$out/inventory/$s.json" -o "$out/sbom/$s.cdx.json"
  log "grype (no VEX): $s"
  grype "sbom:$out/sbom/$s.cdx.json" -o json -q > "$out/grype/$s.raw.json"
  raw+=("$out/grype/$s.raw.json")
done

python3 "$here/advisories_to_openvex.py" "$out/advisories.json" \
  --aliases-from "${raw[@]}" --sbom "$out"/sbom/*.cdx.json -o "$out/lightwell.openvex.json"

for s in $streams; do
  log "grype (with VEX): $s"
  grype "sbom:$out/sbom/$s.cdx.json" --vex "$out/lightwell.openvex.json" -o json -q \
    > "$out/grype/$s.vex.json"
  scans+=(--scan "$s=$out/grype/$s.vex.json")
  sboms+=(--sbom "$s=$out/sbom/$s.cdx.json")
done

python3 "$here/summarize_grype.py" "$out/advisories.json" "${scans[@]}" "${sboms[@]}" \
  -o "$out/report"
log "report: $out/report/{summary.md,findings.tsv,unmatched.tsv}"
