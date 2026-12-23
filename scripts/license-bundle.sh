#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 evgp <https://github.com/evgp>
# SPDX-License-Identifier: MIT
#
# One command that reviews the dependency licenses AND produces every file those
# licenses require us to ship. Used the same way by CI, by the Dockerfile and by
# `dotnet publish`, so a developer never copies a notice by hand.
#
#   scripts/license-bundle.sh python [out-dir]   # app/requirements.txt
#   scripts/license-bundle.sh dotnet [out-dir]   # dotnet/LicenseDemo (packages.lock.json)
#
# Needs: trivy (0.77.0, the version the CI pins), python3 >= 3.11; for dotnet, the .NET SDK.
# Exit code: 1 if a dependency is FORBIDDEN (the gate), else 0. REVIEW = warning.
# Output dir (default build/license-bundle/<ecosystem>):
#   THIRD_PARTY_NOTICES.md, third-party-licenses/, THIRD_PARTY_NOTICE_FILES.txt,
#   SOURCES.md, license-manifest.json      (+ <out-dir>.report/: verdicts, raw Trivy JSON)
set -euo pipefail

ecosystem="${1:?usage: $0 python|dotnet [out-dir]}"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${2:-$repo/build/license-bundle/$ecosystem}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

report_args=()
case "$ecosystem" in
  python)
    product="devsecops-lab (Python app)"
    # requirements.txt holds no licenses: Trivy reads them from installed packages.
    # Wheels only (nothing executes), exactly the pinned set (--no-deps).
    python3 -m pip install --quiet --disable-pip-version-check --no-deps --only-binary=:all: \
      --target "$work/site-packages" -r "$repo/app/requirements.txt"
    trivy rootfs --quiet --scanners license --list-all-pkgs --format json \
      --output "$work/trivy.json" "$work/site-packages"
    report_args+=(--packages-dir "$work/site-packages")
    ;;
  dotnet)
    product="LicenseDemo (.NET sample)"
    project="$repo/dotnet/LicenseDemo"
    # packages.lock.json holds no licenses: Trivy reads the .nuspec files in the NuGet
    # cache, so restore first. --locked-mode: what we scan is exactly what builds.
    dotnet restore "$project" --locked-mode --verbosity quiet
    trivy fs --quiet --scanners license --list-all-pkgs --skip-dirs '**/bin,**/obj' \
      --format json --output "$work/trivy.json" "$project"
    report_args+=(--packages-dir "${NUGET_PACKAGES:-$HOME/.nuget/packages}")
    ;;
  *)
    echo "unknown ecosystem: $ecosystem (python|dotnet)" >&2
    exit 2
    ;;
esac

[[ -n "${GITHUB_STEP_SUMMARY:-}" ]] && report_args+=(--summary "$GITHUB_STEP_SUMMARY")

python3 -I "$repo/scripts/license_report.py" "$work/trivy.json" \
  --product "$product" \
  --exceptions "$repo/license-exceptions.toml" \
  --bundle-dir "$out" \
  --verdicts "$work/license-verdicts.md" \
  "${report_args[@]}" || status=$?

# The scan and the verdicts are for us, not for the customer: keep them next to the bundle.
mkdir -p "$out.report"
cp "$work/license-verdicts.md" "$work/trivy.json" "$out.report/"
echo "License bundle: $out (verdicts and raw scan: $out.report)"
exit "${status:-0}"
