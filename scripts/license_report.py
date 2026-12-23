#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 evgp <https://github.com/evgp>
# SPDX-License-Identifier: MIT
"""Turn a Trivy license report into something a developer can act on.

Input:  Trivy JSON from `--scanners license --list-all-pkgs --format json`:
          Python: trivy rootfs <site-packages dir with the pinned deps installed>
          .NET:   trivy fs <dir with packages.lock.json>, AFTER `dotnet restore`
Output: license-verdicts.md     one row per dependency: OK / REVIEW / FORBIDDEN + what to do
        --bundle-dir DIR        everything the licenses require us to ship, ready to copy
                                into the image / publish output (see write_bundle)
        --notices FILE          just THIRD_PARTY_NOTICES.md (the bundle includes it too)
Exit:   1 if any dependency is FORBIDDEN (or REVIEW with --strict), else 0.

Standard library only (Python 3.11+), so it runs on any runner without installing anything.

Where Trivy gets licenses from, and why that matters:
  - Python: requirements.txt has no licenses. Trivy reads METADATA of INSTALLED
    packages, so CI installs the pins into a throwaway dir and scans that (rootfs).
  - NuGet: packages.lock.json has no licenses either. Trivy reads the .nuspec files
    in the NuGet cache (~/.nuget/packages), so `dotnet restore` must run first.
    Trivy only understands <license type="expression">. Packages that declare a
    license FILE (EPPlus 5+, Polyform Noncommercial) or only a licenseUrl (iText,
    AGPL) come back with NO license. --packages-dir lets this script open the
    .nuspec and the license file itself and recover the real license.

The verdict comes from this script's POLICY, keyed by SPDX id. The policy is yours
(legal decides it), the scanner just reports facts. Trivy's category is only the
fallback for ids the policy doesn't list. Example of why: Trivy files
GPL-2.0-or-later under "restricted" (HIGH), not "forbidden" (CRITICAL).
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import sys
import tomllib
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

OK, REVIEW, FORBIDDEN = "OK", "REVIEW", "FORBIDDEN"
RANK = {OK: 0, REVIEW: 1, FORBIDDEN: 2}
ICON = {OK: "✅", REVIEW: "⚠️", FORBIDDEN: "⛔"}

# --- The policy -------------------------------------------------------------
# Context: the product is DISTRIBUTED. It runs in the customer's own
# infrastructure, so the customer receives our code plus every dependency. All
# copyleft obligations that apply to shipped binaries apply here (the "SaaS
# loophole" does not: nothing stays on our servers).
#
# family -> (verdict, what the developer must do). The texts are the deliverable:
# a developer reads the row and knows which file to touch.
FAMILIES = {
    "permissive": (
        OK,
        "Nothing to do. Its copyright and license text are in THIRD_PARTY_NOTICES.md, "
        "which ships with the product.",
    ),
    "apache": (
        OK,
        "Nothing to do: the license text and the package's NOTICE file (if any) are put into "
        "the bundle automatically (THIRD_PARTY_NOTICE_FILES.txt). Only if you MODIFY its source: "
        "mark the changed files ('Modified by <us>, <year>') and list them in NOTICE.",
    ),
    "public-domain": (
        OK,
        "No obligations. It is still listed in THIRD_PARTY_NOTICES.md for the inventory.",
    ),
    "mpl": (
        REVIEW,
        "File-level copyleft. Allowed unmodified, as a separate package; license text and source "
        "link are generated (bundle: SOURCES.md). If you MODIFY "
        "any of its files, give the customer those files (only those) as source under the same "
        "license. Never copy its code into our files. Sign-off: add it to license-exceptions.toml.",
    ),
    "lgpl": (
        REVIEW,
        "Allowed only as a separate, replaceable library: reference the package as is "
        "(PackageReference / pip), don't copy its code into ours, don't patch it, don't ILMerge "
        "or single-file-bundle it into our assembly. License texts and the source link are "
        "generated (bundle: SOURCES.md); if you modify it, give the customer the modified source. Prefer a "
        "permissive alternative; otherwise sign off in license-exceptions.toml.",
    ),
    "weak-copyleft": (
        REVIEW,
        "File-level copyleft (EPL, CDDL, Ms-RL): fine unmodified; modified files must be given "
        "to the customer as source. Sign-off: check compatibility, add to license-exceptions.toml.",
    ),
    "strong-copyleft": (
        FORBIDDEN,
        "Shipping it to the customer would oblige us to give them OUR source under the same "
        "license. Options, in order: (1) replace it with a permissive alternative; (2) buy a "
        "commercial license from the author, if offered; (3) run it as a separate program we "
        "talk to over CLI/HTTP (can help for GPL, NOT for AGPL/SSPL); (4) open-source our "
        "code under a compatible license. Exceptions need legal approval.",
    ),
    "non-commercial": (
        FORBIDDEN,
        "Not open source: free only for non-commercial use (or source-available with use "
        "limits). Our product is commercial. Options: (1) buy the vendor's commercial "
        "license and record it in license-exceptions.toml with the contract number; "
        "(2) replace the package; (3) pin the last version released under an open license.",
    ),
    "unknown": (
        FORBIDDEN,
        "No license detected. 'No license' means 'all rights reserved': we have no right to "
        "give it to a customer. Find the LICENSE in the upstream repo or on nuget.org / PyPI; "
        "if there is one, record it in license-exceptions.toml (license + link) and ask the "
        "maintainer to declare it in the package metadata. If there is none, replace the package.",
    ),
}

# SPDX id (or prefix) -> family. Prefixes cover -only / -or-later variants.
SPDX_FAMILY = [
    ("AGPL-", "strong-copyleft"),
    ("SSPL-", "strong-copyleft"),
    ("GPL-", "strong-copyleft"),
    ("EUPL-", "strong-copyleft"),
    ("OSL-", "strong-copyleft"),
    ("CC-BY-SA", "strong-copyleft"),
    ("CC-BY-NC", "non-commercial"),
    ("PolyForm-Noncommercial", "non-commercial"),
    ("BUSL-", "non-commercial"),
    ("Elastic-", "non-commercial"),
    ("LicenseRef-OSMF", "non-commercial"),
    ("LicenseRef-NonCommercial", "non-commercial"),  # "Open Source Maintenance Fee": pay to use binaries
    ("LGPL-", "lgpl"),
    ("MPL-", "mpl"),
    ("EPL-", "weak-copyleft"),
    ("CDDL-", "weak-copyleft"),
    ("MS-RL", "weak-copyleft"),
    ("MS-PL", "permissive"),
    ("Apache-", "apache"),
    ("MIT", "permissive"),
    ("BSD-", "permissive"),
    ("0BSD", "permissive"),
    ("ISC", "permissive"),
    ("PSF-", "permissive"),
    ("Python-", "permissive"),
    ("Zlib", "permissive"),
    ("BSL-1.0", "permissive"),
    ("HPND", "permissive"),
    ("Unlicense", "public-domain"),
    ("CC0-", "public-domain"),
    ("WTFPL", "public-domain"),
]

# Trivy's own category, used when the SPDX id isn't in the table above.
TRIVY_CATEGORY_FAMILY = {
    "forbidden": "strong-copyleft",
    "restricted": "lgpl",
    "reciprocal": "mpl",
    "notice": "permissive",
    "permissive": "permissive",
    "unencumbered": "public-domain",
}

# Known replacements, so REVIEW/FORBIDDEN rows name a concrete fix.
ALTERNATIVES = {
    "chardet": "charset-normalizer (MIT). requests>=2.26 already uses it instead of chardet, "
               "so upgrading requests (the lab's other exercise) removes chardet entirely.",
    "mysql-connector-python": "PyMySQL (MIT)",
    "itext7": "buy a commercial iText license from Apryse, or PDFsharp 6.2.x (MIT). Careful: "
              "newer PDFsharp versions declare AGPL-3.0, so pin the version and let this check "
              "watch upgrades.",
    "itext": "comes with itext7: replace itext7.",
    "itext-commons": "comes with itext7: replace itext7.",
    "epplus": "ClosedXML (MIT), or buy an EPPlus commercial license. EPPlus 4.5.3.3 is the last "
              "LGPL version (REVIEW). NPOI 2.7.x is Apache-2.0, but NPOI 2.8+ ships a "
              "maintenance-fee EULA: same trap.",
    "epplus-interfaces": "comes with EPPlus: replace EPPlus.",
    "npoi": "NPOI 2.7.x (Apache-2.0, last version before the maintenance-fee EULA), ClosedXML "
            "(MIT), or pay the fee and record it in license-exceptions.toml.",
    "pdfsharp": "PDFsharp 6.2.x (MIT; newer versions declare AGPL-3.0), or buy a "
                "commercial license.",
    "fluentassertions": "Shouldly (BSD-3-Clause) or AwesomeAssertions (Apache-2.0, a community "
                        "fork); FluentAssertions 8+ needs a paid Xceed license for commercial use.",
}

# Where Trivy finds nothing, the script looks at the package's own files.
LICENSE_URL_MAP = [
    (r"licenses\.nuget\.org/(.+)$", None),  # the URL ends with the SPDX expression itself
    (r"gnu\.org/licenses/agpl", "AGPL-3.0-only"),
    (r"gnu\.org/licenses/lgpl", "LGPL-3.0-only"),
    (r"gnu\.org/licenses/(old-licenses/)?gpl-2", "GPL-2.0-only"),
    (r"gnu\.org/licenses/gpl", "GPL-3.0-only"),
    (r"apache\.org/licenses/LICENSE-2\.0", "Apache-2.0"),
    (r"opensource\.org/licenses/MIT", "MIT"),
    (r"mozilla\.org/MPL/2\.0", "MPL-2.0"),
]
LICENSE_TEXT_MAP = [  # (regex on the license text, SPDX id); order matters
    (r"GNU AFFERO GENERAL PUBLIC LICENSE", "AGPL-3.0-only"),
    (r"GNU LESSER GENERAL PUBLIC LICENSE\s+Version 2\.1", "LGPL-2.1-only"),
    (r"GNU LESSER GENERAL PUBLIC LICENSE", "LGPL-3.0-only"),
    (r"GNU GENERAL PUBLIC LICENSE\s+Version 2", "GPL-2.0-only"),
    (r"GNU GENERAL PUBLIC LICENSE", "GPL-3.0-only"),
    (r"Server Side Public License", "SSPL-1.0"),
    (r"Polyform Noncommercial License 1\.0\.0", "PolyForm-Noncommercial-1.0.0"),
    (r"Business Source License", "BUSL-1.1"),
    (r"Open Source Maintenance Fee", "LicenseRef-OSMF-EULA"),
    (r"for Non-Commercial Use|non-?commercial use only", "LicenseRef-NonCommercial"),  # before Apache: it quotes "Apache License 2.0"
    (r"Mozilla Public License,? [Vv]ersion 2\.0", "MPL-2.0"),
    (r"Apache License,?\s+Version 2\.0", "Apache-2.0"),
    (r"Permission is hereby granted, free of charge", "MIT"),
    (r"Redistribution and use in source and binary forms", "BSD-3-Clause"),
]

# "Copyright 2010 Pallets", "(c) 2009 X", and "2009-2024 (c) Benoit Chesneau" (gunicorn).
COPYRIGHT_RE = re.compile(r"^\s*(?:copyright\b|\(c\)|©|[\d\s,-]{4,}\s*(?:\(c\)|©)).{3,}", re.IGNORECASE)
LICENSE_FILE_RE = re.compile(r"^(licen[cs]e|copying|notice|authors?)|^[al]?gpl-", re.IGNORECASE)


def family_for(spdx: str, trivy_category: str | None) -> str:
    spdx = spdx.strip().upper()
    for prefix, fam in SPDX_FAMILY:
        if spdx.startswith(prefix.upper()):
            return fam
    if trivy_category and trivy_category.lower() in TRIVY_CATEGORY_FAMILY:
        return TRIVY_CATEGORY_FAMILY[trivy_category.lower()]
    return "unknown"


def judge(licenses: list[str], categories: dict[str, str]) -> tuple[str, str]:
    """Return (verdict, family) for a package.

    A package can declare several licenses. Trivy splits "MIT OR GPL-3.0" into a list
    and doesn't keep the operator, so we can't tell OR from AND. We take the WORST,
    which is the safe reading; if it's really a dual license ("you may pick MIT"),
    a reviewer records that choice in license-exceptions.toml.
    """
    if not licenses:
        return FAMILIES["unknown"][0], "unknown"
    worst = None
    for lic in licenses:
        fam = family_for(lic, categories.get(lic))
        verdict = FAMILIES[fam][0]
        if worst is None or RANK[verdict] > RANK[worst[0]]:
            worst = (verdict, fam)
    return worst


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


# --- Reading the installed packages -----------------------------------------
def find_package(dirs: list[Path], name: str, version: str) -> tuple[str, Path] | None:
    """Locate a package on disk: a Python *.dist-info dir or a NuGet cache folder."""
    for root in dirs:
        nuget = root / name.lower() / version.lower()
        if nuget.is_dir():
            return "nuget", nuget
        for d in root.glob("*.dist-info"):
            dname, _, dversion = d.name[: -len(".dist-info")].rpartition("-")
            if norm(dname) == norm(name) and dversion == version:
                return "python", d
    return None


def nuspec(pkg: tuple[str, Path] | None) -> dict:
    """license / licenseUrl / copyright / authors from a .nuspec (namespace-agnostic)."""
    if not pkg or pkg[0] != "nuget":
        return {}
    files = list(pkg[1].glob("*.nuspec"))
    if not files:
        return {}
    meta = {}
    for el in ET.parse(files[0]).getroot().iter():
        tag = el.tag.rsplit("}", 1)[-1]
        if tag in ("license", "licenseUrl", "copyright", "authors", "projectUrl") and el.text:
            meta[tag] = el.text.strip()
            if tag == "license":
                meta["licenseType"] = el.get("type", "")
        if tag == "repository" and el.get("url"):
            meta["repository"], meta["commit"] = el.get("url"), el.get("commit", "")
    return meta


def license_files(pkg: tuple[str, Path] | None, meta: dict) -> list[tuple[str, str]]:
    """(name, text) of LICENSE/COPYING/NOTICE files shipped in the package.
    The name is relative to the package dir; write_bundle copies them verbatim."""
    if not pkg:
        return []
    kind, path = pkg
    if kind == "python":
        candidates = [f for f in sorted(path.rglob("*")) if f.is_file() and LICENSE_FILE_RE.match(f.name)]
    else:
        candidates = [f for f in sorted(path.iterdir()) if f.is_file() and LICENSE_FILE_RE.match(f.name)]
        declared = path / meta.get("license", "") if meta.get("licenseType") == "file" else None
        if declared and declared.is_file() and declared not in candidates:
            candidates.insert(0, declared)
    return [(str(f.relative_to(path)), f.read_text(encoding="utf-8", errors="replace")) for f in candidates]


def metadata_author(pkg: tuple[str, Path] | None, meta: dict) -> str:
    if meta.get("authors"):
        return meta["authors"]
    if not pkg or pkg[0] != "python" or not (pkg[1] / "METADATA").is_file():
        return ""
    for line in (pkg[1] / "METADATA").read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            break  # headers end at the first blank line
        for key in ("Author:", "Author-email:", "Maintainer:"):
            if line.startswith(key) and line[len(key):].strip():
                return line[len(key):].strip()
    return ""


def copyrights(files: list[tuple[str, str]], meta: dict, author: str) -> list[str]:
    seen: list[str] = [meta["copyright"]] if meta.get("copyright") else []
    for _, text in files:
        for line in text.splitlines():
            line = line.strip()
            # Skip the license's own boilerplate ("copyright notice, this list of conditions").
            if (COPYRIGHT_RE.match(line) and line not in seen
                    and not any(w in line.lower() for w in ("notice", "holders", "liable"))):
                seen.append(line)
    if not seen and author:
        seen.append(f"(no copyright line in the package; author per metadata: {author})")
    return seen


def infer_license(meta: dict, files: list[tuple[str, str]]) -> tuple[str, str] | None:
    """Recover a license Trivy couldn't read. Returns (SPDX id, how we know)."""
    if meta.get("licenseType") == "expression":
        return meta["license"], "nuspec <license type=expression>"
    url = meta.get("licenseUrl", "")
    for pattern, spdx in LICENSE_URL_MAP:
        m = re.search(pattern, url, re.IGNORECASE)
        if m:
            return (spdx or m.group(1)), f"nuspec licenseUrl {url}"
    for fname, text in files:
        for pattern, spdx in LICENSE_TEXT_MAP:
            if re.search(pattern, text[:4000], re.IGNORECASE):
                return spdx, f"text of the package's {fname}"
    return None


# --- Building the rows ------------------------------------------------------
def load(report_path: Path, dirs: list[Path]) -> list[dict]:
    """Join Trivy's Packages (name, version, purl, deps) with its Licenses (category)."""
    report = json.loads(report_path.read_text(encoding="utf-8"))
    packages: dict[tuple[str, str], dict] = {}
    categories: dict[str, dict[str, str]] = {}  # pkg name -> {spdx: trivy category}
    parents: dict[str, set[str]] = {}            # "Name@ver" -> direct parents
    for res in report.get("Results") or []:
        for p in res.get("Packages") or []:
            if p.get("Relationship") == "root":
                continue  # that's our own project, not a dependency
            key = (p["Name"], p.get("Version", ""))
            row = packages.setdefault(key, {
                "name": p["Name"], "version": p.get("Version", ""),
                "purl": (p.get("Identifier") or {}).get("PURL", ""),
                "licenses": [], "source": "",
            })
            # The same package can appear in several targets (lock file, deps.json):
            # keep whichever one actually carries a license.
            if p.get("Licenses") and not row["licenses"]:
                row["licenses"], row["source"] = p["Licenses"], "Trivy"
            for dep in p.get("DependsOn") or []:
                parents.setdefault(dep, set()).add(p["Name"])
        for lic in res.get("Licenses") or []:
            categories.setdefault(lic.get("PkgName", ""), {})[lic.get("Name", "")] = lic.get("Category", "")
    if not packages:
        sys.exit("No packages in the report. Did you run Trivy with --list-all-pkgs on an INSTALLED "
                 "tree (Python: trivy rootfs <site-packages>; .NET: dotnet restore first)?")
    rows = []
    for (name, version), r in sorted(packages.items(), key=lambda kv: norm(kv[0][0])):
        pkg = find_package(dirs, name, version)
        meta = nuspec(pkg)
        r["meta"], r["kind"] = meta, (pkg[0] if pkg else "")
        r["files"] = license_files(pkg, meta)
        r["copyright"] = copyrights(r["files"], meta, metadata_author(pkg, meta))
        if not r["licenses"]:
            found = infer_license(meta, r["files"])
            if found:
                r["licenses"], r["source"] = [found[0]], f"script: {found[1]}; Trivy found none"
        r["via"] = sorted(parents.get(f"{name}@{version}", set()))
        r["categories"] = categories.get(name, {})
        r["verdict"], r["family"] = judge(r["licenses"], r["categories"])
        rows.append(r)
    return rows


def apply_exceptions(rows: list[dict], path: Path | None) -> list[str]:
    """Apply reviewed exceptions from license-exceptions.toml. Returns warnings.

    An exception is a decision written in code: a human looked at a REVIEW (or an
    unknown, or a bought commercial license) package and signed off, with a reason
    and an expiry date. It goes through a PR like any other change.
    """
    if not path or not path.is_file():
        return []
    warnings = []
    today = datetime.date.today()
    names = {norm(r["name"]) for r in rows}
    for ex in tomllib.loads(path.read_text(encoding="utf-8")).get("exception", []):
        if norm(ex["package"]) not in names:
            continue  # an exception for another product in the repo
        expires = ex.get("expires")
        if expires and expires < today:
            warnings.append(f"Exception for {ex['package']} expired on {expires}: re-review it.")
            continue
        for r in rows:
            if norm(r["name"]) != norm(ex["package"]):
                continue
            if ex.get("version", "*") not in ("*", r["version"]):
                warnings.append(f"Exception for {ex['package']} is for {ex['version']}, "
                                f"installed is {r['version']}: re-review it.")
                continue
            if r["family"] == "strong-copyleft":
                warnings.append(f"{r['name']}: a copyleft (GPL/AGPL/SSPL) license can't be excepted "
                                "here; it needs legal approval and a different distribution model.")
                continue
            if ex.get("license") and not r["licenses"]:
                r["licenses"], r["source"] = [ex["license"]], "license-exceptions.toml"
            r["verdict"] = OK
            r["exception"] = (f"Exception approved by {ex.get('approved_by', '?')}"
                              f" until {expires or 'no expiry'}: {ex.get('reason', '')}")
    return warnings


# --- The bundle: what the licenses require us to ship ------------------------
SPDX_TEXT_URL = "https://raw.githubusercontent.com/spdx/license-list-data/{ver}/text/{id}.txt"
SOURCE_FAMILIES = {"lgpl", "mpl", "weak-copyleft"}  # licenses that oblige us to point at the source


def license_text(spdx: str, cache: Path | None, spdx_version: str, offline: bool) -> str | None:
    """Canonical license text from the SPDX License List (pinned version), cached on disk."""
    if not re.fullmatch(r"[A-Za-z0-9.+-]+", spdx) or spdx.startswith("LicenseRef-"):
        return None
    if cache:
        cached = cache / f"{spdx}.txt"
        if cached.is_file():
            return cached.read_text(encoding="utf-8")
    if offline:
        return None
    url = SPDX_TEXT_URL.format(ver=spdx_version, id=spdx)
    try:
        with urllib.request.urlopen(url, timeout=20) as resp:  # noqa: S310 (fixed https host)
            text = resp.read().decode("utf-8")
    except OSError as exc:
        print(f"::warning::Could not fetch the {spdx} text from {url}: {exc}")
        return None
    if cache:
        cache.mkdir(parents=True, exist_ok=True)
        (cache / f"{spdx}.txt").write_text(text, encoding="utf-8")
    return text


def source_link(r: dict) -> str:
    """Where the customer can get the exact source of this version."""
    meta = r.get("meta") or {}
    if meta.get("repository"):
        commit = meta.get("commit")
        repo = meta["repository"].removesuffix(".git")
        on_github = urllib.parse.urlsplit(repo).hostname in ("github.com", "www.github.com")
        return f"{repo}/tree/{commit}" if commit and on_github else meta["repository"]
    if r.get("kind") == "python" or r["purl"].startswith("pkg:pypi/"):
        return f"https://pypi.org/project/{r['name']}/{r['version']}/#files (sdist)"
    if r["purl"].startswith("pkg:nuget/"):
        return meta.get("projectUrl") or f"https://www.nuget.org/packages/{r['name']}/{r['version']}"
    return ""


def write_bundle(rows: list[dict], out: Path, product: str, cache: Path | None,
                 spdx_version: str, offline: bool) -> None:
    """Write every file the dependency licenses require us to ship, into one dir:

      THIRD_PARTY_NOTICES.md       copyright + license per package (MIT/BSD/Apache: "include the notice")
      third-party-licenses/<pkg>/  the package's own LICENSE/COPYING/NOTICE files, verbatim;
                                   if it ships none, the canonical SPDX text of its license
      THIRD_PARTY_NOTICE_FILES.txt every upstream NOTICE file concatenated (Apache-2.0 4(d))
      SOURCES.md                   where to get the exact source of LGPL/MPL/EPL components
      license-manifest.json        the same, machine-readable (for auditors / your portal)

    The build copies the whole dir next to the binaries (Dockerfile, .csproj).
    """
    if out.exists():
        shutil.rmtree(out)
    lic_dir = out / "third-party-licenses"
    lic_dir.mkdir(parents=True)
    write_notices(rows, out / "THIRD_PARTY_NOTICES.md", product)
    notice_parts, sources, manifest = [], [], []
    for r in rows:
        pdir = lic_dir / f"{r['name']}-{r['version']}"
        pdir.mkdir()
        shipped = []
        for fname, text in r["files"]:
            dest = pdir / fname
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(text, encoding="utf-8")
            shipped.append(fname)
            if Path(fname).name.upper().startswith("NOTICE"):
                notice_parts.append(f"===== {r['name']} {r['version']} ({fname}) =====\n{text.rstrip()}\n")
        needed = []
        if not any(not Path(f).name.upper().startswith("NOTICE") for f in shipped):
            needed += r["licenses"]  # the package ships no license text: use the canonical one
        if any(l.startswith("LGPL-3.0") for l in r["licenses"]) and not any(
                "GNU GENERAL PUBLIC LICENSE" in t[:2000] for _, t in r["files"]):
            needed.append("GPL-3.0-only")  # LGPLv3 is GPLv3 plus exceptions: it must ship with both texts
        for sid in dict.fromkeys(needed):
            text = license_text(sid, cache, spdx_version, offline)
            if text:
                (pdir / f"{sid}.txt").write_text(text, encoding="utf-8")
                shipped.append(f"{sid}.txt")
        if not shipped:
            (pdir / "MISSING.txt").write_text(
                f"No license text found for {r['name']} {r['version']} ({' AND '.join(r['licenses']) or 'UNKNOWN'}).\n"
                "Resolve before release: see docs/licenses.md.\n", encoding="utf-8")
        link = source_link(r)
        if r["family"] in SOURCE_FAMILIES:
            sources.append(f"| {md_cell(r['name'])} | {r['version']} | {md_cell(' AND '.join(r['licenses']))} | {link} |")
        manifest.append({
            "name": r["name"], "version": r["version"], "purl": r["purl"], "licenses": r["licenses"],
            "license_source": r["source"], "verdict": r["verdict"], "exception": r.get("exception", ""),
            "copyright": r["copyright"], "files": [f"third-party-licenses/{pdir.name}/{f}" for f in shipped],
            "source": link,
        })
    (out / "THIRD_PARTY_NOTICE_FILES.txt").write_text(
        f"NOTICE files of third-party components in {product} (Apache-2.0, section 4(d)).\n\n"
        + ("\n".join(notice_parts) if notice_parts else "None of the components ships a NOTICE file.\n"),
        encoding="utf-8")
    (out / "SOURCES.md").write_text("\n".join([
        f"# Source code of copyleft components: {product}", "",
        "These components are used unmodified, as separate libraries. Their licenses (LGPL, MPL, EPL...) "
        "entitle you to their source code; it is available at the links below. If we modify one, the "
        "modified source is provided with the product (see NOTICE, 'Modified third-party files').", "",
        "| Package | Version | License | Source |", "|---|---|---|---|",
        *(sources or ["| - | - | - | none: no copyleft components |"]), ""]), encoding="utf-8")
    (out / "license-manifest.json").write_text(
        json.dumps({"product": product, "components": manifest}, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")


def md_cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def write_notices(rows: list[dict], out: Path, product: str) -> None:
    lines = [
        "<!-- GENERATED by scripts/license_report.py from a Trivy license report. Do not edit by hand. -->",
        "<!-- Built at build time from what is actually installed: see docs/licenses.md. -->",
        f"# Third-party notices: {product}",
        "",
        "This product includes the third-party software listed below. Each component is the "
        "property of its copyright holders and is distributed under its own license, reproduced here.",
        "",
        "| Package | Version | License | Copyright |",
        "|---|---|---|---|",
    ]
    details = []
    for r in rows:
        lic = " AND ".join(r["licenses"]) or "UNKNOWN"
        lines.append(f"| {md_cell(r['name'])} | {r['version']} | {md_cell(lic)} | "
                     f"{md_cell('; '.join(r['copyright']) or '-')} |")
        details += [f"## {r['name']} {r['version']}", "",
                    f"License: {lic}" + (f"  \nPackage URL: `{r['purl']}`" if r["purl"] else ""), ""]
        if r["files"]:
            for fname, text in r["files"]:
                details += [f"<details><summary>{fname}</summary>", "", "```text", text.rstrip(), "```",
                            "", "</details>", ""]
        elif r["licenses"]:
            details += [f"_The package ships no license file. The canonical {r['licenses'][0]} text is in "
                        f"third-party-licenses/{r['name']}-{r['version']}/._", ""]
        else:
            details += ["_License unknown: see the verdict table. Must be resolved before release._", ""]
    out.write_text("\n".join(lines + ["", "---", ""] + details), encoding="utf-8")


def write_verdicts(rows: list[dict], out: Path, product: str) -> str:
    counts = {v: sum(r["verdict"] == v for r in rows) for v in (OK, REVIEW, FORBIDDEN)}
    lines = [
        f"## License verdicts: {product}",
        "",
        f"{ICON[OK]} {counts[OK]} OK · {ICON[REVIEW]} {counts[REVIEW]} review · "
        f"{ICON[FORBIDDEN]} {counts[FORBIDDEN]} forbidden. Policy: docs/licenses.md",
        "",
        "| Verdict | Package | Version | License (source) | Pulled in by | What to do |",
        "|---|---|---|---|---|---|",
    ]
    for r in sorted(rows, key=lambda r: (-RANK[r["verdict"]], norm(r["name"]))):
        action = r.get("exception") or FAMILIES[r["family"]][1]
        alt = ALTERNATIVES.get(norm(r["name"]))
        if alt and r["verdict"] != OK and not r.get("exception"):
            action += f" Suggested replacement: {alt}"
        via = ", ".join(r["via"]) if r["via"] else "direct"
        if r["via"] and r["verdict"] != OK:
            action += f" It's transitive: fix it by changing or upgrading {via}."
        lic = " AND ".join(r["licenses"]) or "UNKNOWN"
        cats = ", ".join(sorted(set(r["categories"].values())))
        src = r["source"] + (f", Trivy category: {cats}" if cats else "")
        lines.append(
            f"| {ICON[r['verdict']]} {r['verdict']} | {md_cell(r['name'])} | {r['version']} | "
            f"{md_cell(lic)}{' (' + md_cell(src) + ')' if src else ''} | {md_cell(via)} | {md_cell(action)} |"
        )
    text = "\n".join(lines) + "\n"
    out.write_text(text, encoding="utf-8")
    return text


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("report", type=Path, help="Trivy JSON (--scanners license --list-all-pkgs)")
    ap.add_argument("--packages-dir", type=Path, action="append", default=[],
                    help="where the packages are installed: the scanned site-packages dir, or the "
                         "NuGet cache (~/.nuget/packages). Enables copyright lines, license texts "
                         "and recovering licenses Trivy missed. Repeatable.")
    ap.add_argument("--product", default="devsecops-lab", help="name used in the headings")
    ap.add_argument("--notices", type=Path, help="write THIRD_PARTY_NOTICES.md here")
    ap.add_argument("--bundle-dir", type=Path, help="write the full license bundle here (see write_bundle)")
    ap.add_argument("--license-texts", type=Path, default=Path(os.environ.get("LICENSE_TEXTS_CACHE", ".cache/license-texts")),
                    help="cache dir for canonical SPDX license texts")
    ap.add_argument("--spdx-version", default="v3.29.0", help="SPDX license-list-data tag the texts come from")
    ap.add_argument("--offline", action="store_true", help="don't download license texts, use the cache only")
    ap.add_argument("--verdicts", type=Path, default=Path("license-verdicts.md"))
    ap.add_argument("--summary", type=Path, help="append the verdict table here (e.g. $GITHUB_STEP_SUMMARY)")
    ap.add_argument("--exceptions", type=Path, default=Path("license-exceptions.toml"),
                    help="reviewed sign-offs (REVIEW, unknown, bought commercial licenses)")
    ap.add_argument("--strict", action="store_true", help="fail on REVIEW too, not just FORBIDDEN")
    args = ap.parse_args()

    rows = load(args.report, args.packages_dir)
    for w in apply_exceptions(rows, args.exceptions):
        print(f"::warning::{w}")
    if args.notices:
        write_notices(rows, args.notices, args.product)
    if args.bundle_dir:
        write_bundle(rows, args.bundle_dir, args.product, args.license_texts, args.spdx_version, args.offline)
    table = write_verdicts(rows, args.verdicts, args.product)
    if args.summary:
        with args.summary.open("a", encoding="utf-8") as fh:
            fh.write(table + "\n")
    print(table)

    worst = max((RANK[r["verdict"]] for r in rows), default=0)
    if worst >= RANK[FORBIDDEN]:
        names = ", ".join(r["name"] for r in rows if r["verdict"] == FORBIDDEN)
        print(f"::error::{args.product}: forbidden or unknown license: {names}. "
              "See the verdict table and docs/licenses.md.")
        return 1
    if worst >= RANK[REVIEW]:
        names = ", ".join(r["name"] for r in rows if r["verdict"] == REVIEW)
        print(f"::warning::{args.product}: license review needed: {names}. Sign off in "
              "license-exceptions.toml via the PR (docs/licenses.md).")
        return 1 if args.strict else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
