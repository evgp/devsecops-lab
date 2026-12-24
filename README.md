# devsecops-lab

A small, **deliberately insecure** practice repo for learning a DevSecOps pipeline end to end:
secrets scanning, SAST, dependency review, IaC scanning, container scanning, SBOMs, keyless
signing, DAST and admission control in Kubernetes.

> Everything "secret" in this repo is fake. The Terraform is never applied. The vulnerabilities
> are on purpose, so every scanner has something real to find.

## What's in here

```
app/                     Tiny Flask app + pinned requirements (one intentionally old dependency)
Dockerfile               Builds the app on an intentionally old base image
terraform/               Azure storage account that is intentionally public (static analysis only)
k8s/policies/            Kyverno policies: no :latest, no privileged, verify Cosign signature
k8s/tests/               Offline tests for the policies (kyverno test)
k8s/app/deployment.yaml  Example workload that passes all three policies
.github/workflows/
  pr-security.yml        On PR: gitleaks, dependency review, Checkov (+ SARIF upload)
  codeql.yml             On PR (and main): CodeQL for Python and for the workflows themselves
  build-sign-scan.yml    On push to main: build, Trivy gate, Syft SBOM, push to GHCR, Cosign sign, ZAP
  license-compliance.yml On PR + main: dependency licenses (Python, .NET), notices, REUSE lint
.github/dependabot.yml   Keeps the SHA-pinned actions up to date (7-day cooldown)
dotnet/LicenseDemo/      Small .NET console app with NuGet deps, for the license checks
scripts/license-bundle.sh  One command: review dependency licenses + build the files they require us to ship
scripts/license_report.py  Trivy license JSON -> verdicts (OK/REVIEW/FORBIDDEN) + license bundle
LICENSE, NOTICE, REUSE.toml, license-exceptions.toml   Licensing of this repo; reviewed license exceptions
.zap/rules.tsv           ZAP rule overrides
.env.example             Fake example config (shows where secrets would go, contains none)
```

## The pipeline at a glance

```mermaid
flowchart LR
  subgraph PR["Pull request (shift left)"]
    G[gitleaks<br/>secrets] --> M{merge?}
    D[dependency-review<br/>new vulnerable deps] --> M
    C[Checkov<br/>IaC misconfig] --> M
    Q[CodeQL<br/>SAST] --> M
  end
  subgraph MAIN["Push to main (build and release)"]
    B[docker build] --> T{Trivy gate<br/>fixable CRITICAL?}
    T -- no --> S[Syft SBOM] --> P[push to GHCR] --> K[Cosign keyless sign<br/>+ SBOM attestation] --> Z[ZAP baseline<br/>DAST]
    T -- yes --> X[stop: nothing pushed]
  end
  M --> B
  K -. signature .-> KY[Kyverno verifyImages<br/>at admission]
```

The idea interviewers look for: **each layer catches a different class of problem, at the
cheapest point where it can be caught**, and the last layer (admission control) makes sure the
earlier layers can't be bypassed by deploying something that never went through them.

| Stage | Tool | Finds | Why there |
|---|---|---|---|
| PR | gitleaks | Hard-coded secrets in any commit of the PR | A secret is compromised the moment it is pushed, so catch it before merge and rotate it |
| PR | dependency-review | Vulnerable or badly licensed deps the PR **adds** | Blocks new debt without blocking every PR on old debt |
| PR | Checkov | Cloud/IaC misconfigurations (public storage, open network rules) | Fixing HCL is free; fixing a breach of a public bucket is not |
| PR + main | CodeQL | Code flaws: injection, XSS, unsafe deserialization, unsafe workflow patterns | Needs source code and data flow, best during review |
| main | Trivy | Known CVEs in OS packages and libraries of the built image | Only the final image tells you what actually ships |
| main | Syft | SBOM (CycloneDX) | "Are we affected by the next Log4Shell?" becomes a search, not an investigation |
| main | Cosign | Keyless signature + SBOM attestation, logged in Rekor | Proves who built the image, from which repo and workflow |
| main | ZAP | Runtime web issues: missing headers, cookie flags, info leaks | Some problems only exist when the app is running |
| PR + main | Trivy license + nuget-license | Dependencies whose license we may not ship (GPL/AGPL, non-commercial, unknown) | The product runs at the customer's site: that's distribution, so copyleft applies |
| PR + main | REUSE lint | Our own files without copyright/license info | Every file says who owns it and under which license |
| cluster | Kyverno | Unsigned images, `:latest`, privileged pods | Enforces the above at the one gate every workload must pass |

## The intentional vulnerabilities (and how to fix them)

| Where | What's wrong | Who catches it | Fix |
|---|---|---|---|
| `app/requirements.txt` | `requests==2.19.1` (2018): CVE-2018-18074 (HIGH) and newer CVEs; it also pulls old `urllib3` and `idna` with their own CVEs | Trivy (report), Syft SBOM, Dependabot alerts | `requests>=2.33.0` and let `urllib3`, `idna`, `certifi`, `chardet`→`charset-normalizer` move with it |
| `Dockerfile` | `python:3.10.13-slim-bullseye`: Python 3.10 is end-of-life, Debian packages in this 2023 snapshot have **fixable CRITICAL** CVEs (expat, krb5, gnutls) | **Trivy gate fails the main build** | `FROM python:3.13-slim`, ideally pinned by digest |
| `terraform/main.tf` | Storage account allows anonymous blob access, public network access, default `Allow` firewall, shared keys; container is `blob` (public) | **Checkov fails the PR** (14 findings) | See "Fixing the Terraform" below |

So on purpose, **the first run of each pipeline is red**. Reading why, then fixing it in a PR, is
the exercise.

> Upgrades come in pairs: the old `urllib3` pulled in by `requests 2.19.1` doesn't import on
> Python 3.12+. If you only bump the base image, Trivy goes green and the app crashes on start.
> The ZAP job's health check would catch that, which is a nice lesson in why DAST runs against
> the real image.

---

## Each check in detail

### 1. gitleaks: secrets scanning (PR)

**What:** regex + entropy rules for ~150 secret types (AWS keys, GitHub tokens, private keys,
Slack webhooks...). With `fetch-depth: 0` it scans **every commit in the PR**, not just the final
diff. That matters: "I added the key and removed it in the next commit" still leaks it, because
git history is forever.

**Why it fails the PR, not just warns:** once a secret is on GitHub (public or private), treat it
as compromised. The fix is to **rotate** it, then rewrite history. Deleting the line is not a fix.

**Defence in depth:** also enable GitHub's *Secret scanning* and *Push protection* (free on public
repos). Push protection blocks the `git push` itself, which is even earlier than a PR.

**Run locally:**
```bash
gitleaks dir .                    # scan the working tree
gitleaks git .                    # scan full git history
gitleaks git --log-opts="main..HEAD" .   # just your branch, like the PR job
# pre-commit hook: https://github.com/gitleaks/gitleaks#pre-commit
```

**Try it:** on a branch, add a file with a fake but realistic token (for example a GitHub-style
`ghp_` followed by 36 random letters and digits), open a PR, and watch the job fail. Then delete
the branch. Never use a real token for this.

### 2. CodeQL: SAST (PR + main)

**What:** CodeQL turns the code into a database of data flow and runs queries like "does data from
`request.args` reach an HTML response without escaping?". `security-extended` adds more queries
than the default suite (more findings, a few more false positives).

**Two languages here:**
- `python` for the app.
- `actions` for the workflow files. It finds script injection (`run: echo "${{ github.event.pull_request.title }}"`
  lets a PR title run shell commands), over-broad permissions and dangerous `pull_request_target`
  checkouts. CI is code, and it holds your deploy credentials.

**Why also on main:** PR results are compared to the latest main analysis, so a PR shows only the
alerts it introduces.

**Try it:** change `/greet` in `app/app.py` to `return f"<h1>hello {name}</h1>"` in a PR. CodeQL
should flag reflected XSS (`py/reflective-xss`).

**Run locally:** install the [CodeQL CLI](https://github.com/github/codeql-action/releases), then
```bash
codeql database create db --language=python --source-root=app
codeql database analyze db codeql/python-queries:codeql-suites/python-security-extended.qls \
  --format=sarif-latest --output=codeql.sarif --download
```

### 3. Dependency review (PR)

**What:** compares the dependency graph of the PR head against the base and fails if the PR
**adds** a dependency (or version) with a known vulnerability at `high` or above, or a denied
license (AGPL/GPL-3.0 here, a common corporate policy).

**Why it doesn't fail on `requests 2.19.1` already on main:** it only judges the change. That is
the point: it stops new debt without blocking every unrelated PR on old debt. Existing debt is the
job of Trivy, Dependabot alerts and the Security tab.

**Try it:** in a PR, add `PyYAML==5.3.1` (CVE-2020-14343, critical) to `app/requirements.txt`.

**Locally:** there is no CLI (it uses GitHub's dependency graph API). The closest local
equivalent is `trivy fs --scanners vuln app/` or `pip-audit -r app/requirements.txt`.

### 4. Checkov: IaC scanning (PR)

**What:** static analysis of Terraform, Dockerfiles and the workflow files against ~1000 policies
(CIS benchmarks, cloud provider best practice). It reads the HCL; no `terraform plan`, no cloud
credentials, nothing is created.

**SARIF upload:** results go to *Security → Code scanning* and appear as annotations on the PR's
"Files changed" tab, on the exact lines. `if: always()` uploads the report even when Checkov
failed, which is exactly when you need it.

**`skip_results_upload: true`** keeps results inside GitHub instead of sending them to Prisma Cloud.

**Fixing the Terraform** (makes the PR job green):
```hcl
resource "azurerm_storage_account" "public" {
  # ...
  account_replication_type        = "GRS"
  allow_nested_items_to_be_public = false
  public_network_access_enabled   = false
  shared_access_key_enabled       = false   # Entra ID (RBAC) auth only
  min_tls_version                 = "TLS1_2"

  network_rules { default_action = "Deny" }

  blob_properties {
    delete_retention_policy { days = 7 }
    container_delete_retention_policy { days = 7 }
  }
  sas_policy { expiration_period = "01.00:00:00" }
}

resource "azurerm_storage_container" "public" {
  container_access_type = "private"
}
```
Some checks (customer-managed keys `CKV2_AZURE_1`, private endpoint `CKV2_AZURE_33`, queue/blob
logging) need extra resources. For a lab it's fine to skip them **explicitly and with a reason**, with a comment inside the resource block:
```hcl
#checkov:skip=CKV2_AZURE_1:Lab account, Microsoft-managed keys are acceptable here
```
That is the real-world pattern too: a documented, reviewable exception, not `soft_fail: true`.

**Run locally:**
```bash
pip install checkov
checkov -d . --framework terraform,dockerfile,github_actions
checkov -d terraform --check CKV_AZURE_59   # one check
```

### 5. Trivy: image scanning with a gate (main)

Two runs, on purpose:
1. **Report**: every HIGH/CRITICAL, fixable or not, as SARIF to the Security tab. Full visibility.
2. **Gate**: `severity: CRITICAL`, `ignore-unfixed: true`, `exit-code: 1`.

**Why only *fixable* CRITICAL fails the build:** if there is no patched version, the developer can't
do anything, so failing the build only teaches people to bypass the gate. A *fixable* CRITICAL
means "a newer package exists, you just didn't take it". That is a fair reason to stop a release.
Unfixable ones are tracked as risk instead (and re-checked: a fix may arrive tomorrow).

**Why scan the built image, not just `requirements.txt`:** the image includes the OS packages from
the base image. In this lab every CRITICAL comes from Debian packages, none from the Python code.

**Why nothing is pushed before the gate:** an image in a registry can be pulled. A failed gate
should leave nothing behind.

**Run locally:**
```bash
docker build -t devsecops-lab:local .
trivy image --severity CRITICAL --ignore-unfixed --exit-code 1 devsecops-lab:local   # the gate
trivy image --severity HIGH,CRITICAL devsecops-lab:local                            # the report
trivy fs --scanners vuln app/                                                       # just the deps
trivy config terraform/                                                             # Trivy can do IaC too
```

### 6. Syft: SBOM (main)

**What:** a Software Bill of Materials lists every package in the image (OS and Python), with
versions and package URLs (purls), in **CycloneDX** JSON.

**Why:** when the next big CVE drops, the question "which of our images contain package X version Y?"
should be a query over SBOMs, not a week of investigation. Also increasingly a compliance requirement
(US EO 14028, EU Cyber Resilience Act).

**Attested, not just uploaded:** the SBOM is attached to the image digest with `cosign attest`, signed
by the same workflow identity, so a consumer can verify it wasn't swapped. It's also kept as a
workflow artifact (`sbom-cyclonedx`) for easy download.

**Run locally:**
```bash
syft devsecops-lab:local -o cyclonedx-json=sbom.cdx.json
grype sbom:sbom.cdx.json        # scan the SBOM for CVEs without the image
```

### 7. Cosign: keyless signing with GitHub OIDC (main)

**What happens, step by step:**
1. The job has `permissions: id-token: write`, so it can ask GitHub for an **OIDC token** that says
   "I am workflow `build-sign-scan.yml` of repo `evgp/devsecops-lab`, ref `refs/heads/main`".
2. Cosign sends that token to **Fulcio** (Sigstore's CA), which issues a certificate valid for ~10
   minutes with that identity as the subject.
3. Cosign signs the image **digest** with a throwaway key, and the signing event is written to
   **Rekor**, a public append-only transparency log.
4. The key is thrown away. There is no long-lived private key to steal, rotate or leak.

**Why sign the digest, not the tag:** a tag is a movable pointer (`sha-abc` can be re-pushed to
different content), a digest is the content hash.

**Why it matters:** a stolen GHCR token lets an attacker push an image. It does **not** let them
produce a signature from *this repo's workflow on main*. Kyverno checks exactly that identity.

**The identity** (used by the workflow's verify step and by the Kyverno policy):
```
subject: https://github.com/evgp/devsecops-lab/.github/workflows/build-sign-scan.yml@refs/heads/main
issuer:  https://token.actions.githubusercontent.com
```
If you rename the workflow file or sign from another branch, update the policy too.

**Verify locally** (no key needed, that's the point):
```bash
IMG=ghcr.io/evgp/devsecops-lab@sha256:<digest from the run summary>
cosign verify "$IMG" \
  --certificate-identity https://github.com/evgp/devsecops-lab/.github/workflows/build-sign-scan.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation "$IMG" --type cyclonedx \
  --certificate-identity https://github.com/evgp/devsecops-lab/.github/workflows/build-sign-scan.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com | jq -r .payload | base64 -d | jq .predicate.components[0]
```

### 8. OWASP ZAP baseline: DAST (main)

**What:** the job starts the **signed image** on the runner, then ZAP spiders it and passively
inspects every response: missing security headers (CSP, X-Content-Type-Options, anti-clickjacking),
cookie flags, server version leaks, error pages. *Baseline* = passive, no attacks, safe to run on
anything you own. `zaproxy/action-full-scan` does active attacks (only against test environments).

**Why DAST if we already have SAST:** SAST sees code, DAST sees behaviour. Headers set by gunicorn or
a reverse proxy, misconfigured cookies, a debug page left on: those only exist at runtime.

**Report-only for now:** `fail_action: false`, and `.zap/rules.tsv` marks the expected header findings
as `WARN`. Once you add the headers (for example with `flask-talisman` or an `after_request` hook),
switch those rules to `FAIL` and `fail_action: true` so a regression breaks the build. The HTML report
is uploaded as the `zap-report` artifact.

**Run locally:**
```bash
docker run -d --name app -p 8080:8080 devsecops-lab:local
docker run --rm --network host -v "$PWD/.zap:/zap/wrk:rw" ghcr.io/zaproxy/zaproxy:stable \
  zap-baseline.py -t http://localhost:8080 -c rules.tsv -r zap-report.html
```

### 9. Kyverno policies (cluster)

Written for **Kyverno 1.20**, which uses the CEL-based policy types (`policies.kyverno.io/v1`
`ValidatingPolicy` and `ImageValidatingPolicy`). The older `kyverno.io/v1 ClusterPolicy` was
deprecated in 1.19 and stopped executing in 1.20, so tutorials that use it are now out of date.
Good to know for an interview.

| Policy | Blocks | Why |
|---|---|---|
| `disallow-latest-tag` | images with `:latest` or with no tag at all | Mutable tags make deployments non-reproducible and break the link between "what we scanned and signed" and "what runs" |
| `disallow-privileged-containers` | `privileged: true`, and requires `allowPrivilegeEscalation: false` | A privileged container is effectively root on the node. Same idea as the Pod Security Standards *baseline* profile |
| `verify-devsecops-lab-signature` | `ghcr.io/evgp/devsecops-lab*` images without a valid keyless signature from this repo's workflow on main | Closes the loop: CI scanning means nothing if the cluster runs any image. Also rewrites tags to digests (`mutateDigest`) so what runs is exactly what was verified |

All three use `autogen`, so the rule also applies to Deployments, Jobs and so on and you get the
error at `kubectl apply`, not later when a ReplicaSet silently fails to create pods.

**Test offline** (no cluster):
```bash
kyverno test k8s/tests          # 12 tests: good and bad pods for the two pure policies
kyverno apply k8s/policies/disallow-latest-tag.yaml --resource k8s/tests/resources.yaml
```

**Test in a cluster** (kind, all local):
```bash
kind create cluster --name kyverno-lab
helm repo add kyverno https://kyverno.github.io/kyverno/ && helm repo update
helm install kyverno kyverno/kyverno -n kyverno --create-namespace
kubectl apply -f k8s/policies/

kubectl run bad --image=nginx:latest                       # denied: latest tag
kubectl run bad2 --image=busybox:1.37 --privileged         # denied: privileged
kubectl run unsigned --image=ghcr.io/evgp/devsecops-lab:sha-doesnotexist   # denied: no signature
# after a green main run (and the package made public, see setup):
kubectl create secret generic devsecops-lab --from-literal=secret-key=fake-for-kind
# edit the image in k8s/app/deployment.yaml to the digest from the run summary, then:
kubectl apply -f k8s/app/deployment.yaml                   # admitted
```
In a real cluster, start every policy with `validationActions: [Audit]`, read the PolicyReports
(`kubectl get policyreports -A`), fix or except what's flagged, then switch to `Deny`.

> Note: Cosign 3 stores signatures in the newer Sigstore bundle format. Kyverno 1.20 handles Cosign
> v2 and v3 signatures per its release notes, but this exact combination wasn't tested against a live
> cluster when the repo was written. If admission fails while `cosign verify` succeeds, check the
> Kyverno logs for the signature format first.

---

### 10. License compliance (PR + main)

**Full guide (in Russian): [docs/licenses.md](docs/licenses.md).** Policy, what a developer
does on each verdict, and the traps found while building it.

**What:** for every runtime dependency (Python app and the `.NET` sample), find the license,
judge it against the policy and tell the developer what to do:

| Verdict | Licenses | Effect |
|---|---|---|
| ✅ OK | MIT, BSD, Apache-2.0, ISC, Zlib, MS-PL, Unlicense, CC0... | notices generated, nothing to do |
| ⚠️ REVIEW | LGPL, MPL-2.0, EPL, CDDL | warning until signed off in `license-exceptions.toml` |
| ⛔ FORBIDDEN | GPL, AGPL, SSPL, non-commercial (PolyForm NC, BUSL...), **unknown** | job fails |

**How:** Trivy reports licenses as JSON (`--scanners license --list-all-pkgs`), and
`scripts/license_report.py` (stdlib only) turns it into a verdict table in the job summary
and a **license bundle**: everything the licenses require us to ship (`THIRD_PARTY_NOTICES.md`
with copyrights and full texts, each package's own LICENSE/NOTICE files, all Apache NOTICE files
collected, source links for LGPL/MPL components, a JSON manifest). Nothing is committed: one
command, `scripts/license-bundle.sh python|dotnet`, runs in CI, in the Dockerfile (`licenses`
stage, copied to `/usr/share/doc/devsecops-lab/`) and in `dotnet publish
-p:GenerateLicenseBundle=true` (into `licenses/`), so the notices always match what ships and a
forbidden license fails the build itself. For .NET, `nuget-license` is a second, strict allowlist gate.
`reuse lint` checks our own files have SPDX headers. `dependency-review` on PRs uses an
**allowlist** of licenses.

**Lessons worth knowing for an interview:**
- `trivy fs` on `requirements.txt` finds **no** licenses: they live in installed packages'
  metadata, so CI installs wheels into a temp dir and scans it with `trivy rootfs`.
- For NuGet, Trivy reads the `.nuspec` files in the NuGet cache (run `dotnet restore` first) and
  only understands license *expressions*. iText (AGPL, licenseUrl only), EPPlus 5+ (PolyForm
  Noncommercial, license file) and NPOI 2.8+ (maintenance-fee EULA) come back with no license.
  The script reads the nuspec and license file itself and recovers them. Unknown fails closed.
- Trivy's default category for `GPL-2.0-or-later` is `restricted` (HIGH), not `forbidden`.
  The policy belongs to you, not to the scanner.
- Licenses change between versions (PDFsharp 6.2 MIT → 6.5 AGPL; NPOI 2.7 Apache → 2.8 EULA;
  FluentAssertions 8 commercial), so the check runs on every PR and exceptions are per version.

**Run locally:** `scripts/license-bundle.sh python` (needs trivy 0.77.0), or just `docker build`.
What can't be automated (exceptions, bought licenses, modified copyleft files, OS packages) is
listed in `docs/licenses.md`.

## Supply chain hygiene in the workflows themselves

- **Actions pinned by full commit SHA** (`uses: actions/checkout@3d3c42e...  # v7.0.1`). Tags like
  `@v4` can be moved by whoever controls the action repo. In March 2025 the `tj-actions/changed-files`
  tags were re-pointed to a malicious commit that dumped CI secrets into public logs; every workflow
  using a tag ran it, workflows pinned to a SHA did not. Dependabot (`.github/dependabot.yml`) bumps
  the pins weekly as reviewable PRs, with a 7-day `cooldown` so a just-published (possibly
  malicious) release is never proposed on day one.
- **Least privilege `permissions:`**: workflow default is `contents: read`; each job asks only for
  what it needs (`packages: write`, `id-token: write`, `security-events: write`).
- **`persist-credentials: false`** on checkout so the token isn't left in `.git/config` for later steps.
- **No `${{ }}` expressions with untrusted input inside `run:`**: values go through `env:` instead
  (CodeQL's `actions` language checks this).
- **No `pull_request_target`**: PR workflows from forks run with a read-only token and no secrets.
- **Plain `docker build`/`docker push`** in the job that holds `id-token: write`: fewer third-party
  actions where it matters most.

## One-time setup in GitHub (clicks)

The workflows were committed with `[skip ci]`, so nothing has run yet.

1. **Settings → Code security**: make sure *Dependency graph*, *Dependabot alerts*, *Secret
   scanning* and *Push protection* are on (defaults for public repos, but check). Leave *CodeQL
   default setup* **off**: this repo uses the advanced setup in `codeql.yml`, and the two conflict.
2. **Settings → Actions → General**: allow GitHub Actions, and keep *Workflow permissions* at
   "Read repository contents" (the workflows request more per job).
3. **Run the main pipeline once**: Actions → *Build, scan, sign* → *Run workflow*. Expect it to
   **fail at the Trivy gate**. That's the first lesson.
4. **After the first green run** (once you've fixed the base image and `requests`): your profile →
   *Packages* → `devsecops-lab` → *Package settings* → change visibility to **Public**, so kind and
   Kyverno can pull it without credentials. New GHCR packages start private.
5. **Optional, recommended: Settings → Rules → Rulesets → New branch ruleset** for `main`: require a
   pull request, and require status checks `Secrets scan (gitleaks)`, `Dependency review`,
   `IaC scan (Checkov)`, `Analyze (python)`, `Analyze (actions)`, `Dependency licenses (Python)`,
   `Dependency licenses (.NET)`, `Our own licensing (REUSE lint)`. Without this the PR checks are
   advice, not a gate. (Status checks show up in the picker only after they've run once.)

## Suggested exercise order

1. Run *Build, scan, sign* manually and read the Trivy table. Which packages, which fixed versions?
2. Open a PR that fixes the Dockerfile **and** `requests` (see the table above). Watch Checkov fail on
   the Terraform, CodeQL pass, dependency-review pass (you're removing vulns, not adding).
3. Fix the Terraform in the same or a second PR until Checkov is green. Use `#checkov:skip` with a
   reason for the checks you decide not to fix.
4. Merge. Watch the main pipeline go green: SBOM artifact, signature, ZAP report.
5. `cosign verify` the image from your laptop. Look up the entry on https://search.sigstore.dev.
6. Spin up kind + Kyverno and try to run unsigned, `:latest` and privileged pods.
7. Add security headers to the app, flip the ZAP rules to `FAIL`.
8. Try the "break it" exercises: fake token PR (gitleaks), XSS PR (CodeQL), `PyYAML==5.3.1` PR
   (dependency-review).

## Interview cheat sheet

- **Shift left, but verify right:** cheap checks early (PR), authoritative checks on the artifact
  (image), enforcement at deploy (admission).
- **Gate on what's actionable** (fixable CRITICAL), report everything else.
- **Sign digests, not tags. Keyless > long-lived keys.** Identity = repo + workflow + ref.
- **SBOM + signature + provenance** together answer "what is in it, who built it, from what".
- **SAST vs DAST vs SCA:** code patterns vs running behaviour vs known-vulnerable components.
- **Pin your CI dependencies.** The pipeline is part of the attack surface.
