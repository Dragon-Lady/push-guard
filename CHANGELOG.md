# Changelog

## 0.4.7 — 2026-12-22

- Review compromised PyMilvus pins and checksums, and combinations of Python
  credential store references, network activity and collection indicators.
- Check the release commit and package initializer before import. Compare
  distributed Python modules with Git and separate private scanning from builds.

## 0.4.6 — 2026-12-20

- Check outgoing npm, Python and preview build configurations for fork PR
  campaign indicators. Review correlated relay markers in JavaScript.
- Test a split change reverted in the same outgoing range through the
  pre-push and manual scan paths. Preserve redaction and fixture policy.

## 0.4.5 — 2026-12-17

- Flag exact PyGhost pins, reported archive digests and correlated Python hook indicators.

- Check AI-Hulud Git blob IDs across outgoing history, including binaries.
- Flag delivery Actions, editor and package commands, and runtime indicators.
- Preserve existing privacy checks and restrict fixture exceptions to their existing scope.

## 0.4.4 — 2026-11-11

- Parse npm manifests and lockfiles structurally for source-readiness checks.
  Default HTTPS registry resolutions with valid integrity-hash shapes no longer
  trigger remote-source findings. Funding links and dependency-owned npm engine
  minima are not treated as Git sources or root npm selections.
- Keep findings for off-registry URLs, missing or malformed integrity records,
  real Git dependency specifications, old root npm selections and broad allow
  flags. Malformed or duplicate-key JSON falls back to conservative checks.
  Custom registry URLs remain reviewable; scanned configuration cannot silently
  add a trusted registry.
- Require nearby loader indicators or network/payload behavior for the generic
  Node execution finding. Ordinary fixed local test commands no longer trigger
  it by themselves; the specific service and stage indicators remain active.
- Use each outgoing commit's complete file context for these context-dependent
  rules, including deletion-only edits and findings removed before the final
  commit. Secret/private-term checks still cover added lines, paths and metadata.
- Route release dependency installation through Socket Firewall. No credential,
  private-path or private-term exceptions are introduced.

## 0.4.3 — 2026-10-19

- Detect Google API-key shapes in shared text, Git, package and metadata scans.
  Sweep shares the exact-length rule and retains its existing report ID;
  incomplete Google-like strings are no longer reported as API keys.
  Shape matches do not verify credential validity.

- Detect provider keys after serialized newline/tab/carriage-return escapes,
  URL-encoded separators and underscores while retaining word/hyphen boundaries.
- Pre-push exceptions come from advertised destination base commits; a candidate
  or dirty working copy cannot authorize its own workflow finding. Range scans
  default to base policy and support an explicit immutable reviewed snapshot.

- **Breaking change:** inline `# push-guard: ignore` markers no longer suppress
  private-term or workflow findings. Repositories that relied on them may now
  block pushes or distribution scans after upgrading; audit and migrate them
  before installing this version. See the README upgrade notes.
  Reviewed workflow fixtures must use the exact path/rule allow list; private
  terms and secrets remain non-allowable.
- Preserve the extended OpenAI token boundary and add Anthropic OAuth access
  and refresh token shapes alongside API/admin formats.
- Detect OpenAI project, service-account and admin keys and Anthropic API/admin
  keys in the public text API, Git scans and package scans. Consume full
  URL-safe token bodies when redacting metadata. These are shape checks, not
  online credential validation.
- Reuse the extended OpenAI shape in Sweep while preserving its existing
  `sweep.openai_extended` rule ID and avoiding duplicate findings.

## 0.4.2

- Keep synthetic attack and credential fixtures in the repository test suite,
  outside the published source archive. Mark three reviewed detector-description
  lines with the existing non-secret exception and reword a triggering README
  example without changing detection rules.
- Scan built wheels and source archives in CI and before release artifact
  upload. The release scan requires the private-term environment secret and
  at least three distinct explicit terms.
- Correct the landing-page FAQ: private-path patterns must be excluded from
  Git before use; hook installation does not add that exclusion automatically.
- Fix: `scan-package` applies allow lists per archive, so an allow entry can
  no longer suppress workflow hits in a different archive scanned in the same
  command.
- Fix: archive paths are normalized only by stripping a verified single root
  (`package/` shared by every npm tarball member, or the `{name}-{version}/`
  directory matching the sdist filename). Wheels are never stripped, so a
  lookalike such as `evil-9/src/checker.js` no longer matches
  `src/checker.js`.
- Fix: a `.push-guard-allow` embedded in the scanned artifact is ignored;
  only the reviewed `--repo` allow file is trusted. Personal, private, and
  secret rules remain non-allowable.
- Honor a reviewed, rule-scoped `.push-guard-allow` in `scan-package` (and
  `push-guard scan`), with npm-pack `package/` and sdist wrap-dir path
  normalization, so detector catalogs can pass full-mode publish scans
  without `--privacy-only`. Personal, private, wildcard, and pseudo-path
  entries still cannot allow a hit.

## 0.4.1 - release pending

- Infer local account and machine identifiers as redacted personal terms for
  push checks, while retaining private lists for other names and details.
- Accept a private terms list through `PUSH_GUARD_BLOCKED_TERMS` for CI.
- Always block Push Guard's own private configuration files if they are tracked.
- Add `scan-package` to inspect built wheel and source archives before upload;
  release jobs can require an explicit private list and fail closed.
- For new branches and tags, exclude only commits already tracked for the same
  destination remote; still inspect full history when it has no trusted refs.
- Exclude common generic account and host names from identity inference and add
  `--no-infer` / `PUSH_GUARD_INFER_IDENTITY=0` for an explicit opt-out.
- Reject malformed single-line CI lists, support a minimum explicit-term count,
  and print only the count so release operators can confirm secret formatting.
- Check private terms in paths, commit messages and annotated tags, and redact
  matching paths and private distribution members from diagnostics.

## 0.4.0 - 2026-10-08

- Bound discovery and scanning by one 45-second inspection deadline; preserve
  partial reports on budget exhaustion and prune heavy package/cache trees.
- Exclude filesystem and bind mounts using mountinfo, device and descriptor
  mount IDs; report skipped mounts without listing their contents.
- Keep release tests in a separate job from artifact building; make the existing
  hook-reporting test independent of the current checkout.

- Inspect raw Git content with text conversion, external diff helpers, and color
  disabled; do not allow binary attributes or custom prefixes to hide findings.
- Decode Git-quoted paths and distinguish added `++` content from patch headers.
- Inspect complete reachable history for new remote refs instead of excluding
  commits merely because a different remote-tracking ref already contains them.
- For a new release tag sent with its branch in one push, use that branch's
  advertised remote SHA as the tag's scan base; keep the full-history check
  for a tag sent alone, and inspect annotated tag text for secrets.
- Check added/changed private paths throughout outgoing history, including files
  deleted before the tip, while keeping normal trusted-base scope and exceptions.
- Redact recognized credentials in finding paths and diagnostic metadata, and
  escape terminal controls in user-visible metadata.
- Recognize exact affected MCP pins with extras and PhantomSub package identities
  in npm v3 `node_modules` lockfile keys, including nested dependencies.

- Add fixture-verified, opt-in `push-guard sweep` and `push-guard-sweep` disk
  inspection as a separate command alongside the Git inspection hardening above.
- Add HOME-bounded no-follow reads, metadata-only credential-store mode checks,
  keyed fingerprints, private baseline/report output and opt-in aggregate alerts.
- Reject identifiable binary/database/compressed scan targets after at most an
  8 KiB header read, leaving state and config readers unchanged.
- Install a development-only pytest extra in CI and run all existing and new
  tests before a release can publish.
- Keep the existing Python >=3.11 package floor.

## 0.3.7 - 2026-09-30

### Build

- Refresh the PyPA build frontend pinned in the release workflow to 1.6.1,
  incorporating upstream dependency-floor and build fixes.

### Security

- Flag exact affected lodash-family pins for the `_.template` imports-key
  advisory in `package.json`; a version match is an exposure lead.
- Flag exact affected MCP Python SDK pins in requirements and PyProject
  metadata for the OAuth credential-routing advisory. Unattended providers
  also need `issuer=` after upgrading.
- Flag 15 exact npm package names from OX Security's PhantomSub report in
  dependency metadata, without treating nearby lookalike names as matches.

## 0.3.6 - 2026-09-29

### Security

- Block the nine SafeDep-reported DirtyBlanket npm package names in dependency
  metadata. These fake Express/React packages run a Linux worm at install time.
- Flag release-tag references to the two hijacked `actions-cool` GitHub Actions
  in workflow changes. The tags were still malicious when the actions were
  briefly re-enabled in September; full clean commit pins stay unflagged.
- Block standard GitLab incoming email tokens in pushed text, including
  project email addresses, with redacted findings. GitLab's secret-detection
  pattern uses the `glimt-` prefix and a 25-character body; custom-prefix and
  older formats require separate review.
- Block the four Aikido-reported Graphalgo package identities when they appear
  as Go module requirements or Terraform provider declarations. Keep the
  similarly named legitimate Docker provider clear.

## 0.3.5 - 2026-09-10

### Security

- Block all ten GitHub-reviewed Trinitite / Mini Shai-Hulud malicious releases
  of `@7nohe/openapi-react-query-codegen` in npm dependency metadata.
- Flag Trinitite payload markers and unsafe comment-triggered npm publish
  conditions in executable or workflow changes.
- Flag Aurora Linux/ESXi ransomware hash, R2 download, and VM force-kill
  command shapes in executable or configuration changes.
- Flag public September 2026 Linux kernel exploit-pack sources in executable or
  configuration changes while keeping ordinary incident documentation
  non-blocking.

### Privacy

- Preserve Push Guard's local-only, zero-telemetry posture. Findings remain
  redacted and no user data, file contents, or matched values are retained.

## 0.3.4 - 2026-08-16

### Security

- Keep inline workflow/IOC allowlist comments from suppressing real provider
  token shapes or generic secret assignments.
- Fail closed when pre-push input is malformed or Git ignore inspection fails.
- Preserve exact tree paths with NUL-delimited Git plumbing, including unusual
  filenames that contain whitespace or newlines.
- Apply existing refusal-bait detection to the repo-local agent instruction
  paths identified in current promptware research while continuing to exempt
  ordinary Markdown incident notes.
- Resolve hook installation through Git so configured `core.hooksPath` and
  linked-worktree layouts are honored.

### Release engineering

- Add a Python 3.11-3.14 CI matrix.
- Pin GitHub Actions to immutable upstream commit SHAs.
- Test, validate version/tag parity, and build distributions before passing a
  short-lived artifact to a separate PyPI Trusted Publishing job.

### Serialized delimiter follow-up

- Detect and fully redact provider keys after JSON Unicode or hexadecimal escapes
  for whitespace, quotes, equals signs and underscores. Escaped identifier letters
  and hyphens do not create boundaries. This does not decode entire key bodies.
