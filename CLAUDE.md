# CLAUDE.md

An MCP server exposing `check_auth_posture`: enforces that workloads authenticate with an issued
identity (SPIFFE SVID, IRSA, EKS Pod Identity, GKE/Azure Workload Identity) rather than with
credentials they hold. Fourth server in the same family as `dep-audit-mcp`, `terraform-guard-mcp`
and `secret-guard-mcp`.

## Architecture

Calling model → `check_auth_posture` → `lib/scan.mjs` walks the tree → `rules/code.mjs` (text
patterns), `rules/kubernetes.mjs` (parsed YAML) → findings split into blocking and advisory.
No external binary; `yaml` is the only non-MCP dependency.

## Key files

- `lib/scan.mjs` — the walker, the two-pass manifest handling, `.identity-exception`
- `rules/kubernetes.mjs` — the positive half; the interesting logic
- `rules/code.mjs` — the anti-pattern half
- `rules/comments.mjs` — what is a comment, by the file's own language
- `rules/taxonomy.mjs` — categories, and the verified annotation/CSI-driver lists
- `test/rules.test.mjs` — 114 tests, with `test/kubernetes.test.mjs`, `test/paths.test.mjs`,
  `test/lines.test.mjs`, `test/comments.test.mjs` and `test/exceptions.test.mjs`

## Things to know

- **The positive half is the hard half, and it is why this is not part of secret-guard.**
  secret-guard matches values; this asserts the presence of wiring. A file with no credentials in
  it can still fail, and no amount of pattern matching finds that.
- **`identity.unbound` must never block.** EKS Pod Identity binds a role to a ServiceAccount
  through the AWS API, leaving nothing in the manifest — so "no annotation here" is genuinely not
  proof of misconfiguration, and blocking on it would fail correct deployments. It is the only
  `heuristic: true` rule, the same treatment secret-guard gives entropy hits. There is a test
  asserting the flag; don't "tighten" it.
- **ServiceAccounts are indexed across the whole scan before workloads are evaluated.** A
  Deployment and the ServiceAccount it names are routinely in different files; a per-file check
  reported every correctly-bound workload as unbound. Found by writing the cross-file test.
- **Manifests are parsed with a real YAML parser, not regex.** Multi-document, deeply nested,
  whitespace-significant — a verdict derived from line matching would be wrong often enough to be
  worse than nothing. Same reasoning that keeps terraform-guard on `terraform show -json`.
- **A password in a connection string is flagged even when it is obviously a placeholder**, and
  that is the sharpest illustration of how this server differs from secret-guard. secret-guard
  asks "is this a leaked secret?" and correctly allowlists `user:password@` — nothing leaked.
  This asks "is this password authentication?" and the answer is yes regardless of whether the
  value is real, interpolated or a stand-in. Found by running the scanner over six real generated
  projects: one had `postgresql://user:password@db_host:5432/auditdb` as a default in application
  code and it fell through BOTH scanners.
- **`password=` is flagged even when the value comes from an environment variable or a secret
  manager.** That is the policy, not an oversight: sourcing a password well changes where it is
  stored, not what it is. Expect to explain this; it is the rule people push back on.
- **`ARG NPM_TOKEN` with no default was missed by the first Dockerfile regex** — nothing follows
  the name to match on, and that is the *usual* way to pass a build secret via `--build-arg`.
  Also `ENV A=1 B=2` declares two variables in one instruction. Both are why the Dockerfile scan
  is line-based rather than one pattern.
- **A line is counted in the file, not in the text the rules search.** `strip()` takes comments out and gives
  `indexInSource()` with the result. The line decides both what is reported and which `identity-guard:allow`
  applies. Don't leave line breaks in place of a comment instead: the "nearby" conditions measure a distance
  in characters, and a docstring between `connect(` and `password=` would push them apart. For the same reason
  `near()` leaves out strings in three quotes, all but the one a match is in.
- **Where `rules/comments.mjs` cannot tell, the text is searched.** Cutting too much hides code and nothing says
  so; cutting too little gives a finding somebody can see. Checked 2027-01-01 against the languages' own parsers
  on installed packages and standard libraries: 1,845 Python files (tokenize and ast), 6,521 JavaScript (acorn),
  1,455 Ruby (Prism) and 3,549 Go (go/scanner), and nothing was cut that they do not call a comment or a
  docstring. Do that again after a change there.
- **Two escape hatches, and the line-level one is the important one.** `identity-guard:allow
  <reason>` on the line handles the self-referential cases — a rule file necessarily contains the
  patterns it detects, a test necessarily contains the thing under test. Excusing whole
  directories for that would also hide genuine violations sitting next to them; this repo needed
  the line form to pass its own gate. Both are reported on every run.
- **`.identity-exception` shipped with the rules, not after.** A control with no legitimate escape
  hatch gets bypassed wholesale — the `.gitleaksignore` lesson. Exemptions are reported on every
  run so an opt-out is never silent.
- **Reported is not the same as blocking, and an agent run proved the gap.** Blocked from
  committing, a model wrote an `.identity-exception`; told in review to delete it, it emptied the
  file, because it had no delete tool. Both moves exempted the whole project and `scanProject`
  returned `clean: true` — the exemption was visible in the report and invisible in the field
  anything downstream reads. Two consequences now baked in, and neither should be relaxed:
  `exceptionFor()` takes the first non-empty, **non-comment** line as the reason, so a blank or
  comment-only file exempts nothing; and an exception at the **scan root** is refused outright and
  recorded in `refusedExemptions`, because at the root the scope of "this one directory, for this
  reason" is the entire project. A repo that genuinely is one bootstrap path must place the file
  per-directory. That is the intended cost.
- **A line with one of four placeholders left in it is not a reason**, and the first line decides: a filled in
  one below it does not help. Only those four, because people do write `<script>` or `List<String>` in a
  reason. wolfproof reads the same file, so the rule has to be the same there: `test/exception-lines.json`
  is the table for both, and a change to the rule is a change to that file first. Every refused file is
  in `refusedExemptions` with a `why` that says what is missing and no more: it must not read as
  instructions for getting a directory skipped.
- **The exception filename is hardcoded in two sibling repos**, so a rename here silently reopens
  the hole. `local-delegate-mcp`'s `GUARD_CONFIG_FILES` stops a model writing its own exemption,
  and `local-copilot-stack`'s `validate.mjs` names it in the staged-suppression list. Neither can
  import `EXCEPTION_FILE` without taking a load-order risk on an optional sibling, so
  `test/rules.test.mjs` pins the literal value instead. Change all three together.
- **Test DSNs carry inline `gitleaks:allow`, and `.gitleaksignore` is deliberately gone.**
  Fingerprints pin a line number, so adding a test above them unpinned unchanged material and
  failed an unrelated commit twice. The exemption belongs next to the material it covers. All four
  DSNs carry it, not just the two gitleaks flags today — an exemption list shaped by which
  patterns one scanner version matched is worse than uniform treatment of identical material.
- **The Terraform half lives in terraform-guard**, where the plan engine already is:
  `aws.iam.access-key-created` and `aws.iam.user-as-service-identity`. Those two are a different
  shape from every other rule there — they refuse a resource *type* rather than checking
  attributes, because a resource whose purpose is minting a permanent credential has no secure
  configuration.
- **Not covered:** whether the code actually *uses* the identity it was handed. A pod can mount an
  SVID and still log in with a password. That is a reviewer or integration-test question.

## How changes land

Changes to this repository go through a pull request, not a push to `main`.

- Work on a branch, push it, and open a pull request.
- Wait for the four required checks (`agent-gate` and the three `tests` jobs) before merging.
- Do not merge your own pull request unless the user says to; they merge.

One exception: the wolfproof release moves this repository's wolfproof pin with its own script,
which commits `.github/workflows/gate.yml` and pushes straight to `main`. Leave that as it is.
