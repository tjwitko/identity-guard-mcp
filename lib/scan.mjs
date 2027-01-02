import { readFileSync, readdirSync, existsSync, statSync } from "fs";
import { spawnSync } from "child_process";
import path from "path";
import { parseAllDocuments } from "yaml";

import { resolveScanPath } from "./paths.mjs";
import { scanCode, scanDockerfile } from "../rules/code.mjs";
import { scanKubernetes, indexServiceAccounts } from "../rules/kubernetes.mjs";

// Directories that hold other people's code, or a build's output. wolfproof's agent/skip-dirs.mjs
// keeps the same list for its own walks, and this one holds every entry of it (the test pins that):
// `.external_modules` is where Checkov writes the module sources it downloads with
// --download-external-modules, inside the project, so without it the examples shipped in a
// downloaded module were read as the project's own manifests.
export const SKIP_DIRS = new Set([
  "node_modules", ".git", ".terraform", ".external_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next",
]);

// Skipped directories whose files a project may commit itself: `.external_modules` is skipped for
// what Checkov downloads there, which is untracked. A file git tracks under it is the project's own,
// and is read: a Deployment committed at .external_modules/app/web.yaml passed once the directory was
// skipped by name alone. Outside a git repository, or when git cannot answer, the directory is
// skipped by name as before, and the report says so (`skippedByName`).
const TRACKED_IN_SKIPPED = new Set([".external_modules"]);

// A hook running the scan sets the first six for its own repository; the rest change how the patterns
// are read (with GIT_LITERAL_PATHSPECS=1 they match nothing, and a committed file is skipped).
const GIT_ENV = [
  "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX", "GIT_COMMON_DIR", "GIT_NAMESPACE",
  "GIT_LITERAL_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_ICASE_PATHSPECS",
];

/**
 * A path as it is compared. A file's name on disk can differ from the one git lists and be the same
 * file: macOS finds a name in another case or Unicode form (A.py committed and a.py on disk, an "é"
 * composed in git and decomposed on disk), and git status is clean. Two names that fold together on a
 * system that tells them apart are both read, which is the safe direction.
 */
const foldPath = (p) => p.normalize("NFD").toUpperCase().toLowerCase().normalize("NFC");

/**
 * What git tracks under a skipped directory in `root`: { files, dirs }, absolute and folded, `dirs` the ones
 * holding a tracked file; or null when git cannot say. A submodule is declared in the project's own
 * commit: its files are listed when it is checked out, and its directory alone, as an entry of
 * `files`, when it is not.
 */
export function trackedInSkipped(root, run = spawnSync) {
  const env = { ...process.env };
  for (const k of GIT_ENV) delete env[k];
  const specs = [...TRACKED_IN_SKIPPED].flatMap((d) => [`:(glob,icase)${d}/**`, `:(glob,icase)**/${d}/**`]);
  const r = run("git", ["-C", root, "ls-files", "--recurse-submodules", "-z", "--", ...specs], { encoding: "utf8", env, maxBuffer: 64 * 1024 * 1024 });
  if (r.error || r.status !== 0) return null;
  const files = new Set((r.stdout || "").split("\0").filter(Boolean).map((f) => foldPath(path.join(root, f))));
  const dirs = new Set();
  for (const f of files) for (let d = path.dirname(f); !dirs.has(d) && path.dirname(d) !== d; d = path.dirname(d)) dirs.add(d);
  return { files, dirs };
}

// Same shape as terraform-guard's .tfguard-fixture, and shipped at the same time as the rules
// rather than added later under pressure. Some credentials are irreducible — a SPIRE server's own
// upstream CA, a third-party API that issues nothing but static keys, a bootstrap path. A policy
// with no legitimate way to say "this one, for this reason" gets bypassed wholesale, which is how
// .gitleaksignore became a way to silence real findings.
export const EXCEPTION_FILE = ".identity-exception";

// A blank or comment-only file is not an exception. This used to end with
// `reason || "declared an exception (no reason given)"`, which turned a zero-byte file into a
// valid exemption -- and emptying the file is exactly what a model reaches for when it has been
// told to remove one and has no delete tool. A real run did both halves: it first wrote a file
// whose every line was a `#` comment (read as a reason, exempting everything), then emptied it to
// comply with a review (still exempting everything, while the validator reported PASS). An
// exception has to say in writing what it is for, or it does not exist.
//
// The same goes for a line that is still a template: one of these placeholders left in it says that nobody
// has written down that part yet. Only these four, in their brackets. Any other `<...>` is ordinary text
// ("fixture for <script> injection"). `test/exception-lines.json` holds what each line gives.
const PLACEHOLDER = /<\s*(?:name and version|where|who|yyyy-mm-dd)\s*>/gi;

/**
 * What the exception file in `dir` says: null when there is none that can be read, otherwise { reason }, the
 * first line that is neither blank nor a comment ("" when there is none). `why` is there when that line does
 * not count as a reason, and says what is missing.
 */
export function exceptionFor(dir) {
  const file = path.join(dir, EXCEPTION_FILE);
  if (!existsSync(file)) return null;
  let text;
  try {
    text = readFileSync(file, "utf8");
  } catch {
    return null;
  }
  const reason = text.split("\n").map((line) => line.trim()).find((line) => line && !line.startsWith("#")) ?? "";
  if (!reason) return { reason, why: `${EXCEPTION_FILE} has no line that gives a reason. ${NOT_SKIPPED}` };
  const left = [...new Set(reason.match(PLACEHOLDER))];
  if (left.length) return { reason, why: `${EXCEPTION_FILE} is not filled in: its line still has ${listed(left)}. ${NOT_SKIPPED}` };
  return { reason };
}

const NOT_SKIPPED = "Nothing was skipped because of it.";
const AT_ROOT = `${EXCEPTION_FILE} is at the scan root, where it would cover the whole project. An exception covers one directory below the root. ${NOT_SKIPPED}`;

const listed = (names) => (names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0]);

const CODE_EXT = new Set([".py", ".js", ".mjs", ".cjs", ".ts", ".go", ".rb", ".java"]);
const YAML_EXT = new Set([".yaml", ".yml"]);

// `root` is threaded through so the scan root can be told apart from everything below it. An
// exception at the root exempts the whole project, which is not what this mechanism is for: it
// exists to say "this one directory, for this reason". A real run wrote one at the root after a
// commit was blocked and every rule stopped running everywhere at once. Refused at the root and
// nowhere else, so the escape hatch stays available exactly where its blast radius matches its
// stated reason. Refusals are recorded rather than dropped -- someone who put a file there needs
// to learn it did nothing, not wonder why the findings came back.
function walk(dir, acc = { code: [], yaml: [], docker: [], exempt: [], refused: [], skippedByName: [] }, root = dir, tracked = null, whole = false, run = spawnSync) {
  const exception = exceptionFor(dir);
  const why = exception && dir === root ? AT_ROOT : exception?.why;
  if (why) {
    acc.refused.push({ dir, reason: exception.reason, why });
  } else if (exception) {
    acc.exempt.push({ dir, reason: exception.reason });
    return acc;
  }
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return acc;
  }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    // `tracked` is null outside such a directory. Inside one it is what git tracks there: only those
    // files are read, a directory holding none is not entered, and a nested `.external_modules` is
    // read the same way. `inside` is null again in a submodule that is not checked out, whose whole
    // directory is the project's own.
    let inside = tracked;
    if (TRACKED_IN_SKIPPED.has(e.name) && e.isDirectory() && inside === null && !whole) {
      if (acc.tracked === undefined) acc.tracked = trackedInSkipped(root, run);
      if (acc.tracked === null) {
        acc.skippedByName.push(full);
        continue;
      }
      inside = acc.tracked;
    } else if (SKIP_DIRS.has(e.name) && !TRACKED_IN_SKIPPED.has(e.name)) continue;
    let own = whole;
    if (inside !== null) {
      if (e.isDirectory() && inside.files.has(foldPath(full))) {
        inside = null;
        own = true;
      } else if (!(e.isDirectory() ? inside.dirs : inside.files).has(foldPath(full))) continue;
    }
    // A symlinked file is read through the link, so its real path is held to the same boundary
    // as the directory the caller named: one that leads out of the scan root is not part of this
    // project, and reading it would report findings from wherever it points. A link to a
    // directory is not walked, as before -- Dirent reports the link, not its target.
    if (e.isSymbolicLink() && !linkedFileInside(full, root)) continue;
    if (e.isDirectory()) {
      walk(full, acc, root, inside, own, run);
    } else if (e.name === "Dockerfile" || e.name.startsWith("Dockerfile.")) {
      acc.docker.push(full);
    } else if (YAML_EXT.has(path.extname(e.name))) {
      acc.yaml.push(full);
    } else if (CODE_EXT.has(path.extname(e.name))) {
      acc.code.push(full);
    }
  }
  return acc;
}

function linkedFileInside(link, root) {
  try {
    return statSync(resolveScanPath(link, root)).isFile();
  } catch {
    return false;
  }
}

function read(file) {
  try {
    return readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

export function scanProject(root, { run = spawnSync } = {}) {
  const found = walk(root, undefined, root, null, false, run);
  const rel = (f) => path.relative(root, f) || path.basename(f);
  const findings = [];

  // Two passes over the manifests: ServiceAccounts are indexed across the whole tree first,
  // because a Deployment and the ServiceAccount it names are routinely in different files and a
  // per-file check would report every correctly-bound workload as unbound.
  const parsed = [];
  const serviceAccounts = new Map();
  for (const file of found.yaml) {
    const text = read(file);
    if (text === null) continue;
    let docs;
    try {
      docs = parseAllDocuments(text).map((d) => d.toJS({ maxAliasCount: 100 }));
    } catch {
      continue; // not parseable as YAML — not this tool's problem to report
    }
    parsed.push({ file, docs, text });
    indexServiceAccounts(docs, serviceAccounts);
  }

  const allowances = [];
  const refusedAllowances = [];
  for (const { file, docs, text } of parsed) {
    // The raw text goes in alongside the parsed documents so a manifest can carry a rule-scoped
    // opt-out. Parsed YAML has no comments and no line numbers, so without the source there is no
    // way to say "this one, for this reason" -- and a policy with no such way gets bypassed
    // wholesale, which is the argument the exception file above is already built on.
    findings.push(
      ...scanKubernetes(docs, serviceAccounts, rel(file), text, { allowances, refused: refusedAllowances })
    );
  }

  for (const file of found.code) {
    const text = read(file);
    if (text !== null) findings.push(...scanCode(text, rel(file), allowances));
  }
  for (const file of found.docker) {
    const text = read(file);
    if (text !== null) findings.push(...scanDockerfile(text, rel(file), allowances));
  }

  const blocking = findings.filter((f) => !f.heuristic);
  const advisory = findings.filter((f) => f.heuristic);

  return {
    root,
    clean: blocking.length === 0,
    counts: {
      blocking: blocking.length,
      advisory: advisory.length,
      filesScanned: found.code.length + found.yaml.length + found.docker.length,
    },
    // Exemptions are reported, never silent. A directory that opted out is a fact the reader
    // needs; an exception nobody can see is indistinguishable from a check that did not run.
    exemptions: found.exempt.map((e) => ({ path: rel(e.dir), reason: e.reason })),
    // Reported for the same reason exemptions are, and for one more: a refusal is the only way
    // the author of an exception file finds out that it had no effect, and `why`: it is at the scan root,
    // gives no reason, or is not filled in. `reason` is its line, "" when it has none.
    // Not `rel()`: that helper falls back to basename for an empty relative path, which would
    // print the scan root's directory name and read like a subdirectory. This one is always root.
    refusedExemptions: found.refused.map((e) => ({ path: path.relative(root, e.dir) || ".", reason: e.reason, why: e.why })),
    // Directories whose files git could not be asked about, so nothing in them was read. Only named
    // when there are some.
    ...(found.skippedByName.length
      ? { skippedByName: { directories: found.skippedByName.map(rel), why: "git did not say which files here are the project's own, so these directories were skipped by name and nothing in them was checked" } }
      : {}),
    // Line-level opt-outs, reported for the same reason directory exemptions are: an allowance
    // nobody can see is indistinguishable from a rule that never fired.
    allowances,
    // A marker naming a rule but giving no reason. Reported rather than dropped, for the same
    // reason a refused exemption is: it is the only way its author learns it had no effect.
    refusedAllowances,
    findings: [...blocking, ...advisory],
  };
}

export const REMEDIATION_HEADER =
  "This project requires workload identity: services authenticate by proving who they are, not " +
  "by presenting something they hold. Passwords, static cloud keys and shared tokens are not " +
  "acceptable regardless of where they are stored — a password fetched from a secret manager is " +
  "still a password. Use an issued identity: a SPIFFE SVID via the Workload API, or a federated " +
  "cloud identity (IRSA, EKS Pod Identity, GKE or Azure Workload Identity).";
