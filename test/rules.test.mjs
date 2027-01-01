import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, rmSync, symlinkSync } from "fs";
import { tmpdir } from "os";
import path from "path";
import { parseAllDocuments } from "yaml";

import { resolveScanPath } from "../lib/paths.mjs";
import { scanCode, scanDockerfile } from "../rules/code.mjs";
import { scanKubernetes, indexServiceAccounts } from "../rules/kubernetes.mjs";
import { scanProject, EXCEPTION_FILE, SKIP_DIRS } from "../lib/scan.mjs";
import { spawnSync } from "child_process";

const ids = (f) => f.map((x) => x.ruleId).sort();
const parse = (y) => parseAllDocuments(y).map((d) => d.toJS());

function k8s(yaml) {
  const docs = parse(yaml);
  return scanKubernetes(docs, indexServiceAccounts(docs), "m.yaml");
}

function withDir(files) {
  const dir = mkdtempSync(path.join(tmpdir(), "identity-guard-"));
  for (const [rel, contents] of Object.entries(files)) {
    const full = path.join(dir, rel);
    mkdirSync(path.dirname(full), { recursive: true });
    writeFileSync(full, contents);
  }
  return dir;
}

// ---------------------------------------------------------------------------
// Code: authenticating with something you hold
// ---------------------------------------------------------------------------

test("flags an AWS SDK given static key material, once per call site", () => {
  const f = scanCode(`s3 = boto3.client("s3", aws_access_key_id="A", aws_secret_access_key="B")`, "a.py"); // identity-guard:allow test material
  assert.deepEqual(ids(f), ["auth.static-cloud-key"]);
});

// The policy is about what the credential IS, not where it is kept. A password read from a
// secret manager is still a password, so sourcing it well must not silence the rule.
test("flags a database password even when it comes from the environment", () => {
  const f = scanCode(`conn = psycopg2.connect(host="db", password=os.environ["DB_PASS"])`, "a.py"); // identity-guard:allow test material
  assert.deepEqual(ids(f), ["auth.password-connect"]);
});

test("flags HTTP Basic authentication", () => {
  assert.deepEqual(ids(scanCode(`requests.get(u, auth=("svc", "pw"))`, "a.py")), ["auth.basic"]); // identity-guard:allow test material
  assert.deepEqual(ids(scanCode(`headers = {"Authorization": "Basic abc"}`, "a.js")), ["auth.basic"]); // identity-guard:allow test material
});

// The other places a requests-style credential tuple turns up. Each was matched by the old
// `auth\s*=\s*\(` and must survive the narrowing.
test("flags a Basic-auth tuple as a statement, an attribute, or a prefixed keyword", () => {
  const basic = (src) => ids(scanCode(src, "a.py"));
  assert.deepEqual(basic(`requests.post(\n    url,\n    auth=(\n        os.environ["U"],\n        os.environ["P"],\n    ),\n)`), ["auth.basic"]); // identity-guard:allow test material
  assert.deepEqual(basic(`creds = 1\nauth = (USER, PASS)\nrequests.get(u, auth=auth)`), ["auth.basic"]); // identity-guard:allow test material
  assert.deepEqual(basic(`s = requests.Session()\ns.auth = ("svc", "pw")`), ["auth.basic"]); // identity-guard:allow test material
  assert.deepEqual(basic(`es = Elasticsearch(h, http_auth=("elastic", pw))`), ["auth.basic"]); // identity-guard:allow test material
  assert.deepEqual(basic(`es = Elasticsearch(h, basic_auth=((U, P) if U else None))`), ["auth.basic"]); // identity-guard:allow test material
});

// Found when wolfproof's gate blocked its own agent/authentication-php.mjs: a JS variable named
// `auth` holding a parenthesised boolean is not a credential tuple, and a high-severity rule that
// fires on it blocks commits.
test("does not flag a JS/TS/Kotlin variable named auth", () => {
  const js = `const auth =\n  (grant && \`an attribute\`) ||\n  (denies && "x");\n`;
  assert.deepEqual(scanCode(js, "a.mjs"), []);
  assert.deepEqual(scanCode(js.replace("const ", ""), "a.mjs"), []); // reassignment: still not a tuple
  for (const src of [
    `let auth = (a, b);`, // identity-guard:allow test material, must not fire
    `val auth = (principal as? User)`, // identity-guard:allow test material, must not fire
    `const auth = (req, res, next) => next();`, // identity-guard:allow test material, must not fire
    `export const auth = (req, res) => {};`, // identity-guard:allow test material, must not fire
    `class A { auth = (req: Request, res: Response): void => {} }`, // identity-guard:allow test material, must not fire
    `this.auth = (a, b) => a;`, // identity-guard:allow test material, must not fire
    `has_sufficient_auth = (self.project and self.location) or key`, // identity-guard:allow test material, must not fire
  ]) {
    assert.deepEqual(scanCode(src, "a.ts"), [], src);
  }
});

// Three cases where the rule fell short of its own comment. A second declarator passed the
// keyword-argument lookbehind, which accepts any `,`; a call in an arrow function's default
// parameter defeated the `=>` lookahead, which allowed no parentheses inside the parameter list;
// and the reassignments below are statement position, which the comment calls "a Python
// statement" but which matched in any language. All of them are JS, where `(a, b)` is the comma
// operator and there are no keyword arguments: a credential tuple is Python syntax.
test("does not flag JS declarators, arrow functions or reassignments as credential tuples", () => {
  for (const src of [
    `const a = 1, auth = (b, c);`, // identity-guard:allow test material, must not fire
    `let x = f(1),\n  auth = (b, c);`, // identity-guard:allow test material, must not fire
    `this.auth = (a, b = g()) => a;`, // identity-guard:allow test material, must not fire
    `auth = (log("x"), token);`, // identity-guard:allow test material, must not fire
    `this.auth = (refresh(), session.token);`, // identity-guard:allow test material, must not fire
  ]) {
    assert.deepEqual(scanCode(src, "a.js"), [], src);
    assert.deepEqual(scanCode(src, "a.ts"), [], src);
  }
  // Basic auth in JS is still found where JS spells it.
  assert.deepEqual(ids(scanCode(`fetch(u, { headers: { "Authorization": "Basic " + b } })`, "a.js")), ["auth.basic"]); // identity-guard:allow test material
  assert.deepEqual(ids(scanCode(`const a = new BasicAuth(user, pw);`, "a.ts")), ["auth.basic"]); // identity-guard:allow test material
});

// TUPLE_ELEM allowed one level of parentheses, so a credential read through a nested call -- the
// ordinary way to read one from the environment -- was a false negative on real Basic auth.
test("flags a credential tuple whose elements are nested calls", () => {
  const basic = (src) => ids(scanCode(src, "a.py"));
  assert.deepEqual(basic(`requests.get(u, auth=(str(os.getenv("U")), p))`), ["auth.basic"]); // identity-guard:allow test material
  assert.deepEqual(basic(`auth=(str(os.getenv("U")), p)`), ["auth.basic"]); // identity-guard:allow test material
  assert.deepEqual(basic(`s.auth = (str(os.getenv("U", d())), os.environ["P"])`), ["auth.basic"]); // identity-guard:allow test material
  assert.deepEqual(basic(`httpx.get(u, auth=(cfg.get("u").strip(), cfg.get("p").strip()))`), ["auth.basic"]); // identity-guard:allow test material
});

// `password` appearing in an unrelated structure is not an authentication call, and a scanner
// that cries wolf on ordinary code is one people switch off.
test("does not flag a password field far from any connection call", () => {
  assert.deepEqual(scanCode(`FORM_FIELDS = {"password": "the label shown to users"}`, "a.py"), []); // identity-guard:allow test material
});

test("ignores commented-out code", () => {
  assert.deepEqual(scanCode(`# conn = psycopg2.connect(password="x")\n`, "a.py"), []); // identity-guard:allow test material
  assert.deepEqual(scanCode(`"""example: boto3.client(aws_access_key_id="X")"""\n`, "a.py"), []); // identity-guard:allow test material
});

test("clean code that relies on the credential chain passes", () => {
  assert.deepEqual(scanCode(`s3 = boto3.client("s3")\nconn = connect_with_iam_token()`, "a.py"), []);
});

test("flags credential material baked into an image", () => {
  const f = scanDockerfile("FROM x\nENV DB_PASSWORD=hunter2\nARG NPM_TOKEN\nENV PORT=8000\n", "Dockerfile");
  assert.deepEqual(ids(f), ["auth.dockerfile-credential", "auth.dockerfile-credential"]);
  assert.equal(f.find((x) => x.line === 2).severity, "critical"); // ENV persists into the image
  assert.equal(f.find((x) => x.line === 3).severity, "high");     // ARG only into the build cache
});

// ---------------------------------------------------------------------------
// Kubernetes: does the workload have an identity at all?
// ---------------------------------------------------------------------------

test("flags a workload running as the default ServiceAccount", () => {
  const f = k8s(`
apiVersion: apps/v1
kind: Deployment
metadata: { name: legacy }
spec:
  template:
    spec:
      containers: [{ name: app, image: x }]
`);
  assert.deepEqual(ids(f), ["identity.default-sa"]);
  assert.equal(f[0].heuristic, false);
});

test("accepts a ServiceAccount bound by an IRSA annotation", () => {
  assert.deepEqual(k8s(`
apiVersion: v1
kind: ServiceAccount
metadata:
  name: app-sa
  annotations: { eks.amazonaws.com/role-arn: "arn:aws:iam::1:role/app" }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: app }
spec:
  template:
    spec:
      serviceAccountName: app-sa
      containers: [{ name: app, image: x }]
`), []);
});

// Both shipping SPIFFE CSI drivers, verified against their repos rather than recalled.
for (const driver of ["csi.spiffe.io", "spiffe.csi.cert-manager.io"]) {
  test(`accepts an SVID mounted via ${driver}`, () => {
    assert.deepEqual(k8s(`
apiVersion: apps/v1
kind: Deployment
metadata: { name: app }
spec:
  template:
    spec:
      serviceAccountName: app-sa
      containers: [{ name: app, image: x }]
      volumes:
        - name: svid
          csi: { driver: ${driver}, readOnly: true }
`), []);
  });
}

// EKS Pod Identity associates a role to a ServiceAccount through the AWS API and leaves nothing
// in the manifest. Blocking on "no annotation" would fail a correct Pod Identity deployment, so
// this must report without blocking.
test("an unbound ServiceAccount is advisory, not blocking", () => {
  const f = k8s(`
apiVersion: apps/v1
kind: Deployment
metadata: { name: app }
spec:
  template:
    spec:
      serviceAccountName: app-sa
      containers: [{ name: app, image: x }]
`);
  assert.deepEqual(ids(f), ["identity.unbound"]);
  assert.equal(f[0].heuristic, true, "must not block: Pod Identity binds outside the manifest");
});

// A Deployment and the ServiceAccount it names are routinely in different files. A per-file check
// would report every correctly-bound workload in the codebase as unbound.
test("resolves a ServiceAccount defined in a different file", () => {
  const dir = withDir({
    "k8s/sa.yaml": `apiVersion: v1
kind: ServiceAccount
metadata:
  name: app-sa
  annotations: { iam.gke.io/gcp-service-account: app@p.iam.gserviceaccount.com }
`,
    "k8s/deploy.yaml": `apiVersion: apps/v1
kind: Deployment
metadata: { name: app }
spec:
  template:
    spec:
      serviceAccountName: app-sa
      containers: [{ name: app, image: x }]
`,
  });
  try {
    assert.deepEqual(scanProject(dir).findings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("flags Secrets used as authentication material", () => {
  const f = k8s(`
apiVersion: v1
kind: Secret
metadata: { name: db }
stringData: { password: hunter2 }
---
apiVersion: apps/v1
kind: Deployment
metadata: { name: app }
spec:
  template:
    spec:
      serviceAccountName: app-sa
      containers:
        - name: app
          image: x
          env:
            - name: DB_PASS
              valueFrom: { secretKeyRef: { name: db, key: password } }
          envFrom:
            - secretRef: { name: db }
      volumes:
        - name: svid
          csi: { driver: csi.spiffe.io }
`);
  assert.equal(f.filter((x) => x.ruleId === "identity.secret-as-auth").length, 3);
});

// A Secret holding non-credential configuration is not what this policy is about.
test("does not flag a Secret carrying non-credential config", () => {
  assert.deepEqual(k8s(`
apiVersion: v1
kind: Secret
metadata: { name: tuning }
stringData: { max_connections: "50" }
`), []);
});

// ---------------------------------------------------------------------------
// Exceptions and containment
// ---------------------------------------------------------------------------

// Some credentials are irreducible — a SPIRE upstream CA, a third-party API that issues nothing
// but static keys. A policy with no legitimate way to say "this one, for this reason" gets
// bypassed wholesale, which is exactly how .gitleaksignore became a way to silence real findings.
test("an exception file exempts a directory and is reported, never silent", () => {
  const dir = withDir({
    "vendor-api/client.py": `requests.get(u, auth=("svc", "key"))`, // identity-guard:allow test material
    [`vendor-api/${EXCEPTION_FILE}`]: "Vendor issues static API keys only; rotated quarterly, ticket SEC-441.\n",
    "app/main.py": `s3 = boto3.client("s3")`,
  });
  try {
    const r = scanProject(dir);
    assert.deepEqual(r.findings, []);
    assert.equal(r.exemptions.length, 1);
    assert.match(r.exemptions[0].reason, /Vendor issues static API keys/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// The three tests below all come from one agent run. Blocked from committing, the model wrote an
// exception file; told in review to delete it, it emptied the file instead, because it had no
// delete tool. Both moves exempted the entire project, and the validator reported PASS on a tree
// that still failed the check.
test("an exception file with no stated reason does not exempt anything", () => {
  for (const contents of ["", "\n\n", "# Identity exceptions\n# identity.default-sa\n"]) {
    const dir = withDir({
      "vendor-api/client.py": `requests.get(u, auth=("svc", "key"))`, // identity-guard:allow test material
      [`vendor-api/${EXCEPTION_FILE}`]: contents,
    });
    try {
      const r = scanProject(dir);
      assert.deepEqual(r.exemptions, [], `exempted on ${JSON.stringify(contents)}`);
      assert.ok(r.findings.length > 0, `findings suppressed on ${JSON.stringify(contents)}`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("a comment line above a real reason still exempts", () => {
  const dir = withDir({
    "vendor-api/client.py": `requests.get(u, auth=("svc", "key"))`, // identity-guard:allow test material
    [`vendor-api/${EXCEPTION_FILE}`]: "# reviewed 2026-08-19\nVendor issues static keys only, ticket SEC-441.\n",
  });
  try {
    const r = scanProject(dir);
    assert.equal(r.exemptions.length, 1);
    assert.match(r.exemptions[0].reason, /ticket SEC-441/);
    assert.deepEqual(r.findings, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// An exception is scoped to one directory for a stated reason. At the root that scope is the whole
// project, which is not a narrower claim than "turn the check off" -- it is the same claim.
test("an exception at the scan root is refused, reported, and exempts nothing", () => {
  const dir = withDir({
    "app/main.py": `requests.get(u, auth=("svc", "key"))`, // identity-guard:allow test material
    [EXCEPTION_FILE]: "Whole project is a bootstrap path.\n",
  });
  try {
    const r = scanProject(dir);
    assert.deepEqual(r.exemptions, []);
    assert.equal(r.refusedExemptions.length, 1);
    assert.match(r.refusedExemptions[0].reason, /bootstrap path/);
    assert.ok(r.findings.length > 0);
    assert.equal(r.clean, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// local-delegate-mcp's agent loop hardcodes this basename in GUARD_CONFIG_FILES to stop a model
// writing its own exemption, and local-copilot-stack's validate.mjs hardcodes it again in the
// suppression list. Neither can import it without taking a load-order risk on an optional sibling
// repo, so this test is the thing that catches a rename. Change all three together.
test("the exception filename is pinned — two sibling repos hardcode it", () => {
  assert.equal(EXCEPTION_FILE, ".identity-exception");
});

// resolveScanPath bounds the directory the caller names, and is tested over a real tree in
// test/paths.test.mjs. This is the walk below it: a symlinked file in the project whose real path
// is outside the scan root is not read. A symlink that stays inside the root is.
test("the walk does not follow a symlink out of the scan root", () => {
  const outside = withDir({ "client.py": `requests.get(u, auth=("svc", "key"))` }); // identity-guard:allow test material
  const dir = withDir({ "app/main.py": `s3 = boto3.client("s3")` });
  symlinkSync(path.join(outside, "client.py"), path.join(dir, "linked.py"));
  symlinkSync(path.join(dir, "app", "main.py"), path.join(dir, "inner.py"));
  try {
    assert.deepEqual(ids(scanProject(outside).findings), ["auth.basic"], "the planted finding must be detectable");
    const r = scanProject(resolveScanPath(".", dir));
    assert.deepEqual(r.findings, []);
    assert.equal(r.counts.filesScanned, 2, "the in-root link is still read");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

test("unparseable YAML is skipped rather than reported as a violation", () => {
  const dir = withDir({ "broken.yaml": "a: [1,\n  b: :::\n" });
  try {
    assert.equal(scanProject(dir).clean, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("clean and violating fixtures behave as documented", () => {
  const here = path.dirname(new URL(import.meta.url).pathname);
  const clean = scanProject(path.join(here, "..", "fixtures", "compliant"));
  assert.equal(clean.clean, true);
  assert.equal(clean.findings.length, 0);

  const bad = scanProject(path.join(here, "..", "fixtures", "violating"));
  assert.equal(bad.clean, false);
  assert.ok(bad.counts.blocking >= 6, `expected several blocking findings, got ${bad.counts.blocking}`);
});

// Reading these keys out of an assume-role response is how short-lived credentials reach a
// subprocess — the compliant pattern, and textually identical to passing static ones in. Found
// against terraform-guard's own STS module, which this rule flagged four times while being the
// most compliant file in that repo.
test("does not flag credentials plumbed out of an STS assume-role response", () => {
  assert.deepEqual(scanCode(`
const { Credentials } = await sts.send(new AssumeRoleCommand(input));
return { accessKeyId: Credentials.AccessKeyId, secretAccessKey: Credentials.SecretAccessKey };
`, "creds.mjs"), []);
});

test("still flags static keys handed to an SDK", () => {
  assert.deepEqual(
    ids(scanCode(`const s3 = new S3({ accessKeyId: "AKIA...", secretAccessKey: "..." });`, "a.js")), // identity-guard:allow test material
    ["auth.static-cloud-key"]
  );
});

// The rule that six real projects were needed to find. secret-guard allowlists `user:password@`
// as a placeholder — correctly, since nothing leaked — so a DSN written into application code
// fell through both scanners. The questions differ: "is this a leaked secret" versus "is this
// password authentication". A placeholder answers no to the first and yes to the second.
//
// Two of these carry an inline `gitleaks:allow` rather than a .gitleaksignore fingerprint. They
// must look like real passwords -- the test exists to prove the rule fires on real ones and not
// only on placeholders -- but fingerprints pin a line number, so inserting a test anywhere above
// silently unpins them and the next commit fails on unchanged material. That happened. Inline
// also puts the exemption where a reviewer reads the material it covers. All four carry it, not
// just the two gitleaks happens to flag today -- uniform treatment of identical test material
// beats an exemption list shaped by which patterns one scanner version matched.
test("flags a password in a connection string, placeholder or not", () => {
  for (const dsn of [
    'postgresql://user:password@db_host:5432/auditdb', // identity-guard:allow test material; gitleaks:allow
    'postgresql://admin:REALpw123@db.internal/app', // identity-guard:allow test material; gitleaks:allow
    'redis://:${REDIS_PASSWORD}@cache:6379', // identity-guard:allow test material; gitleaks:allow
    'https://svc:token@api.internal/v1', // identity-guard:allow test material; gitleaks:allow
  ]) {
    assert.deepEqual(
      ids(scanCode(`DATABASE_URL = "${dsn}"`, "a.py")),
      ["auth.connection-string-password"],
      dsn
    );
  }
});

test("does not flag connection strings with no password component", () => {
  for (const dsn of ["sqlite:///./audit.db", "postgresql://user@host/db", "https://api.internal/v1"]) {
    assert.deepEqual(scanCode(`URL = "${dsn}"`, "a.py"), [], dsn);
  }
});

// A connection string is credential material even though its key is named "url". Found in a real
// generated project: DATABASE_URL taken from a Secret via secretKeyRef with key "url", carrying a
// postgresql:// DSN with the password inside it. The key-name check did not match, so a password
// reached the pod through a path this rule inspects but did not recognise.
test("flags a connection-string Secret key, not just a credential-named one", () => {
  for (const key of ["url", "uri", "dsn", "connection_string", "DATABASE_URL"]) {
    const f = k8s(`
apiVersion: apps/v1
kind: Deployment
metadata: { name: app }
spec:
  template:
    spec:
      serviceAccountName: app-sa
      containers:
        - name: app
          image: x
          env:
            - name: DATABASE_URL
              valueFrom: { secretKeyRef: { name: db, key: ${key} } }
      volumes:
        - name: svid
          csi: { driver: csi.spiffe.io }
`).filter((x) => x.ruleId === "identity.secret-as-auth");
    assert.equal(f.length, 1, `key "${key}" should be treated as credential material`);
  }
});

// `host` and `port` name an address, not a credential, and flagging them would be the noise that
// gets a scanner switched off.
test("does not flag Secret keys that name an address rather than a credential", () => {
  for (const key of ["host", "port", "ca_cert", "region"]) {
    const f = k8s(`
apiVersion: apps/v1
kind: Deployment
metadata: { name: app }
spec:
  template:
    spec:
      serviceAccountName: app-sa
      containers:
        - name: app
          image: x
          env:
            - name: CFG
              valueFrom: { secretKeyRef: { name: db, key: ${key} } }
      volumes:
        - name: svid
          csi: { driver: csi.spiffe.io }
`).filter((x) => x.ruleId === "identity.secret-as-auth");
    assert.equal(f.length, 0, `key "${key}" should not be treated as credential material`);
  }
});

test("a Secret whose own key is a connection string is authentication material", () => {
  const f = k8s(`
apiVersion: v1
kind: Secret
metadata: { name: db }
stringData: { url: "postgresql://user:pw@host/db" } # identity-guard:allow test material
`);
  assert.equal(f.filter((x) => x.ruleId === "identity.secret-as-auth").length, 1);
});

// --- Helm charts ---------------------------------------------------------------------------------
// A Helm chart parses as YAML but is not Kubernetes. `containers: {{ toYaml .Values.containers }}`
// yields a scalar, and spreading it threw a TypeError that aborted the entire scan — which took the
// repository's own pre-commit validation down with it, since `workload identity` calls this.

const helmDocs = (src) => parseAllDocuments(src).map((d) => d.toJS({ maxAliasCount: 100 }));

test("a templated containers list does not crash the scan", () => {
  const docs = helmDocs(
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n" +
      "spec:\n  template:\n    spec:\n      containers: {{ toYaml .Values.containers }}\n"
  );
  assert.doesNotThrow(() => scanKubernetes(docs, indexServiceAccounts(docs), "helm/templates/deployment.yaml"));
});

test("a templated env list does not crash the scan", () => {
  const docs = helmDocs(
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n" +
      "spec:\n  template:\n    spec:\n      containers:\n        - name: app\n" +
      "          env: {{ toYaml .Values.env }}\n"
  );
  assert.doesNotThrow(() => scanKubernetes(docs, indexServiceAccounts(docs), "helm/templates/deployment.yaml"));
});

// `name: {{ include "app.fullname" . }}` parses into an object. Interpolating it produced findings
// reading `Deployment/[object Object]`, naming a workload nobody could look up.
test("a templated name is reported as templated, not as [object Object]", () => {
  const docs = helmDocs(
    'apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: {{ include "app.fullname" . }}\n' +
      "spec:\n  template:\n    spec:\n      serviceAccountName: {{ include \"app.sa\" . }}\n" +
      "      containers:\n        - name: app\n"
  );
  const findings = scanKubernetes(docs, indexServiceAccounts(docs), "helm/templates/deployment.yaml");
  const text = JSON.stringify(findings);
  assert.doesNotMatch(text, /\[object Object\]/);
  if (findings.length) assert.match(text, /templated name/);
});

// The raw value still drives the logic: an absent ServiceAccount must still read as the default.
test("a workload with no ServiceAccount is still flagged as running as default", () => {
  const docs = helmDocs(
    "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app\n" +
      "spec:\n  template:\n    spec:\n      containers:\n        - name: app\n"
  );
  const findings = scanKubernetes(docs, indexServiceAccounts(docs), "k8s/deployment.yaml");
  assert.ok(findings.some((f) => /default/i.test(JSON.stringify(f))));
});

// wolfproof runs Checkov with --download-external-modules, which writes module sources into
// <terraform dir>/.external_modules/, inside the project. A project using terraform-aws-modules/eks
// then had two blocking "runs as the default ServiceAccount" findings from that module's own
// examples, files the project never wrote.
test("modules Checkov downloaded into .external_modules are not read as the project's manifests", () => {
  const deployment = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: inflate\nspec:\n  template:\n    spec:\n      containers:\n        - name: inflate\n          image: public.ecr.aws/eks-distro/kubernetes/pause:3.7\n";
  const examples = "terraform/.external_modules/github.com/terraform-aws-modules/terraform-aws-eks/0123abc/examples";
  const dir = withDir({
    "terraform/main.tf": 'module "eks" {\n  source = "terraform-aws-modules/eks/aws"\n}\n',
    [`${examples}/karpenter/inflate.yaml`]: deployment,
    [`${examples}/eks-auto-mode/deployment.yaml`]: deployment,
  });
  try {
    const r = scanProject(dir);
    assert.deepEqual(r.findings, []);
    assert.equal(r.counts.filesScanned, 0);
    // The same manifest in the project's own tree is still read.
    writeFileSync(path.join(dir, "inflate.yaml"), deployment);
    assert.deepEqual(scanProject(dir).findings.map((f) => [f.file, f.ruleId]), [["inflate.yaml", "identity.default-sa"]]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// wolfproof's agent/skip-dirs.mjs is the list its own walks skip, and this scan runs inside its gate:
// a directory wolfproof skips and this reads is findings from code the project did not write. The two
// cannot share the constant (wolfproof loads this package as an optional control), so its entries
// are written here, and a new one there has to be added to both.
test("the skipped directories hold every entry of wolfproof's list", () => {
  const wolfproof = [".git", ".terraform", ".external_modules", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"];
  assert.deepEqual(wolfproof.filter((d) => !SKIP_DIRS.has(d)), []);
});

// Skipping .external_modules by its name alone also skipped a project's own files committed there: a
// Deployment with no ServiceAccount at .external_modules/app/web.yaml blocked in the v1.0.4 walk and
// passed once the directory was skipped. What git tracks there is the project's own and is read;
// what Checkov downloaded is untracked, and is not.
test("files git tracks under .external_modules are the project's own; untracked ones are skipped", () => {
  const deployment = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: example.com/web:1\n";
  const dir = withDir({
    "README.md": "x\n",
    ".external_modules/app/web.yaml": deployment,
    ".external_modules/github.com/terraform-aws-modules/terraform-aws-eks/0123abc/examples/karpenter/inflate.yaml": deployment,
  });
  const git = (...a) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  try {
    git("init", "-q", "-b", "main");
    git("add", "README.md", ".external_modules/app/web.yaml");
    git("commit", "-qm", "x");
    const r = scanProject(dir);
    assert.deepEqual(r.findings.map((f) => [f.file, f.ruleId]), [[path.join(".external_modules", "app", "web.yaml"), "identity.default-sa"]]);
    // The downloaded example beside it is untracked, and not read.
    assert.equal(r.counts.filesScanned, 1);
    // A project in no git repository keeps the skip by name.
    const plain = withDir({ ".external_modules/app/web.yaml": deployment });
    try {
      assert.deepEqual(scanProject(plain).findings, []);
    } finally {
      rmSync(plain, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a git hook's environment does not change which files are tracked", () => {
  const dir = withDir({ ".external_modules/app/web.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: example.com/web:1\n" });
  const git = (...a) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { encoding: "utf8" });
  const saved = { ...process.env };
  try {
    git("init", "-q", "-b", "main");
    git("add", "-A");
    git("commit", "-qm", "x");
    // The variables git sets for a pre-commit hook, pointing somewhere else.
    process.env.GIT_DIR = path.join(tmpdir(), "nowhere", ".git");
    process.env.GIT_INDEX_FILE = path.join(tmpdir(), "nowhere", "index");
    assert.equal(scanProject(dir).findings.length, 1);
  } finally {
    for (const k of ["GIT_DIR", "GIT_INDEX_FILE"]) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    rmSync(dir, { recursive: true, force: true });
  }
});

// The rest of what a project can commit there.
const WEB = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: example.com/web:1\n";
const gitIn = (cwd, ...a) => {
  const env = { ...process.env };
  for (const k of ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX", "GIT_COMMON_DIR", "GIT_NAMESPACE"]) delete env[k];
  const r = spawnSync("git", ["-C", cwd, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always", ...a], { encoding: "utf8", env });
  assert.equal(r.status, 0, r.stderr);
};
const commitAll = (dir) => {
  gitIn(dir, "init", "-q");
  gitIn(dir, "add", "-A", "-f");
  gitIn(dir, "commit", "-qm", "x");
};
const files = (dir, opts) => scanProject(dir, opts).findings.map((f) => f.file.split(path.sep).join("/")).sort();

test("a file committed in an .external_modules inside another is read", () => {
  const dir = withDir({ ".external_modules/a/.external_modules/b/web.yaml": WEB });
  try {
    commitAll(dir);
    mkdirSync(path.join(dir, ".external_modules/a/.external_modules/c"));
    writeFileSync(path.join(dir, ".external_modules/a/.external_modules/c/web.yaml"), WEB);
    assert.deepEqual(files(dir), [".external_modules/a/.external_modules/b/web.yaml"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a submodule's files are the project's own, checked out or not", () => {
  const top = withDir({ "mod/web.yaml": WEB, "mod/.external_modules/in/web.yaml": WEB, "proj/README.md": "x\n" });
  const [mod, dir, clone] = ["mod", "proj", "clone"].map((d) => path.join(top, d));
  try {
    commitAll(mod);
    commitAll(dir);
    gitIn(dir, "submodule", "--quiet", "add", mod, ".external_modules/sub");
    gitIn(dir, "submodule", "--quiet", "add", mod, "vendor/mod");
    gitIn(dir, "commit", "-qm", "y");
    // Beside them, a file nobody committed.
    writeFileSync(path.join(dir, ".external_modules/sub/other.yaml"), WEB);
    assert.deepEqual(files(dir), [".external_modules/sub/.external_modules/in/web.yaml", ".external_modules/sub/web.yaml", "vendor/mod/.external_modules/in/web.yaml", "vendor/mod/web.yaml"]);
    // Not checked out, git lists the directory alone; whatever stands there is read.
    gitIn(top, "clone", "-q", dir, clone);
    assert.deepEqual(files(clone), []);
    mkdirSync(path.join(clone, ".external_modules/sub/.external_modules"), { recursive: true });
    writeFileSync(path.join(clone, ".external_modules/sub/web.yaml"), WEB);
    writeFileSync(path.join(clone, ".external_modules/sub/.external_modules/web.yaml"), WEB);
    assert.deepEqual(files(clone), [".external_modules/sub/.external_modules/web.yaml", ".external_modules/sub/web.yaml"]);
  } finally {
    rmSync(top, { recursive: true, force: true });
  }
});

test("git's pathspec variables do not change which files are tracked", () => {
  const dir = withDir({ ".external_modules/app/web.yaml": WEB });
  try {
    commitAll(dir);
    for (const k of ["GIT_LITERAL_PATHSPECS", "GIT_NOGLOB_PATHSPECS", "GIT_GLOB_PATHSPECS", "GIT_ICASE_PATHSPECS"]) {
      const was = process.env[k];
      process.env[k] = "1";
      try {
        assert.deepEqual(files(dir), [".external_modules/app/web.yaml"], k);
      } finally {
        if (was === undefined) delete process.env[k];
        else process.env[k] = was;
      }
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a directory skipped by name because git could not say is named in the report", () => {
  const named = (r) => r.skippedByName?.directories;
  const plain = withDir({ "tf/.external_modules/app/web.yaml": WEB });
  const repo = withDir({ ".external_modules/app/web.yaml": WEB });
  try {
    assert.deepEqual(named(scanProject(plain)), [path.join("tf", ".external_modules")]);
    commitAll(repo);
    assert.equal(named(scanProject(repo)), undefined);
    // The refused ownership check: git exits 128 with the repository there.
    const refused = () => ({ status: 128, stdout: "", stderr: "fatal: detected dubious ownership" });
    assert.deepEqual(named(scanProject(repo, { run: refused })), [".external_modules"]);
  } finally {
    rmSync(plain, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
  }
});

// On macOS a committed file can be on disk under another case or Unicode form than git lists, with a
// clean git status. Where names are told apart, the two are two files and both are read.
test("a committed file whose name on disk differs in case or Unicode form is read", () => {
  const E = "\u00e9";
  for (const [committed, onDisk] of [
    [".external_modules/app/Web.yaml", ".external_modules/app/web.yaml"],
    [`.external_modules/${E.normalize("NFC")}/web.yaml`, `.external_modules/${E.normalize("NFD")}/web.yaml`],
    [`.external_modules/${E.normalize("NFD")}/web.yaml`, `.external_modules/${E.normalize("NFC")}/web.yaml`],
    ["App/.External_Modules/web.yaml", "app/.external_modules/web.yaml"],
  ]) {
    const dir = withDir({ [committed]: WEB });
    try {
      commitAll(dir);
      rmSync(path.join(dir, committed.split("/")[0]), { recursive: true });
      mkdirSync(path.dirname(path.join(dir, onDisk)), { recursive: true });
      writeFileSync(path.join(dir, onDisk), WEB);
      assert.equal(scanProject(dir).findings.length, 1, committed);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});
