import test from "node:test";
import assert from "node:assert/strict";

import { scanCode, scanDockerfile } from "../rules/code.mjs";
import { kubernetesAllowances } from "../rules/kubernetes.mjs";

// The line of a code finding. What the rules look for is put together here, so that no line of this file is
// a finding itself.
const given = (name, value) => [name, value].join("=");
const dsnAt = (host) => ["postgresql", "//user", `password@${host}/db`].join(":");

test("a finding has the line it is on in the file, whatever comments stand above it", () => {
  const source = [
    '"""A docstring',
    "of three lines",
    '"""',
    "# a comment",
    `FIRST = "${dsnAt("a")}"`,
    "x = '''",
    "'''",
    "/* a block",
    `comment */ SECOND = "${dsnAt("b")}"  # and one behind it`,
    "/* one */ /* two",
    "*/",
    "",
    `db.connect(${given("password", "p")})`,
    `THIRD = "${dsnAt("c")}"`,
    `client = boto3.client("s3", ${given("aws_access_key_id", "k")})`,
    `session.${given("auth", "(user, secret)")}`,
  ].join("\n");
  const at = (rule) => scanCode(source, "a.py").filter((f) => f.ruleId === rule).map((f) => f.line);
  assert.deepEqual(at("auth.connection-string-password"), [5, 9, 14]);
  assert.deepEqual(at("auth.password-connect"), [13]);
  assert.deepEqual(at("auth.static-cloud-key"), [15]);
  assert.deepEqual(at("auth.basic"), [16]);
  const windows = scanCode(source.replaceAll("\n", "\r\n"), "a.py");
  assert.deepEqual(windows.map((f) => f.line), scanCode(source, "a.py").map((f) => f.line), "with CRLF too");
});

test("an allow marker holds for the line it is on, below a comment of several lines too", () => {
  const marker = ["identity-guard", "allow a fixture"].join(":");
  const source = ["/*", " * two", " */", `const a = "${dsnAt("a")}"; // ${marker}`, `const b = "${dsnAt("b")}";`].join("\n");
  const allowances = [];
  assert.deepEqual(scanCode(source, "a.js", allowances).map((f) => f.line), [5]);
  assert.deepEqual(allowances, [{ ruleId: "auth.connection-string-password", file: "a.js", line: 4, reason: "a fixture" }]);
  // The marker on line 2 is for what is on line 2.
  const other = ["/*", `*/ const c = 1; // ${marker}`, "/*", "*/", `const d = "${dsnAt("d")}";`].join("\n");
  assert.deepEqual(scanCode(other, "a.js").map((f) => f.line), [5]);
});

// The comment between the two is not counted in the distance.
test("a password beside a connection call is found with a long comment between them", () => {
  const source = `connect(\n  """${"a line of text\n".repeat(60)}"""\n  ${given("password", "p")})`;
  assert.deepEqual(scanCode(source, "a.py").map((f) => [f.ruleId, f.line]), [["auth.password-connect", 63]]);
});

// CRLF and LF: one answer for each, markers and their reasons included.
const ENDS = { LF: "\n", CRLF: "\r\n" };
const allow = (text) => ["identity-guard", `allow ${text}`].join(":");

test("code with CRLF line ends gives the findings and allowances of the same code with LF", () => {
  for (const [name, end] of Object.entries(ENDS)) {
    const source = [`a = "${dsnAt("a")}"`, `b = "${dsnAt("b")}"  # ${allow("a fixture")}`, `c = "${dsnAt("c")}"`, ""].join(end);
    const allowances = [];
    assert.deepEqual(scanCode(source, "a.py", allowances).map((f) => f.line), [1, 3], name);
    assert.deepEqual(allowances.map((a) => [a.line, a.reason]), [[2, "a fixture"]], name);
  }
});

test("what is near a match is as near with CRLF line ends as with LF", () => {
  // 76 lines of two characters and a line end between the two: with LF, just about as far as the rules look.
  const between = Array(76).fill("a,");
  for (const [name, end] of Object.entries(ENDS)) {
    const source = ["connect(", ...between, `${given("password", "p")})`].join(end);
    assert.deepEqual(scanCode(source, "a.py").map((f) => f.line), [78], name);
    assert.deepEqual(scanCode(["AssumeRole(", ...between, `${given("aws_access_key_id", "k")})`].join(end), "a.py"), [], name);
  }
});

test("a Dockerfile with CRLF line ends gives the findings and allowances of the same one with LF", () => {
  for (const [name, end] of Object.entries(ENDS)) {
    const source = [
      "FROM alpine",
      `ENV ${given("DB_PASSWORD", "x")}`,
      "ARG NPM_TOKEN",
      `ENV ${given("API_TOKEN", "x")} # ${allow("a fixture")}`,
      "ENV PORT=80",
      "",
    ].join(end);
    const allowances = [];
    assert.deepEqual(scanDockerfile(source, "Dockerfile", allowances).map((f) => [f.line, f.severity]), [[2, "critical"], [3, "high"]], name);
    assert.deepEqual(allowances.map((a) => [a.line, a.reason]), [[4, "a fixture"]], name);
  }
});

test("a manifest's allow marker reads the same with CRLF line ends, and still needs its reason", () => {
  for (const [name, end] of Object.entries(ENDS)) {
    const source = [`# ${allow("identity.secret-as-auth  an inbound HMAC")}`, `# ${allow("identity.unbound")}`, "env:"].join(end);
    const { allowed, refused } = kubernetesAllowances(source);
    assert.deepEqual([...allowed], [["identity.secret-as-auth", "an inbound HMAC"]], name);
    assert.deepEqual(refused.map((r) => r.ruleId), ["identity.unbound"], name);
  }
});
