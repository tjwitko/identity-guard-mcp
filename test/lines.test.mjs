import test from "node:test";
import assert from "node:assert/strict";

import { scanCode } from "../rules/code.mjs";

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
