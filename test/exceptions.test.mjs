import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync, rmSync } from "fs";
import { tmpdir } from "os";
import path from "path";

import { scanProject, EXCEPTION_FILE } from "../lib/scan.mjs";

// What the text of an exception file gives, line by line. Another reader of the same file can be held to
// the same table, so a case belongs there and not in this file.
const { cases } = JSON.parse(readFileSync(new URL("./exception-lines.json", import.meta.url), "utf8"));

const TEMPLATE = "<name and version>, copied from <where>. Read by <who> on <YYYY-MM-DD>.";

// A project with one finding in each directory named, and the exception files given.
function scanWith(markers, dirs = ["vendor"]) {
  const root = mkdtempSync(path.join(tmpdir(), "idg-exception-"));
  try {
    for (const dir of dirs) {
      mkdirSync(path.join(root, dir), { recursive: true });
      writeFileSync(path.join(root, dir, "client.py"), `requests.get(u, auth=("svc", "key"))\n`); // identity-guard:allow test material
    }
    for (const [dir, text] of Object.entries(markers)) writeFileSync(path.join(root, dir, EXCEPTION_FILE), text);
    return scanProject(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const files = (report) => report.findings.map((f) => f.file).sort();

for (const { name, text, reason, line, placeholders = [] } of cases) {
  test(`exception file: ${name}`, () => {
    const report = scanWith({ vendor: text });
    if (reason !== null) {
      assert.deepEqual(report.exemptions, [{ path: "vendor", reason }]);
      assert.deepEqual(report.refusedExemptions, []);
      assert.deepEqual(files(report), []);
      return;
    }
    assert.deepEqual(report.exemptions, []);
    assert.deepEqual(files(report), ["vendor/client.py"]);
    assert.equal(report.refusedExemptions.length, 1);
    const [{ why, ...refused }] = report.refusedExemptions;
    assert.deepEqual(refused, { path: "vendor", reason: line ?? "" });
    if (line === undefined) assert.match(why, /has no line that gives a reason/);
    else assert.deepEqual(why.match(/<[^>]*>/g), placeholders, "every placeholder that is left, each once");
  });
}

test("an exception at the scan root says that as its reason, filled in or not, and is listed once", () => {
  for (const [text, reason] of [["A bootstrap path.\n", "A bootstrap path."], [`${TEMPLATE}\n`, TEMPLATE], ["# later\n", ""]]) {
    const report = scanWith({ ".": text });
    assert.deepEqual(files(report), ["vendor/client.py"]);
    assert.equal(report.refusedExemptions.length, 1);
    const [{ why, ...refused }] = report.refusedExemptions;
    assert.deepEqual(refused, { path: ".", reason });
    assert.match(why, /at the scan root/);
    assert.doesNotMatch(why, /not filled in|has no line/);
  }
});

test("a refused exception leaves the one in a directory below it, and those beside it, as they are", () => {
  const report = scanWith(
    { a: `${TEMPLATE}\n`, "a/b": "Issued by nothing.\n", c: "Static keys only.\n" },
    ["a", "a/b", "c"]
  );
  assert.deepEqual(files(report), ["a/client.py"]);
  assert.deepEqual(report.exemptions.map((e) => e.path).sort(), ["a/b", "c"]);
  assert.deepEqual(report.refusedExemptions.map((e) => e.path), ["a"]);
});
