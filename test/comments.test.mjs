import test from "node:test";
import assert from "node:assert/strict";

import { scanCode } from "../rules/code.mjs";
import { commentsOf } from "../rules/comments.mjs";

// What is a comment in each language, and what only looks like one. What the rules look for is put together
// here, so that no line of this file is a finding itself.
const given = (name, value) => [name, value].join("=");
const DSN = ["postgres", "//u", "p@db/x"].join(":");
const KEY = given("aws_secret_access_key", "k");
const PASSWORD = given("password", "p");
const T = '"""';
const B = "`";

const found = (source, file) => scanCode(source, file).map((f) => f.line);
const each = (cases) => {
  for (const [file, source, lines] of cases) assert.deepEqual(found(source, file), lines, `${file}: ${source}`);
};

test("a comment is not searched, in any of the languages", () => {
  each([
    ["a.py", `x = 1  # ${DSN}\n# ${DSN}\n`, []],
    ["a.js", `x(); // ${DSN}\n/* ${DSN}\n ${DSN} */\n`, []],
    ["a.mjs", `#!/usr/bin/env node ${DSN}\n// ${DSN}`, []],
    ["a.cjs", `// ${DSN}`, []],
    ["a.ts", `let x: string; // ${DSN}`, []],
    ["a.go", `x := 1 // ${DSN}\n/* ${DSN} */`, []],
    ["A.java", `int x; // ${DSN}\n/** ${DSN} */`, []],
    ["a.rb", `x = 1 # ${DSN}\n# ${DSN}`, []],
  ]);
});

test("a comment without a space before its sign is searched", () => {
  each([
    ["a.py", `x = 1# ${DSN}`, [1]],
    ["a.js", `f();// ${DSN}`, [1]],
    ["a.rb", `=begin\n${DSN}\n=end`, [2]],
  ]);
});

test("a comment sign in a string hides nothing: not the string, not the rest of the line, not the lines after", () => {
  each([
    ["a.py", `f("a # b", ${KEY})`, [1]],
    ["a.py", `f('a # b', "${DSN}")`, [1]],
    ["a.py", `g("src/*.py")\nf(${KEY})\nh("a*/b")`, [2]],
    ["a.py", `f"{a["b"]} # {c: #x}"; f(${KEY})`, [1]],
    ["a.py", `r'\\' # '; f(${KEY})`, [1]],
    ["a.js", `f("a // b", "${DSN}")`, [1]],
    ["a.js", `glob("src/*.js");\nf("${DSN}");\nglob("x/**/y");`, [2]],
    ["a.js", `f('it\\'s // here', "${DSN}")`, [1]],
    ["a.js", `q = ${B}\n // ${DSN}\n /* ${DSN} */${B};`, [2, 3]],
    ["a.js", `q = ${B}\${f(${B} // ${B})} // ${DSN}${B};`, [1]],
    ["a.go", `f("a // b", "${DSN}")\ng('"', " // ${DSN}")`, [1, 2]],
    ["a.go", `q := ${B}\\${B}; r := ${B}\n // ${DSN}\n${B}`, [2]],
    ["A.java", `f("a // b", "${DSN}");\nchar c = '"'; g(" // ${DSN}");`, [1, 2]],
    ["A.java", `String s = ${T}\n  a "quoted" word\n  // ${DSN}\n  ${T};`, [3]],
    ["a.rb", `f("a # b", "${DSN}")\nf('\n # ${DSN}')`, [1, 3]],
    ["a.rb", `f("#{g("x")} # ${DSN}")`, [1]],
    ["a.rb", `f(<<~SQL, 1) # note\n  it's # ${DSN}\nSQL\nx # ${DSN}`, [2]],
    ["a.rb", `a = %w[b # ${DSN}]\nb = %q{ {c} # ${DSN}} # ${DSN}`, [1, 2]],
    ["a.rb", `q = ?"\nr = " # ${DSN}"`, [2]],
  ]);
});

test("a sign that starts a comment in another language is code", () => {
  each([
    ["a.py", `n = a // b; f(${KEY})`, [1]],
    ["a.py", `a /* b; f(${KEY}); c */ d`, [1]],
    ["a.js", `class A {\n  #o = "${DSN}";\n}`, [2]],
    ["a.js", `x = ${T}${DSN}${T}`, [1]],
    ["a.rb", `x = a // b; "${DSN}"`, [1]],
    ["a.kt", `// ${DSN}`, [1]],
  ]);
});

test("a docstring is a string in three quotes that is a statement of its own", () => {
  each([
    ["a.py", `${T}${DSN}${T}\nx = 1`, []],
    ["a.py", `def f(a, b={}) -> "C":\n    r${T}\n    ${DSN}\n    ${T}\n    return 1`, []],
    ["a.py", `class A: '''${DSN}'''  # note`, []],
    ["a.py", `async def f(): ${T}${DSN}${T}; g()`, []],
    ["a.py", `f(\n  1)\n${T}${DSN}${T}`, []],
  ]);
});

test("a string in three quotes that something uses is searched", () => {
  each([
    ["a.py", `URL = ${T}${DSN}${T}`, [1]],
    // A bracket is open.
    ["a.py", `connect(\n${T}${DSN}${T}\n)`, [2]],
    // The line before goes on.
    ["a.py", `URL = \\\n${T}${DSN}${T}\n`, [2]],
    // Not first in its statement, and a colon that is not that of a def or class.
    ["a.py", `f = lambda: ${T}${DSN}${T}`, [1]],
    ["a.py", `def f(): return ${T}${DSN}${T}`, [1]],
    ["a.py", `def f(): g = lambda: ${T}${DSN}${T}`, [1]],
    // Something comes after it.
    ["a.py", `${T}${DSN}${T}.split()`, [1]],
    ["a.py", `${T}${DSN}${T} % x`, [1]],
    ["a.py", `${T}a${T} ${T}${DSN}${T}`, [1]],
    // A string that is worked out, and one of bytes.
    ["a.py", `f${T}${DSN}${T}`, [1]],
    ["a.py", `b${T}${DSN}${T}`, [1]],
  ]);
});

test("a slash in JavaScript and Ruby: a regular expression hides nothing, and a division starts none", () => {
  each([
    ["a.js", `r = /[/*]/;\nf("${DSN}");\n/* c */`, [2]],
    ["a.js", `r = /["${B}]/; // ${DSN}\nf(" // ${DSN}")`, [2]],
    ["a.js", `r = /[/"]/; // ${DSN}`, []],
    ["a.js", `return /'/.test(a) // ${DSN}`, []],
    ["a.js", `x = a / b; // ${DSN}\ny = a[0] / 2; z = "/"; // ${DSN}`, []],
    ["a.rb", `r = /["'] # ${DSN}/\nx = 1 # ${DSN}`, [1]],
    ["a.rb", `r = /\n  a # ${DSN}\n/x\nx = a / b # ${DSN}`, [2]],
    // After `)` it can be both. Read as a division, the backtick opens a template.
    ["a.js", `if (a) /${B}/.test(b) // ${DSN}`, [1]],
  ]);
  // A value divides, whatever sign it ends with, and the string after it is a string.
  const values = {
    ts: ["n!", "n!!", "f()!", "(n)!", "a[0]!", "obj?.b!", "x.in!", "this.#n!", "n\n!", "n as Id<number>", "n as A<B<number>>", "this.#in", "this.#n", "1.", "i++", "i--", "n as number", "x.return", `${B}a${B}`],
    rb: ["n!", "n?", "a.n!", "a.n?", "@in", "@@in", "$in", ":in", ":n?", "A::in", "@n", "x.in", "f()", "a[0]"],
  };
  for (const value of values.ts) each([["a.ts", `q = ${value} / 2; s = "/ // ${DSN}";`, [value.split("\n").length]]]);
  for (const value of values.rb) each([["a.rb", `q = ${value} / 2; s = "/ # ${DSN}"`, [1]]]);
  each([
    // Where a regular expression can only start, the comment after it is one.
    ["a.ts", `return !/["']/.test(x) // ${DSN}`, []],
    ["a.ts", `a && !/["']/.test(x) // ${DSN}`, []],
    ["a.ts", `f(!/["']/.test(x)); // ${DSN}`, []],
    ["a.ts", `if (a != /["']/) b(); // ${DSN}`, []],
    ["a.ts", `f = (x) => /["']/.test(x); // ${DSN}`, []],
    ["a.ts", `a = [.../["']/.source]; // ${DSN}`, []],
    ["a.ts", `export default /["']/; // ${DSN}`, []],
    ["a.rb", `x = a.match? /["']/ # ${DSN}`, []],
    ["a.rb", `x = !/["']/.match(a) # ${DSN}`, []],
    ["a.rb", `x = a[0] ?(1):/["']/ # ${DSN}`, []],
    // One of the two slashes in doubt divides and the other does not.
    ["a.ts", `if (a) !/["']/.test(b) / c! / 2; s = "/ // ${DSN}";`, [1]],
    ["a.ts", `if (a) !/["']/.test(b) / c! / 2; s = "/ /* ${DSN} */";`, [1]],
    ["a.ts", `if (a) !/["'${B}]/.test(b);\nc! /* ${B} */ / d; s = "/ // ${DSN}";`, [2]],
    // One slash in doubt on a line takes nothing from the next.
    ["a.ts", `q = n! / 2;\nr = (n) / 2;\n// ${DSN}\nt(); // ${DSN}`, []],
  ]);
});

test("where a string or comment never ends, the text is searched", () => {
  each([
    ["a.py", `# ${DSN}\nx = ${T}a\n# ${DSN}`, [3]],
    ["a.js", `// ${DSN}\nx = ${B}a\n// ${DSN}`, [3]],
    ["a.js", `x = ${B}a \${f( // ${DSN}\n)`, [1]],
    ["a.js", `// ${DSN}\n/* a\n// ${DSN}`, [3]],
    ["a.go", `x := ${B}a\n// ${DSN}`, [2]],
    ["a.rb", `f(<<~SQL) # ${DSN}\n# ${DSN}`, [1, 2]],
    // A plain string ends with its line, and the next line is code again.
    ["a.js", `<p>don't // ${DSN}</p>\nx // ${DSN}`, [1]],
  ]);
});

test("a path in JSX text opens no comment", () => {
  each([["a.js", `<p>src/*</p>\nf("${DSN}")\n<p>*/</p>`, [2]], ["a.js", `<p>**/*.js</p>\nf("${DSN}")\n/* c */`, [2]]]);
});

// Longer than the distance the "nearby" conditions measure.
const SQL = "select a, b from c ".repeat(20);

test("a long text in three quotes puts nothing out of reach", () => {
  each([
    ["a.py", `connect(${T}${SQL}${T}, ${PASSWORD})`, [1]],
    ["a.py", `connect(\n${T}a${T}, ${T}${SQL}\n${T}, ${PASSWORD})`, [3]],
    ["A.java", `connect(${T}\n${SQL}${T}, ${PASSWORD})`, [2]],
  ]);
});

test("a template or a raw string counts in the distance", () => {
  each([
    ["a.js", `connect(${B}${SQL}${B}, {${PASSWORD}})`, []],
    ["a.js", `connect(${B}${SQL.slice(0, 150)}${B}, {${PASSWORD}})`, [1]],
    ["a.go", `connect(${B}${SQL}${B}, ${PASSWORD})`, []],
    ["a.go", `connect(${B}${SQL.slice(0, 150)}${B}, ${PASSWORD})`, [1]],
  ]);
});

test("a text in three quotes neither excuses what is outside it nor is taken from what is inside it", () => {
  each([
    ["a.py", `x = ${T}sts:AssumeRole Credentials${T}\nf(${KEY})`, [2]],
    ["a.py", `x = ${T}AssumeRole\nf(${KEY})${T}`, []],
    ["a.py", `x = ${T}connect(${PASSWORD})${T}`, [1]],
    ["a.py", `run(AssumeRole, ${T}f(${KEY})${T})`, []],
  ]);
});

test("the same is a comment with CRLF line ends as with LF", () => {
  const source = [`x = ${T}`, ` # ${DSN}`, `${T}`, `y = 1  # ${DSN}`, `def f():`, `    ${T}${DSN}${T}`, `    f("#", "${DSN}")`].join("\n");
  assert.deepEqual(found(source, "a.py"), [2, 7]);
  assert.deepEqual(found(source.replace(/\n/g, "\r\n"), "a.py"), [2, 7]);
});

test("comments are ranges in the source, in order", () => {
  const source = `a = 1 # b\n${T}c${T}\nd = "# e"\n`;
  assert.deepEqual(commentsOf(source, ".py").comments.map((r) => source.slice(r.start, r.end)), ["# b", `${T}c${T}`]);
  assert.deepEqual(commentsOf(source, ".txt").comments, []);
});

test("one long line of comment signs is read in a moment", () => {
  // Looking ahead to the end of the line or the next `*/` at every sign took more than 100 seconds for 1 MB.
  const end = "\n*/";
  for (const [unit, extension] of [["a/* ", ".js"], ["= / [", ".js"], [" /a", ".rb"], ["a! / ", ".ts"], ["a> /[", ".ts"], ["1./", ".js"], ["a? /", ".rb"], [":a? / ", ".rb"], [`${B}\${`, ".js"], ['f"{', ".py"]]) {
    const source = unit.repeat(Math.round(1_000_000 / unit.length)) + end;
    const start = performance.now();
    commentsOf(source, extension);
    assert.ok(performance.now() - start < 20_000, `${extension}: ${unit}`);
  }
});

test("a long run of blanks is searched in a moment", () => {
  const auth = (rest) => given("auth", rest);
  for (const source of ["\n".repeat(150_000), `${T}a${T}\n`.repeat(150_000), `f(${auth("(")}${" ".repeat(5_000)})`]) {
    const start = performance.now();
    assert.deepEqual(found(source, "a.py"), []);
    assert.ok(performance.now() - start < 10_000, JSON.stringify(source.slice(0, 20)));
  }
  // Blanks in all the places where they can be.
  const line = (source) => [["a.py", source, [source.split("\n").findIndex((l) => l.includes("auth")) + 1]]];
  each(line(`f(a,\n\n  ${["auth", "(", "(", "u", ",", "p))"].join(" \n ").replace("auth", "auth =")})`));
  each(line(`  s.${auth("( u, p)")}`));
});
