// What is a comment in a source file, by the rules of its own language.
//
// The code rules search everything but comments. This reads a file from start to end and knows whether it is in
// code, in a string or in a comment. It is no parser. Where it cannot tell, the text is not called a comment, and
// so it is searched:
//   - a `/` that may divide or may start a regular expression is read both ways, and only what is a comment in
//     both readings is one. After two such signs on one line nothing on it is, since one may divide and the other not;
//   - after a string of several lines or a block comment that never ends, nothing more is a comment;
//   - a plain string that does not end on its line ends there.
//
// A line comment counts only with white space or the start of the line before it: `f();// this` is searched.
// JSX text in a .js file is read as JavaScript.

const C_LIKE = { line: "//", block: true };
const PYTHON = { line: "#", python: true };
const JAVASCRIPT = { ...C_LIKE, javascript: true };
const LANGUAGES = {
  ".py": PYTHON,
  ".js": JAVASCRIPT,
  ".mjs": JAVASCRIPT,
  ".cjs": JAVASCRIPT,
  ".ts": JAVASCRIPT,
  ".go": { ...C_LIKE, go: true },
  ".java": { ...C_LIKE, java: true },
  ".rb": { line: "#", ruby: true },
};

const WORD = /[\w$\u0080-\uffff]+/y;
const LINE_END = /[\n\r\u2028\u2029]/g;
const PY_STRING = /([A-Za-z]{0,2})("""|'''|"|')/y;
const PY_PREFIX = /^(?:[rubft]|[bft]r|r[bft])?$/i;
const PY_STATEMENT_END = /[ \t]*(?:[\n\r;#]|$)/y;
const RB_HEREDOC = /<<(?:([~-])(?:(["'`])([^\n]+?)\2|([A-Za-z_]\w*))|(["'`])([A-Za-z_]\w*)\5|([A-Z_]\w*))/y;
const RB_PERCENT = /%([qQwWiIrsx]?)([^\w])/y;
const RB_CHARACTER = /\?\\?[^\s\w](?!\w)/y;
const PAIRS = { "(": ")", "[": "]", "{": "}", "<": ">" };

// Words after which a `/` starts a regular expression, and those that can also be a name.
const JS_BEFORE_REGEX = /^(?:return|typeof|instanceof|in|new|delete|void|throw|case|default|do|else)$/;
const JS_MAYBE_BEFORE_REGEX = /^(?:of|yield|await)$/;
const RB_BEFORE_REGEX = /^(?:if|unless|while|until|and|or|not|return|when|then|elsif|else|do|in)$/;

const at = (re, source, i) => {
  re.lastIndex = i;
  return re.exec(source);
};

// The end of the regular expression that starts at `i`, or -1 when none ends on this line.
function regexEnd(source, i) {
  let inClass = false;
  for (let j = i + 1; j < source.length; j++) {
    const c = source[j];
    if (c === "\n" || c === "\r") return -1;
    if (c === "\\") j++;
    else if (c === "[") inClass = true;
    else if (c === "]") inClass = false;
    else if (c === "/" && !inClass) return j + 1;
  }
  return -1;
}

// One reading. `doubtful` is what to make of a sign that can be two things: true, the start of a literal or
// comment; false, an operator or text.
function read(source, lang, doubtful) {
  const comments = [];
  const strings = []; // only those that are not inside another
  // Code and strings in turn: a string can hold code, as in `${ }`, and that code a string.
  const code = (inside) => ({ depth: 0, inside });
  const stack = [code(false)];
  // What came before a `/`: "operator" (a literal can follow), "value" (it cannot), or what leaves it in doubt:
  // a closing "bracket", or a "name" (a method call in Ruby, a word such as `of` in JavaScript). After a "method",
  // a Ruby name that ends in `!` or `?`, the spaces around the sign decide.
  let before = "operator";
  let afterDot = false;
  let noRegexUntil = 0;
  let certainUntil = source.length;
  const heredocs = [];
  // Python: whether a statement can start here, and whether the line so far is a def or class without its colon.
  let fresh = true;
  let header = false;

  // The signs in doubt on the line that ends at `until`, or on those a string or comment begun there goes on to.
  const doubts = { until: -1, count: 0 };

  let i = 0;
  const open = (start, length, options) => {
    stack.push({ start, ...options });
    i += length;
  };
  const ended = (start, end, triple) => {
    goesOn(start, end);
    if (stack.length === 1) strings.push({ start, end, triple: Boolean(triple) });
    before = "value";
    afterDot = false;
    fresh = false;
  };
  const spaceBefore = (index) => index === 0 || /\s/.test(source[index - 1]);
  // In Ruby a literal after a name has a space before it and none after: `split /x/`, and not `a / b`.
  const spacedAsLiteral = (index) => spaceBefore(index) && !/[\s=]/.test(source[index + 1] ?? " ");
  const literalStarts = (index) => {
    if (before === "operator") return true;
    if (before === "method") return spacedAsLiteral(index);
    if (before === "value" || (before === "name" && lang.ruby && !spacedAsLiteral(index))) return false;
    if (index > doubts.until) Object.assign(doubts, { until: lineEnd(index), count: 0 });
    doubts.count++;
    return doubtful;
  };
  const inDoubt = (index) => index <= doubts.until && doubts.count > 1;
  const goesOn = (start, end) => {
    if (start <= doubts.until && end > doubts.until) doubts.until = lineEnd(end);
  };
  // Both are asked for again and again on one line, or before one `*/`, so the last answer is kept.
  let asked = { from: 0, end: -1 };
  const lineEnd = (index) => {
    if (index < asked.from || index > asked.end) asked = { from: index, end: at(LINE_END, source, index)?.index ?? source.length };
    return asked.end;
  };
  let blockEnd = 0;
  const closing = (index) => {
    if (blockEnd !== -1 && blockEnd < index) blockEnd = source.indexOf("*/", index);
    return blockEnd;
  };

  if (lang.javascript && source.startsWith("#!")) {
    i = lineEnd(0);
    comments.push({ start: 0, end: i });
  }

  reading: while (i < source.length) {
    const top = stack.at(-1);
    const c = source[i];

    if (top.quote) {
      if (c === "\\" && !top.raw) {
        i += 2;
      } else if (top.nests && c === top.nests) {
        top.level++;
        i++;
      } else if (source.startsWith(top.quote, i)) {
        i += top.quote.length;
        if (top.level > 0) {
          top.level--;
          continue;
        }
        stack.pop();
        if (top.docstring && at(PY_STATEMENT_END, source, i)) {
          comments.push({ start: top.start, end: i });
          before = "operator";
        } else {
          ended(top.start, i, top.triple);
        }
      } else if (!top.lines && (c === "\n" || c === "\r")) {
        stack.pop();
        ended(top.start, i, false);
      } else if (top.field && source.startsWith(top.field, i)) {
        i += top.field.length;
        if (lang.python && source[i] === "{") i++;
        else {
          stack.push(code(true));
          before = "operator";
        }
      } else {
        i++;
      }
      continue;
    }

    if (c === "\n" || c === "\r") {
      i++;
      if (lang.python && top.depth === 0) {
        fresh = true;
        header = false;
      }
      if (lang.ruby) {
        before = "operator";
        for (const { id, indented, start } of heredocs.splice(0)) {
          for (;;) {
            if (i >= source.length) {
              certainUntil = Math.min(certainUntil, start);
              break reading;
            }
            const end = lineEnd(i);
            const text = source.slice(i, end);
            i = end + 1;
            if ((indented ? text.trim() : text) === id) break;
          }
          strings.push({ start, end: Math.min(i, source.length), triple: false });
        }
        if (source.startsWith("=begin", i)) {
          const end = source.indexOf("\n=end", i);
          i = end === -1 ? source.length : lineEnd(end + 1);
        } else if (source.startsWith("__END__\n", i)) {
          break;
        }
      }
      continue;
    }
    if (/\s/.test(c)) {
      i++;
      continue;
    }

    // Inside an f-string's field a `#` is a format, as in `{n:#x}`.
    if (source.startsWith(lang.line, i) && !(lang.python && top.inside)) {
      const end = lineEnd(i);
      if (spaceBefore(i) && !inDoubt(i)) comments.push({ start: i, end });
      i = end;
      continue;
    }
    if (lang.block && source.startsWith("/*", i)) {
      const close = closing(i + 2);
      const jsxText =
        lang.javascript && !doubtful && i > 0 && /[\w$*.-]/.test(source[i - 1]) && (close === -1 || lineEnd(i) < close);
      if (!jsxText) {
        if (close === -1) {
          certainUntil = Math.min(certainUntil, i);
          break;
        }
        if (!inDoubt(i)) comments.push({ start: i, end: close + 2 });
        goesOn(i, close + 2);
        i = close + 2;
        continue;
      }
      i += 2;
      before = "operator";
      continue;
    }

    if (lang.python) {
      const m = at(PY_STRING, source, i);
      if (m && PY_PREFIX.test(m[1])) {
        const [whole, prefix, quote] = m;
        const triple = quote.length === 3;
        open(i, whole.length, {
          quote,
          triple,
          lines: triple,
          field: /[ft]/i.test(prefix) ? "{" : null,
          docstring: triple && fresh && !top.inside && /^[ru]?$/i.test(prefix),
        });
        continue;
      }
    } else if (c === '"' || c === "'" || (c === "`" && !lang.java)) {
      if (lang.java && source.startsWith('"""', i)) open(i, 3, { quote: '"""', triple: true, lines: true });
      else if (lang.ruby) open(i, 1, { quote: c, lines: true, field: c === "'" ? null : "#{" });
      else if (c !== "`") open(i, 1, { quote: c });
      else open(i, 1, { quote: c, lines: true, raw: lang.go, field: lang.javascript ? "${" : null });
      continue;
    }

    if (lang.ruby) {
      // A global such as `$'`, and an operator's own name, `:/`.
      if ((c === "$" && /[^\w\s]/.test(source[i + 1] ?? " ")) || (c === ":" && before !== "value" && before !== "bracket" && /^[/%`](?!\w)/.test(source.slice(i + 1, i + 3)))) {
        i += 2;
        before = "value";
        continue;
      }
      let m = at(RB_CHARACTER, source, i);
      if (m && !/[\w)\]}]/.test(source[i - 1] ?? " ")) {
        i += m[0].length;
        before = "value";
        continue;
      }
      // After a value `<<` is an operator. After a name it can be one, as `/` can.
      m = before === "value" || before === "bracket" ? null : at(RB_HEREDOC, source, i);
      if (m && literalStarts(i)) {
        heredocs.push({ id: m[3] ?? m[4] ?? m[6] ?? m[7], indented: Boolean(m[1]), start: i });
        i += m[0].length;
        before = "value";
        continue;
      }
      m = at(RB_PERCENT, source, i);
      if (m && (before === "operator" || !/\s/.test(m[2])) && literalStarts(i)) {
        const [whole, kind, delimiter] = m;
        open(i, whole.length, {
          quote: PAIRS[delimiter] ?? delimiter,
          nests: PAIRS[delimiter] && delimiter,
          level: 0,
          lines: true,
          field: /[qwis]/.test(kind) ? null : "#{",
        });
        continue;
      }
      // A regular expression can have several lines here, and with `x` a comment in it is still part of it.
      if (c === "/" && literalStarts(i)) {
        open(i, 1, { quote: "/", lines: true, field: "#{" });
        continue;
      }
    }

    if (c === "/" && lang.javascript && i >= noRegexUntil && source[i - 1] !== "<") {
      if (literalStarts(i)) {
        const end = regexEnd(source, i);
        if (end !== -1) {
          before = "value";
          afterDot = false;
          fresh = false;
          i = end;
          continue;
        }
        // Not looked for again on this line, or a long line would be read once for every `/`.
        noRegexUntil = lineEnd(i);
      }
    }

    const word = at(WORD, source, i)?.[0];
    if (word) {
      if (lang.python && fresh && /^(?:def|class|async)$/.test(word)) header = true;
      fresh = false;
      const sign = source[i - 1];
      if (afterDot) before = lang.ruby && !/^\d/.test(word) ? "name" : "value";
      else if (lang.ruby ? sign === "@" || sign === "$" : sign === "#") before = "value";
      else if (lang.ruby && sign === ":") before = source[i - 2] === ":" ? "name" : "bracket";
      else if (lang.javascript) before = JS_BEFORE_REGEX.test(word) ? "operator" : JS_MAYBE_BEFORE_REGEX.test(word) ? "name" : "value";
      else if (word === "def" || /^\d/.test(word)) before = "value";
      else before = RB_BEFORE_REGEX.test(word) ? "operator" : "name";
      afterDot = false;
      i += word.length;
      continue;
    }

    fresh = false;
    const spread = c === "." && source.startsWith("..", i - 2);
    afterDot = c === "." && !spread;
    const doubled = (c === "+" || c === "-") && source[i - 1] === c; // `i++ / 2`, and `a + +/x/`
    if (lang.ruby) {
      const endsName = (c === "!" || c === "?") && /[\w\u0080-\uffff]/.test(source[i - 1]);
      if (endsName && before === "name") before = "method";
      else if (!(endsName && before === "bracket")) before = "operator"; // a symbol such as `:a?` stays in doubt
    } else if (c === "." && !spread) {
      before = "value"; // `1. / 2`
    } else if (doubled || (c === "!" && before !== "operator") || (c === ">" && source[i - 1] !== "=")) {
      // TypeScript: `n! / 2`, and `n as Id<number> / 2`.
      before = "bracket";
    } else {
      before = "operator";
    }
    if (c === "(" || c === "[" || c === "{") {
      top.depth++;
    } else if (c === ")" || c === "]" || c === "}") {
      if (c === "}" && top.inside && top.depth === 0) {
        stack.pop();
        i++;
        continue;
      }
      top.depth = Math.max(0, top.depth - 1);
      before = c === "]" ? "value" : "bracket";
    } else if (lang.python && top.depth === 0) {
      if (c === ";") fresh = true;
      else if (c === ":" && header) {
        fresh = true;
        header = false;
      } else if (c === "\\" && /[\n\r]/.test(source[i + 1] ?? "")) {
        i += 2;
        continue;
      }
    }
    i++;
  }

  const unfinished = stack.find((s) => s.quote && s.lines);
  if (unfinished) certainUntil = Math.min(certainUntil, unfinished.start);
  return { comments: comments.filter((r) => r.start < certainUntil), strings };
}

/**
 * The comments of a source file, as `{ start, end }` in order, and its strings, with `triple` for those in three
 * quotes. A Python docstring is a comment here: a string in three quotes that is a statement of its own, so that
 * no code uses its value. A file of another language has no comments: all of it is searched.
 */
export function commentsOf(source, extension) {
  const lang = LANGUAGES[extension.toLowerCase()];
  if (!lang) return { comments: [], strings: [] };
  const first = read(source, lang, true);
  if (!lang.javascript && !lang.ruby) return first;
  const ends = new Map(read(source, lang, false).comments.map((r) => [r.start, r.end]));
  return { comments: first.comments.filter((r) => ends.get(r.start) === r.end), strings: first.strings };
}
