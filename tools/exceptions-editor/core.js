/*
 * The logic of the exceptions editor (#97), without the page: reading the exceptions file as
 * strictly as `fix-first --exceptions` does, checking an entry, writing the file, and reading a
 * fix-first JSON report. It does nothing with the page, the network or the clock, so it can be
 * tested with `node --test tools/exceptions-editor/core.test.js`.
 *
 * The rules are those of ExceptionsFile.java. When one changes there, it changes here.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.ExceptionsCore = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const MAX_BYTES = 1024 * 1024;
  const MAX_ENTRIES = 5000;
  const MAX_TEXT_LENGTH = 1000;
  const MAX_NESTING_DEPTH = 8;
  const MAX_PROBLEMS_SHOWN = 10;
  const MAX_REPORT_BYTES = 200 * 1024 * 1024;
  const ANY_PACKAGE = '*';
  const SOON_DAYS = 14;

  // The order the keys are written in.
  const KEYS = ['fingerprint', 'cve', 'package', 'version', 'rule', 'path',
    'reason', 'approvedBy', 'expires', 'ticket'];
  const SELECTOR_KEYS = ['fingerprint', 'cve', 'package', 'version', 'rule', 'path'];

  const FINGERPRINT = /^[0-9a-f]{64}$/;
  const CVE = /^CVE-[0-9]{4}-[0-9]{4,}$/;
  const DATE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})$/;

  /** A file or an entry that cannot be used. The message is for the person. */
  class ReadError extends Error {
    constructor(message) {
      super(message);
      this.name = 'ReadError';
    }
  }

  function byteLength(text) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(text).length;
    }
    return Buffer.byteLength(text, 'utf8');
  }

  /** A name or value from a file, shortened and without control characters, for a message. */
  function clip(value) {
    const clean = String(value).replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');
    return clean.length <= 60 ? clean : clean.slice(0, 60) + '...';
  }

  /**
   * The text of a file's bytes, as fix-first reads it: UTF-8 or nothing. A file.text() replaces a
   * byte that is not UTF-8 with U+FFFD without a word, and the editor would then save a file that
   * says something else than the one it opened.
   */
  function decodeUtf8(bytes) {
    try {
      return new TextDecoder('utf-8', {fatal: true}).decode(bytes);
    } catch (e) {
      throw new ReadError('is not valid UTF-8 text');
    }
  }

  // The characters that Java's String.strip() removes, which fix-first uses. JavaScript's trim()
  // differs: it also removes U+00A0, U+2007, U+202F and U+FEFF and not U+001C to U+001F.
  const STRIP_EDGES = /^[\t-\r\u001c-\u001f \u1680\u2000-\u2006\u2008-\u200a\u2028\u2029\u205f\u3000]+|[\t-\r\u001c-\u001f \u1680\u2000-\u2006\u2008-\u200a\u2028\u2029\u205f\u3000]+$/g;

  function strip(value) {
    return value.replace(STRIP_EDGES, '');
  }

  /**
   * True when nothing of the text can be seen: only white space, no-break spaces and the
   * invisible characters of INVISIBLE. Such a reason would read as a reason and say nothing.
   * The same test is in ExceptionsFile.java.
   */
  function isBlank(value) {
    return !/[^\t-\r\u001c-\u001f \u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]/u
      .test(value.replace(INVISIBLE_ALL, ''));
  }

  /**
   * JSON.parse keeps the last of two equal keys without a word, and an editor that then writes
   * the file would drop the first. So this reads JSON itself: a key given twice is an error, as
   * it is for fix-first, and so is nesting over the depth fix-first accepts.
   */
  function parseStrictJson(text) {
    let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;

    function fail(message) {
      throw new ReadError('is not valid JSON: ' + message + ' (at character ' + i + ')');
    }

    function skip() {
      while (i < text.length) {
        const c = text[i];
        if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
          i++;
        } else {
          break;
        }
      }
    }

    function string() {
      i++; // the opening quote
      let out = '';
      for (;;) {
        if (i >= text.length) {
          fail('a string is not closed');
        }
        const c = text[i];
        if (c === '"') {
          i++;
          return out;
        }
        if (c < ' ') {
          fail('a line break or control character inside a string');
        }
        if (c === '\\') {
          const e = text[i + 1];
          const simple = {'"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t'};
          if (e in simple) {
            out += simple[e];
            i += 2;
          } else if (e === 'u' && /^[0-9a-fA-F]{4}$/.test(text.slice(i + 2, i + 6))) {
            out += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16));
            i += 6;
          } else {
            fail('an escape that JSON does not have');
          }
        } else {
          out += c;
          i++;
        }
      }
    }

    function value(depth) {
      skip();
      const c = text[i];
      if (c === '{') {
        return object(depth + 1);
      }
      if (c === '[') {
        return array(depth + 1);
      }
      if (c === '"') {
        return string();
      }
      const rest = text.slice(i, i + 40);
      let m;
      if ((m = /^(true|false|null)/.exec(rest))) {
        i += m[0].length;
        return m[0] === 'null' ? null : m[0] === 'true';
      }
      if ((m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(rest))) {
        i += m[0].length;
        return Number(m[0]);
      }
      return fail(c === undefined ? 'the file ends too early' : 'a value was expected');
    }

    function object(depth) {
      if (depth > MAX_NESTING_DEPTH) {
        throw new ReadError('is nested deeper than ' + MAX_NESTING_DEPTH + ' levels');
      }
      i++;
      const result = Object.create(null);
      skip();
      if (text[i] === '}') {
        i++;
        return result;
      }
      for (;;) {
        skip();
        if (text[i] !== '"') {
          fail('a key in quotes was expected');
        }
        const key = string();
        if (key in result) {
          throw new ReadError('has the key "' + clip(key) + '" twice');
        }
        skip();
        if (text[i] !== ':') {
          fail('a colon was expected');
        }
        i++;
        result[key] = value(depth);
        skip();
        if (text[i] === ',') {
          i++;
        } else if (text[i] === '}') {
          i++;
          return result;
        } else {
          fail('a comma or the end of the object was expected');
        }
      }
    }

    function array(depth) {
      if (depth > MAX_NESTING_DEPTH) {
        throw new ReadError('is nested deeper than ' + MAX_NESTING_DEPTH + ' levels');
      }
      i++;
      const result = [];
      skip();
      if (text[i] === ']') {
        i++;
        return result;
      }
      for (;;) {
        result.push(value(depth));
        skip();
        if (text[i] === ',') {
          i++;
        } else if (text[i] === ']') {
          i++;
          return result;
        } else {
          fail('a comma or the end of the list was expected');
        }
      }
    }

    const parsed = value(0);
    skip();
    if (i < text.length) {
      fail('there is more after the end of the value');
    }
    return parsed;
  }

  /**
   * The path as fix-first compares it (ManifestPath.java): forward slashes, no file:// and no
   * leading ./ or /. A path that starts with file: and not file:// stays as it is, as it does there.
   */
  function normalizePath(uri) {
    let p = String(uri).replace(/\\/g, '/');
    if (p.slice(0, 7).toLowerCase() === 'file://') {
      p = p.slice(7);
    }
    while (p.startsWith('./') || p.startsWith('/')) {
      p = p.slice(p.startsWith('/') ? 1 : 2);
    }
    return p;
  }

  function isRealDate(text) {
    const m = DATE.exec(text);
    if (!m) {
      return false;
    }
    const y = Number(m[1]);
    const mo = Number(m[2]);
    const d = Number(m[3]);
    const date = new Date(0);
    date.setUTCFullYear(y, mo - 1, d);
    return date.getUTCFullYear() === y && date.getUTCMonth() === mo - 1 && date.getUTCDate() === d;
  }

  /**
   * One value of an entry: null when it is absent, else the text without the space around it.
   * From a file an empty text is an error; from a form (blankIsAbsent) it means "not used".
   */
  function text(node, key, blankIsAbsent) {
    const v = node[key];
    if (v === undefined || v === null && blankIsAbsent) {
      return null;
    }
    if (typeof v !== 'string') {
      throw new ReadError('"' + key + '" must be a string, in quotes');
    }
    const t = strip(v);
    if (t === '' || isBlank(t)) {
      if (blankIsAbsent) {
        return null;
      }
      throw new ReadError('"' + key + '" is empty');
    }
    if (t.length > MAX_TEXT_LENGTH) {
      throw new ReadError('"' + key + '" is longer than ' + MAX_TEXT_LENGTH + ' characters');
    }
    return t;
  }

  function required(node, key, blankIsAbsent) {
    const v = text(node, key, blankIsAbsent);
    if (v === null) {
      throw new ReadError('has no "' + key + '"');
    }
    return v;
  }

  /**
   * Checks one entry as fix-first does and returns it with every key, null for an absent one.
   * Throws ReadError with the first problem.
   */
  function checkEntry(node, options) {
    const blankIsAbsent = Boolean(options && options.blankIsAbsent);
    if (node === null || typeof node !== 'object' || Array.isArray(node)) {
      throw new ReadError('is not an object');
    }
    for (const name of Object.keys(node)) {
      if (!KEYS.includes(name)) {
        throw new ReadError('has an unknown key "' + clip(name) + '"');
      }
    }
    const fingerprint = text(node, 'fingerprint', blankIsAbsent);
    let cve = text(node, 'cve', blankIsAbsent);
    const pkg = text(node, 'package', blankIsAbsent);
    const version = text(node, 'version', blankIsAbsent);
    const rule = text(node, 'rule', blankIsAbsent);
    let path = text(node, 'path', blankIsAbsent);
    const reason = required(node, 'reason', blankIsAbsent);
    const approvedBy = required(node, 'approvedBy', blankIsAbsent);
    const expires = required(node, 'expires', blankIsAbsent);
    const ticket = text(node, 'ticket', blankIsAbsent);

    if (fingerprint !== null && !FINGERPRINT.test(fingerprint)) {
      throw new ReadError('"fingerprint" must be 64 lower case hexadecimal characters');
    }
    if (cve !== null) {
      cve = cve.toUpperCase();
      if (!CVE.test(cve)) {
        throw new ReadError('"cve" must look like CVE-2021-44228, was: ' + clip(cve));
      }
    }
    if (cve !== null && pkg === null) {
      throw new ReadError('a "cve" needs a "package"; write "package": "' + ANY_PACKAGE
        + '" to accept it in every package');
    }
    if (pkg !== null && cve === null) {
      throw new ReadError('a "package" needs a "cve"');
    }
    if (version !== null && (pkg === null || pkg === ANY_PACKAGE)) {
      throw new ReadError('a "version" needs the "package" it belongs to');
    }
    if ((rule === null) !== (path === null)) {
      throw new ReadError('"rule" and "path" go together');
    }
    if (path !== null) {
      path = normalizePath(path);
      if (path === '') {
        throw new ReadError('"path" is empty');
      }
    }
    if (fingerprint === null && cve === null && rule === null) {
      throw new ReadError('needs a way to find its finding: "fingerprint", '
        + '"cve" with "package", or "rule" with "path"');
    }
    if (!isRealDate(expires)) {
      throw new ReadError('"expires" must be a date such as 2027-03-31, was: ' + clip(expires));
    }
    return {fingerprint, cve, package: pkg, version, rule, path, reason, approvedBy, expires, ticket};
  }

  /**
   * Reads the text of an exceptions file. Like fix-first, it takes the file whole or not at all:
   * an editor that left out an entry it could not read would lose it when it saved.
   *
   * @returns {{entries: object[]}}
   * @throws {ReadError}
   */
  function readExceptions(content) {
    if (byteLength(content) > MAX_BYTES) {
      throw new ReadError('Exceptions file too large (limit ' + MAX_BYTES + ' bytes)');
    }
    const root = parseStrictJson(content);
    if (root === null || typeof root !== 'object' || Array.isArray(root)) {
      throw new ReadError('must be a JSON object with an "exceptions" list');
    }
    for (const name of Object.keys(root)) {
      if (name !== 'exceptions') {
        throw new ReadError('has an unknown key "' + clip(name) + '" at the top; the only key is "exceptions"');
      }
    }
    const list = root.exceptions;
    if (!Array.isArray(list)) {
      throw new ReadError('must have an "exceptions" list');
    }
    if (list.length > MAX_ENTRIES) {
      throw new ReadError('has ' + list.length + ' exceptions, more than the limit of ' + MAX_ENTRIES);
    }
    const entries = [];
    const problems = [];
    list.forEach((node, index) => {
      try {
        entries.push(checkEntry(node, {blankIsAbsent: false}));
      } catch (e) {
        if (!(e instanceof ReadError)) {
          throw e;
        }
        problems.push('exception ' + (index + 1) + ': ' + e.message);
      }
    });
    if (problems.length > 0) {
      const more = problems.length - MAX_PROBLEMS_SHOWN;
      throw new ReadError('cannot be used: ' + problems.slice(0, MAX_PROBLEMS_SHOWN).join('; ')
        + (more > 0 ? '; and ' + more + ' more' : ''));
    }
    return {entries};
  }

  /** The text of an exceptions file: two spaces, the keys in a fixed order, a final line break. */
  function writeExceptions(entries) {
    const list = entries.map((entry) => {
      const out = {};
      for (const key of KEYS) {
        if (entry[key] !== null && entry[key] !== undefined) {
          out[key] = entry[key];
        }
      }
      return out;
    });
    const content = JSON.stringify({exceptions: list}, null, 2) + '\n';
    // Only a file that fix-first accepts is written: one over its limits would be refused there.
    try {
      readExceptions(content);
    } catch (e) {
      if (e instanceof ReadError) {
        throw new ReadError('cannot be saved, fix-first would not read it: ' + e.message);
      }
      throw e;
    }
    return content;
  }

  function dayNumber(date) {
    const m = DATE.exec(date);
    const d = new Date(0);
    d.setUTCFullYear(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
    return Math.round(d.getTime() / 86400000);
  }

  /**
   * The state of an entry on a day, as fix-first judges it with --run-date: an exception applies
   * through the day it expires. "soon" is an entry that still applies and ends within soonDays (14 unless the page says
   * otherwise). fix-first does not judge it: --exceptions-soon only counts such entries in a note.
   */
  function stateOf(entry, today, soonDays) {
    const soon = soonDays === undefined ? SOON_DAYS : soonDays;
    if (!Number.isInteger(soon) || soon < 0 || soon > 3650) {
      throw new ReadError('the number of days for "expires soon" must be a whole number from 0 to 3650');
    }
    if (!isRealDate(today)) {
      throw new ReadError('the run date must be a date such as 2027-03-31');
    }
    const left = dayNumber(entry.expires) - dayNumber(today);
    if (left < 0) {
      return 'expired';
    }
    return left <= soon ? 'soon' : 'valid';
  }

  /** How an entry finds its findings, in the words fix-first uses in its warnings. */
  function describe(entry) {
    const parts = [];
    for (const key of SELECTOR_KEYS) {
      if (entry[key] !== null && entry[key] !== undefined) {
        parts.push(key + ' ' + entry[key]);
      }
    }
    return parts.join(', ');
  }

  // Characters that have no place in a reason or a message: control characters, zero width
  // characters, blank fillers (U+115F, U+1160, U+2800, U+3164, U+FFA0), the tag characters and the
  // ones that change the direction of the text around them. The same list is in ExceptionsFile.java.
  const INVISIBLE_CLASS = '\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f-\\u009f\\u00ad\\u061c\\u115f\\u1160\\u180e'
    + '\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u206f\\u2800\\u3164\\ufeff\\uffa0\\ufff9-\\ufffb\\u{e0000}-\\u{e007f}';
  const INVISIBLE = new RegExp('[' + INVISIBLE_CLASS + ']', 'u');
  const INVISIBLE_ALL = new RegExp('[' + INVISIBLE_CLASS + ']', 'gu');

  function hasInvisible(value) {
    return typeof value === 'string' && INVISIBLE.test(value);
  }

  function entryHasInvisible(entry) {
    return KEYS.some((key) => hasInvisible(entry[key]));
  }

  /** True when anything of a finding that the page shows has an invisible character. */
  function findingHasInvisible(finding) {
    return [finding.priority, finding.tool, finding.ruleId, finding.uri, finding.packageName,
      finding.packageVersion, ...finding.cves].some(hasInvisible);
  }

  /** The findings of a fix-first JSON report, with what an entry is made from. */
  function readReport(content) {
    if (byteLength(content) > MAX_REPORT_BYTES) {
      throw new ReadError('The report is too large (limit ' + MAX_REPORT_BYTES + ' bytes)');
    }
    let root;
    try {
      root = JSON.parse(content);
    } catch (e) {
      throw new ReadError('The report is not valid JSON. Give the JSON report of fix-first (--format json).');
    }
    if (root === null || typeof root !== 'object' || typeof root.format !== 'string'
        || !root.format.startsWith('fix-first/') || !Array.isArray(root.findings)) {
      throw new ReadError('This is not a JSON report of fix-first. Make one with --format json.');
    }
    const findings = root.findings.map((f, index) => {
      if (f === null || typeof f !== 'object' || Array.isArray(f)) {
        throw new ReadError('This is not a JSON report of fix-first: finding ' + (index + 1)
          + ' is not an object.');
      }
      const location = f && f.location && typeof f.location === 'object' ? f.location : {};
      const pkg = f && f.package && typeof f.package === 'object' ? f.package : null;
      const fingerprints = f && f.fingerprints && typeof f.fingerprints === 'object' ? f.fingerprints : {};
      return {
        rank: typeof f.rank === 'number' ? f.rank : index + 1,
        priority: String(f.priority === undefined ? '' : f.priority),
        tool: String(f.tool === undefined ? '' : f.tool),
        ruleId: String(f.ruleId === undefined ? '' : f.ruleId),
        message: String(f.message === undefined ? '' : f.message),
        uri: String(location.uri === undefined ? '' : location.uri),
        line: typeof location.line === 'number' ? location.line : 0,
        cves: Array.isArray(f.cves) ? f.cves.filter((c) => typeof c === 'string') : [],
        packageName: pkg && typeof pkg.name === 'string' ? pkg.name : null,
        packageVersion: pkg && typeof pkg.version === 'string' ? pkg.version : null,
        fingerprint: typeof fingerprints['fixFirst/v2'] === 'string' ? fingerprints['fixFirst/v2'] : null,
      };
    });
    return {findings, version: typeof root.fixFirstVersion === 'string' ? root.fixFirstVersion : null};
  }

  /**
   * The ways to write an exception for a finding, the first one being the natural one: a CVE
   * in a package for a dependency, a rule in a file for anything else. "In every package" is
   * offered last and says so, since it accepts the CVE everywhere.
   *
   * @returns {{label: string, fields: object}[]}
   */
  function suggestionsFor(finding) {
    const options = [];
    const uri = normalizePath(finding.uri);
    const byRule = () => {
      if (finding.ruleId !== '' && uri !== '') {
        options.push({label: 'This rule in this file', fields: {rule: finding.ruleId, path: uri}});
      }
    };
    const cves = finding.cves.map((c) => c.toUpperCase()).filter((c) => CVE.test(c));
    const dependency = finding.packageName !== null && cves.length > 0;
    if (dependency) {
      for (const cve of cves) {
        options.push({label: cve + ' in ' + finding.packageName, fields: {cve, package: finding.packageName}});
        if (finding.packageVersion !== null) {
          options.push({
            label: cve + ' in ' + finding.packageName + ', version ' + finding.packageVersion + ' only',
            fields: {cve, package: finding.packageName, version: finding.packageVersion},
          });
        }
      }
    } else {
      byRule();
    }
    if (finding.fingerprint !== null && FINGERPRINT.test(finding.fingerprint)) {
      options.push({label: 'This finding, by its fingerprint', fields: {fingerprint: finding.fingerprint}});
    }
    if (dependency) {
      byRule();
      for (const cve of cves) {
        options.push({label: cve + ' in every package', fields: {cve, package: ANY_PACKAGE}});
      }
    }
    return options;
  }

  return {
    ReadError, KEYS, SELECTOR_KEYS, MAX_BYTES, MAX_ENTRIES, MAX_TEXT_LENGTH, SOON_DAYS, ANY_PACKAGE,
    parseStrictJson, normalizePath, isRealDate, checkEntry, readExceptions, writeExceptions,
    stateOf, describe, hasInvisible, entryHasInvisible, findingHasInvisible, readReport, suggestionsFor,
    decodeUtf8, strip, isBlank,
  };
});
