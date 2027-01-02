'use strict';
// Run with: node --test tools/exceptions-editor/core.test.js
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const core = require('./core.js');

const ENTRY = {cve: 'CVE-2021-44228', package: 'org.example:lib', reason: 'Not reachable.',
  approvedBy: 'A. Name', expires: '2027-03-31', ticket: 'SEC-1'};
const file = (...entries) => JSON.stringify({exceptions: entries});
const problem = (text) => {
  try {
    core.readExceptions(text);
  } catch (e) {
    assert.ok(e instanceof core.ReadError, String(e));
    return e.message;
  }
  return assert.fail('the file was accepted');
};

test('a file with one entry of each kind is read with every key, null for the ones it does not use', () => {
  const read = core.readExceptions(file(
    ENTRY,
    {rule: 'sqli', path: 'src/Login.java', reason: 'r', approvedBy: 'a', expires: '2027-01-31'},
    {fingerprint: 'a'.repeat(64), reason: 'r', approvedBy: 'a', expires: '2027-01-31'})).entries;
  assert.equal(read.length, 3);
  assert.equal(read[0].version, null);
  assert.equal(read[1].rule, 'sqli');
  assert.equal(read[2].cve, null);
  assert.deepEqual(Object.keys(read[0]), ['fingerprint', 'cve', 'package', 'version', 'rule', 'path',
    'reason', 'approvedBy', 'expires', 'ticket']);
});

test('a key given twice is an error and not the last value, as it is for fix-first', () => {
  const text = '{"exceptions": [{"cve": "CVE-2021-44228", "package": "a:b", "reason": "one", "reason": "two",'
    + ' "approvedBy": "a", "expires": "2027-03-31"}]}';
  assert.match(problem(text), /has the key "reason" twice/);
  assert.match(problem('{"exceptions": [], "exceptions": []}'), /has the key "exceptions" twice/);
});

test('an unknown key, a misspelled expires included, rejects the file', () => {
  assert.match(problem(file({...ENTRY, expires: undefined, expire: '2027-03-31'})), /exception 1: .*has no "expires"|unknown key "expire"/);
  assert.match(problem(file({...ENTRY, expire: '2027-03-31'})), /exception 1: has an unknown key "expire"/);
  assert.match(problem('{"exceptions": [], "other": 1}'), /unknown key "other" at the top/);
});

test('every value must be a string, so that a version written 1.10 stays 1.10', () => {
  assert.match(problem(file({...ENTRY, version: 1.1})), /"version" must be a string, in quotes/);
  assert.match(problem(file({...ENTRY, ticket: null})), /"ticket" must be a string, in quotes/);
  assert.match(problem(file({...ENTRY, reason: '  '})), /"reason" is empty/);
});

test('the rules for how an entry finds its finding are those of fix-first', () => {
  const without = (...keys) => {
    const copy = {...ENTRY};
    keys.forEach((k) => delete copy[k]);
    return copy;
  };
  assert.match(problem(file(without('package'))), /a "cve" needs a "package"/);
  assert.match(problem(file(without('cve'))), /a "package" needs a "cve"/);
  assert.match(problem(file({...ENTRY, package: '*', version: '1.0'})), /a "version" needs the "package" it belongs to/);
  assert.match(problem(file({...without('cve', 'package'), rule: 'r'})), /"rule" and "path" go together/);
  assert.match(problem(file(without('cve', 'package'))), /needs a way to find its finding/);
  assert.match(problem(file({...ENTRY, cve: 'CVE-1'})), /"cve" must look like CVE-2021-44228/);
  assert.match(problem(file({...ENTRY, fingerprint: 'ABC'})), /64 lower case hexadecimal/);
  assert.equal(core.readExceptions(file({...ENTRY, package: '*'})).entries[0].package, '*');
});

test('a CVE is written in capitals and a path the way fix-first compares it', () => {
  const entry = core.readExceptions(file({...ENTRY, cve: 'cve-2021-44228'})).entries[0];
  assert.equal(entry.cve, 'CVE-2021-44228');
  const code = core.readExceptions(file({rule: 'r', path: '.\\src\\A.java', reason: 'r', approvedBy: 'a', expires: '2027-03-31'})).entries[0];
  assert.equal(code.path, 'src/A.java');
  assert.equal(core.normalizePath('file:///src/A.java'), 'src/A.java');
});

test('a date must be a real day', () => {
  for (const bad of ['2027-02-30', '2027-13-01', '2027-1-1', '31-03-2027', '2027-03-31T00:00:00Z', 'soon']) {
    assert.match(problem(file({...ENTRY, expires: bad})), /"expires" must be a date such as 2027-03-31/, bad);
  }
  assert.ok(core.isRealDate('2028-02-29'));
  assert.ok(!core.isRealDate('2027-02-29'));
  assert.ok(core.isRealDate('0099-01-01'));
});

test('the file is taken whole: every entry that is wrong is named, up to ten', () => {
  const bad = Array.from({length: 12}, () => ({...ENTRY, expires: 'x'}));
  const message = problem(file(ENTRY, ...bad));
  assert.match(message, /^cannot be used: exception 2: /);
  assert.equal((message.match(/exception \d+:/g) || []).length, 10);
  assert.match(message, /and 2 more$/);
});

test('the limits are those of fix-first', () => {
  assert.match(problem(file({...ENTRY, reason: 'x'.repeat(1001)})), /"reason" is longer than 1000 characters/);
  assert.equal(core.readExceptions(file({...ENTRY, reason: 'x'.repeat(1000)})).entries.length, 1);
  assert.match(problem(file(...Array.from({length: 5001}, () => ENTRY))), /more than the limit of 5000/);
  assert.match(problem(' '.repeat(1024 * 1024 + 1)), /too large/);
  // The top object is level 1 and the list level 2: eight levels are read, a ninth is refused.
  const nested = (levels) => '{"exceptions": [' + '['.repeat(levels) + ']'.repeat(levels) + ']}';
  assert.match(problem(nested(6)), /exception 1: is not an object/);
  assert.match(problem(nested(7)), /nested deeper than 8 levels/);
  assert.match(problem('{"exceptions": [{"a":'.repeat(1) + '{"a":'.repeat(7) + '1' + '}'.repeat(7) + '}]}'), /nested deeper than 8 levels/);
});

test('text that is not JSON, or not an object with a list, is refused with a message', () => {
  assert.match(problem(''), /not valid JSON/);
  assert.match(problem('{"exceptions": [}'), /not valid JSON/);
  assert.match(problem('{"exceptions": []} x'), /not valid JSON/);
  assert.match(problem('[]'), /must be a JSON object/);
  assert.match(problem('{"exceptions": {}}'), /must have an "exceptions" list/);
  assert.match(problem('{"exceptions": ["x"]}'), /exception 1: is not an object/);
  assert.match(problem("{'exceptions': []}"), /not valid JSON/);
  assert.match(problem('{"exceptions": [], }'), /not valid JSON/);
  assert.match(problem('{"exceptions": ["a\nb"]}'), /not valid JSON/);
});

test('a byte order mark and the escapes of JSON are read', () => {
  const text = '\ufeff{"exceptions": [{"cve": "CVE-2021-44228", "package": "a:b", "reason": "line\\nbreak \\u00e9 \\ud83d\\ude00",'
    + ' "approvedBy": "a", "expires": "2027-03-31"}]}';
  assert.equal(core.readExceptions(text).entries[0].reason, 'line\nbreak \u00e9 \ud83d\ude00');
});

test('a key called __proto__ is an ordinary key and is refused as unknown, not a way to change an entry', () => {
  const text = '{"exceptions": [{"__proto__": {"expires": "2099-01-01"}, "cve": "CVE-2021-44228", "package": "a:b",'
    + ' "reason": "r", "approvedBy": "a", "expires": "2027-03-31"}]}';
  assert.match(problem(text), /unknown key "__proto__"/);
  assert.equal(Object.prototype.expires, undefined);
});

test('what is written is read back as the same entries, and written the same again', () => {
  const entries = core.readExceptions(file(ENTRY, {rule: 'r', path: 'a/b', reason: 'Ünï \u2713 "quoted"', approvedBy: 'a', expires: '2027-01-31'})).entries;
  const text = core.writeExceptions(entries);
  assert.ok(text.endsWith('}\n'));
  assert.deepEqual(core.readExceptions(text).entries, entries);
  assert.equal(core.writeExceptions(core.readExceptions(text).entries), text);
  assert.ok(text.includes('\n      "cve": "CVE-2021-44228",\n      "package"'), 'two spaces, the keys in a fixed order');
  assert.ok(!text.includes('null'), 'a key that is not used is left out');
});

test('an entry from a form treats a blank field as not used, and a file does not', () => {
  const entry = core.checkEntry({...ENTRY, version: '', fingerprint: '  ', rule: '', path: ''}, {blankIsAbsent: true});
  assert.equal(entry.version, null);
  assert.equal(entry.fingerprint, null);
  assert.throws(() => core.checkEntry({...ENTRY, version: ''}, {blankIsAbsent: false}), /"version" is empty/);
  assert.throws(() => core.checkEntry({...ENTRY, reason: ''}, {blankIsAbsent: true}), /has no "reason"/);
});

test('an exception applies through the day it expires and not the day after', () => {
  const entry = {...ENTRY, expires: '2027-01-31'};
  assert.equal(core.stateOf(entry, '2027-01-31'), 'soon');
  assert.equal(core.stateOf(entry, '2027-02-01'), 'expired');
  assert.equal(core.stateOf(entry, '2027-01-17'), 'soon');
  assert.equal(core.stateOf(entry, '2027-01-16'), 'valid');
  assert.equal(core.stateOf({...ENTRY, expires: '2027-03-01'}, '2027-02-28'), 'soon');
  // 2028 has a 29th of February: from the 16th it is 14 days to the 1st of March, from the 15th 15.
  assert.equal(core.stateOf({...ENTRY, expires: '2028-03-01'}, '2028-02-16'), 'soon');
  assert.equal(core.stateOf({...ENTRY, expires: '2028-03-01'}, '2028-02-15'), 'valid');
  assert.equal(core.stateOf({...ENTRY, expires: '2027-03-01'}, '2027-02-15'), 'soon', 'no leap day in 2027');
  assert.throws(() => core.stateOf(entry, ''), core.ReadError);
});

test('the number of days for "expires soon" can be chosen, and a value that makes no sense is refused', () => {
  const entry = {...ENTRY, expires: '2027-03-31'};
  assert.equal(core.stateOf(entry, '2027-03-01', 30), 'soon');
  assert.equal(core.stateOf(entry, '2027-03-01', 29), 'valid');
  assert.equal(core.stateOf(entry, '2027-03-31', 0), 'soon');
  assert.equal(core.stateOf(entry, '2027-04-01', 365), 'expired', 'a long warning never hides an expired entry');
  assert.equal(core.stateOf(entry, '2027-03-01'), 'valid', 'the default is 14 days');
  for (const bad of [-1, 1.5, 3651, NaN, '14']) {
    assert.throws(() => core.stateOf(entry, '2027-03-01', bad), /whole number from 0 to 3650/, String(bad));
  }
});

test('an entry is described in the words fix-first uses in its warnings', () => {
  assert.equal(core.describe(core.checkEntry(ENTRY)), 'cve CVE-2021-44228, package org.example:lib');
  assert.equal(core.describe(core.checkEntry({rule: 'r', path: 'a', reason: 'r', approvedBy: 'a', expires: '2027-03-31'})),
    'rule r, path a');
});

test('invisible and direction-changing characters are found', () => {
  for (const c of ['\u202e', '\u200b', '\u2066', '\u0000', '\u001b', '\ufeff', '\u00ad']) {
    assert.ok(core.hasInvisible('a' + c + 'b'), JSON.stringify(c));
  }
  assert.ok(!core.hasInvisible('Ünï \u2713 text\twith tab'.replace('\t', ' ')));
  assert.ok(core.entryHasInvisible({...core.checkEntry(ENTRY), reason: 'a\u202eb'}));
});

const REPORT = JSON.stringify({
  format: 'fix-first/1', fixFirstVersion: '0.11.0',
  findings: [
    {rank: 1, priority: 'CRITICAL', tool: 'Trivy', ruleId: 'CVE-2021-44228', message: 'm', location: {uri: 'pom.xml', line: 1},
      package: {name: 'org.example:lib', version: '1.0', manifest: 'pom.xml'}, cves: ['CVE-2021-44228'],
      fingerprints: {'fixFirst/v2': 'b'.repeat(64)}},
    {rank: 2, priority: 'HIGH', tool: 'Semgrep', ruleId: 'sqli', message: 'm', location: {uri: './src\\Login.java', line: 5},
      package: null, cves: [], fingerprints: {'fixFirst/v2': 'c'.repeat(64)}},
  ],
});

test('the findings of a report are read with what an exception is made from', () => {
  const report = core.readReport(REPORT);
  assert.equal(report.version, '0.11.0');
  assert.equal(report.findings.length, 2);
  assert.equal(report.findings[0].packageName, 'org.example:lib');
  assert.equal(report.findings[1].packageName, null);
  assert.throws(() => core.readReport('not json'), core.ReadError);
  assert.throws(() => core.readReport('{"runs": []}'), /not a JSON report of fix-first/);
  assert.throws(() => core.readReport('{"format": "fix-first/1"}'), /not a JSON report of fix-first/);
  assert.throws(() => core.readReport('null'), core.ReadError);
});

test('a dependency finding is offered as a CVE in a package first, a code finding as a rule in a file', () => {
  const [dependency, code] = core.readReport(REPORT).findings;
  const first = core.suggestionsFor(dependency);
  assert.deepEqual(first[0].fields, {cve: 'CVE-2021-44228', package: 'org.example:lib'});
  assert.deepEqual(first[1].fields, {cve: 'CVE-2021-44228', package: 'org.example:lib', version: '1.0'});
  assert.ok(first.some((o) => o.fields.fingerprint === 'b'.repeat(64)));
  assert.deepEqual(first[first.length - 1].fields, {cve: 'CVE-2021-44228', package: '*'});
  assert.match(first[first.length - 1].label, /in every package/);
  const second = core.suggestionsFor(code);
  assert.deepEqual(second[0].fields, {rule: 'sqli', path: 'src/Login.java'});
  assert.equal(second.length, 2);
});

test('every suggestion is an entry that fix-first accepts once a reason, an approver and a date are added', () => {
  for (const finding of core.readReport(REPORT).findings) {
    for (const option of core.suggestionsFor(finding)) {
      const entry = core.checkEntry({reason: 'r', approvedBy: 'a', expires: '2027-03-31', ...option.fields}, {blankIsAbsent: true});
      assert.ok(entry, option.label);
    }
  }
});

test('the page does not build HTML, run text as code or reach the network', () => {
  const dir = __dirname;
  const forbidden = [/innerHTML/, /outerHTML/, /insertAdjacentHTML/, /document\.write/, /\beval\s*\(/, /new Function/,
    /\bfetch\s*\(/, /XMLHttpRequest/, /WebSocket/, /sendBeacon/, /EventSource/, /\bimport\s*\(/, /importScripts/,
    /localStorage/, /sessionStorage/, /https?:\/\//];
  for (const name of ['core.js', 'app.js', 'index.html']) {
    const source = fs.readFileSync(path.join(dir, name), 'utf8');
    for (const pattern of forbidden) {
      assert.ok(!pattern.test(source), name + ' has ' + pattern);
    }
  }
  const html = fs.readFileSync(path.join(dir, 'index.html'), 'utf8');
  assert.match(html, /Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'/);
  assert.ok(!/<script(?![^>]*\bsrc=)/.test(html), 'no script written in the page');
  assert.ok(!/\son[a-z]+\s*=/.test(html), 'no event handler attributes');
  assert.ok(!/style\s*=/.test(html), 'no style attribute');
  assert.deepEqual([...html.matchAll(/(?:src|href)="([^"]+)"/g)].map((m) => m[1]).sort(), ['app.js', 'core.js', 'style.css']);
});

// ---- the files that the tests of fix-first read too ----

const CORPUS = path.join(__dirname, '..', '..', 'src', 'test', 'resources', 'exceptions-corpus');

/** What the page does with the bytes of a file: UTF-8 or nothing, then the rules of fix-first. */
function readBytes(bytes) {
  return core.readExceptions(core.decodeUtf8(new Uint8Array(bytes)));
}

test('every file that fix-first is tested with is accepted or refused here as its name says', () => {
  const names = fs.readdirSync(CORPUS).filter((name) => name.endsWith('.json')).sort();
  assert.ok(names.length >= 20, 'the corpus has files to read');
  for (const name of names) {
    const bytes = fs.readFileSync(path.join(CORPUS, name));
    if (name.startsWith('ok-')) {
      assert.doesNotThrow(() => readBytes(bytes), name);
    } else {
      assert.ok(name.startsWith('bad-'), name + ' starts with ok- or bad-');
      assert.throws(() => readBytes(bytes), core.ReadError, name);
    }
  }
});

test('bytes that are not UTF-8 are an error and are not read with a replacement character', () => {
  assert.throws(() => core.decodeUtf8(new Uint8Array([0x61, 0xff, 0x62])), core.ReadError);
  assert.equal(core.decodeUtf8(new Uint8Array([0x61, 0xc3, 0xa9])), 'a\u00e9');
});

test('strip removes what Java removes: U+001C yes, a no-break space and a byte order mark no', () => {
  assert.equal(core.strip('\u001c a \u2003'), 'a');
  assert.equal(core.strip('\u00a0a'), '\u00a0a');
  assert.equal(core.strip('\ufeffa'), '\ufeffa');
  assert.equal(core.strip('\u2007a'), '\u2007a');
});

test('a text of nothing that can be seen is blank and a text with one letter is not', () => {
  for (const blank of ['\u200b', '\u00a0', ' \u202e\u2066 ', '\u3164', '\u2800', '\u{e0041}\u{e0042}', '\u001c']) {
    assert.equal(core.isBlank(blank), true, JSON.stringify(blank));
  }
  assert.equal(core.isBlank('\u200bx'), false);
});

test('a path that starts with file: and not file:// is kept as written, as fix-first keeps it', () => {
  assert.equal(core.normalizePath('file:a/b.java'), 'file:a/b.java');
  assert.equal(core.normalizePath('FILE:///a/b.java'), 'a/b.java');
  assert.equal(core.normalizePath('.\\src\\A.java'), 'src/A.java');
});

test('a file over the limits of fix-first is not written, as it would not be read there', () => {
  const many = Array.from({length: 5001}, (_, i) => ({...ENTRY, fingerprint: null, ticket: 'T-' + i}));
  const entries = many.map((e) => core.checkEntry(e, {blankIsAbsent: true}));
  assert.throws(() => core.writeExceptions(entries), /cannot be saved/);
  const big = core.checkEntry({...ENTRY, reason: 'x'.repeat(1000)}, {blankIsAbsent: true});
  assert.throws(() => core.writeExceptions(Array.from({length: 1200}, () => big)), /cannot be saved/);
});

test('what the page writes for an ordinary list is read back unchanged', () => {
  const entries = [core.checkEntry(ENTRY, {blankIsAbsent: true})];
  assert.deepEqual(core.readExceptions(core.writeExceptions(entries)).entries, entries);
});

test('a report with a finding that is not an object is a ReadError and not a TypeError', () => {
  for (const bad of [null, 1, 'x', []]) {
    assert.throws(() => core.readReport(JSON.stringify({format: 'fix-first/1', findings: [bad]})), core.ReadError);
  }
});

test('an invisible character in any shown part of a finding is noticed', () => {
  const finding = {priority: 'HIGH', tool: 'Trivy', ruleId: 'CVE-2021-44228', uri: 'pom.xml',
    packageName: 'a:b', packageVersion: '1.0', cves: ['CVE-2021-44228']};
  assert.equal(core.findingHasInvisible(finding), false);
  for (const key of ['priority', 'tool', 'ruleId', 'uri', 'packageName', 'packageVersion']) {
    assert.equal(core.findingHasInvisible({...finding, [key]: 'a\u202eb'}), true, key);
  }
  assert.equal(core.findingHasInvisible({...finding, cves: ['CVE-2021-1\u200b']}), true);
  assert.equal(core.hasInvisible('a\u3164b'), true);
  assert.equal(core.hasInvisible('a\u{e0041}b'), true);
});
