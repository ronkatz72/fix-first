/*
 * The page of the exceptions editor (#97). Everything that comes from a file is put in the page
 * with textContent or a text node, never as HTML: a reason or a scanner's message can contain
 * anything. The rules for reading and checking are in core.js.
 */
(function () {
  'use strict';

  const core = window.ExceptionsCore;
  const MAX_FINDINGS_SHOWN = 200;
  const FIELDS = [
    {key: 'cve', label: 'CVE', hint: 'Such as CVE-2021-44228. Needs a package.'},
    {key: 'package', label: 'Package', hint: 'As the scanner names it, or * for every package. Needs a CVE.'},
    {key: 'version', label: 'Version', hint: 'Optional. Only this version of the package.'},
    {key: 'fingerprint', label: 'Fingerprint', hint: 'The fixFirst/v2 value of one finding in a report.'},
    {key: 'rule', label: 'Rule', hint: "The scanner's rule. Needs a path."},
    {key: 'path', label: 'Path', hint: 'The file, with forward slashes. Needs a rule.'},
    {key: 'reason', label: 'Reason', hint: 'Why the finding is accepted.', area: true, required: true},
    {key: 'approvedBy', label: 'Approved by', hint: 'A name. The review of the change is what stands behind it.', required: true},
    {key: 'expires', label: 'Expires', hint: 'The last day it applies.', date: true, required: true},
    {key: 'ticket', label: 'Ticket', hint: 'Optional.'},
  ];

  const state = {
    entries: [],
    fileName: 'exceptions.json',
    handle: null,
    savedText: null,    // what the file held when it was opened or last written, to see a change on disk
    opened: false,
    dirty: false,
    editing: null,      // null: closed, -1: a new entry, else the index being edited
    removing: null,     // the index that is waiting for a second click
    findings: null,
    fieldInputs: {},
  };

  const $ = (id) => document.getElementById(id);

  /** Makes an element. Children are text or elements; text is never read as HTML. */
  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [name, value] of Object.entries(props || {})) {
      if (name === 'className') {
        node.className = value;
      } else if (name === 'onclick' || name === 'onchange' || name === 'oninput') {
        node[name] = value;
      } else if (value !== false && value !== null && value !== undefined) {
        node.setAttribute(name, value === true ? '' : String(value));
      }
    }
    for (const child of children.flat()) {
      if (child === null || child === undefined || child === false) {
        continue;
      }
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  /** A value from a file, isolated from the text around it, so that a direction mark in it cannot reorder the page. */
  function isolated(value) {
    return el('bdi', null, value === null || value === undefined ? '' : String(value));
  }

  function invisibleBadge(title) {
    return el('span', {className: 'badge invisible', title: title || 'An invisible or direction-changing character'},
      'invisible characters');
  }

  /** The text of a file as UTF-8, or a ReadError that says it is not. */
  async function readText(file) {
    return core.decodeUtf8(new Uint8Array(await file.arrayBuffer()));
  }

  function showError(node, message) {
    node.textContent = message || '';
    node.hidden = !message;
  }

  function today() {
    return $('today').value;
  }

  /** The number of days for "expires soon"; a value that is not a whole number gives 14. */
  function soonDays() {
    const text = $('soon-days').value.trim();
    const days = /^[0-9]{1,4}$/.test(text) ? Number(text) : core.SOON_DAYS;
    return days <= 3650 ? days : core.SOON_DAYS;
  }

  function markDirty() {
    state.dirty = true;
    state.opened = true;
    render();
  }

  // ---- the list of exceptions ----

  function isSoon(entry) {
    try {
      return core.stateOf(entry, today(), soonDays()) === 'soon';
    } catch (e) {
      return false;
    }
  }

  function stateBadge(entry) {
    let day;
    try {
      day = core.stateOf(entry, today(), soonDays());
    } catch (e) {
      return el('span', {className: 'badge'}, 'no date');
    }
    const labels = {valid: 'valid', soon: 'expires soon', expired: 'expired'};
    return el('span', {className: 'badge ' + day}, labels[day]);
  }

  function renderSummary() {
    const counts = {valid: 0, soon: 0, expired: 0};
    let known = true;
    for (const entry of state.entries) {
      try {
        counts[core.stateOf(entry, today(), soonDays())]++;
      } catch (e) {
        known = false;
      }
    }
    $('summary').textContent = state.entries.length === 0 ? 'No exceptions.'
      : !known ? state.entries.length + ' exceptions. Choose a date to see which are valid.'
        : state.entries.length + (state.entries.length === 1 ? ' exception: ' : ' exceptions: ')
          + counts.valid + ' valid, ' + counts.soon + ' ending within ' + soonDays() + ' days, '
          + counts.expired + ' expired.';
  }

  function renderEntries() {
    const box = $('entries');
    box.replaceChildren();
    if (state.entries.length === 0) {
      box.appendChild(el('p', {className: 'empty'}, 'Open a file, or add the first exception.'));
      return;
    }
    const head = el('tr', null, ...['State', 'Finds', 'Reason', 'Approved by', 'Expires', 'Ticket', '']
      .map((name) => el('th', {scope: 'col'}, name)));
    // The position in the file stays the entry's number when some are hidden.
    const shown = state.entries.map((entry, index) => ({entry, index}))
      .filter(({entry}) => !$('only-soon').checked || isSoon(entry));
    if (shown.length === 0) {
      box.appendChild(el('p', {className: 'empty'}, 'No exception expires within ' + soonDays() + ' days.'));
      return;
    }
    const rows = shown.map(({entry, index}) => {
      const confirming = state.removing === index;
      return el('tr', null,
        el('td', null, stateBadge(entry)),
        el('td', {className: 'wrap'}, isolated(core.describe(entry)),
          core.entryHasInvisible(entry) ? invisibleBadge() : null),
        el('td', {className: 'wrap'}, isolated(entry.reason)),
        el('td', {className: 'wrap'}, isolated(entry.approvedBy)),
        el('td', {className: 'nowrap'}, isolated(entry.expires)),
        el('td', {className: 'wrap'}, isolated(entry.ticket)),
        el('td', null,
          el('button', {type: 'button', onclick: () => openEditor(index)}, 'Edit'), ' ',
          confirming
            ? [el('button', {type: 'button', className: 'danger', onclick: () => removeEntry(index)}, 'Remove it'), ' ',
              el('button', {type: 'button', onclick: () => { state.removing = null; render(); }}, 'Keep')]
            : el('button', {type: 'button', className: 'danger',
              onclick: () => { state.removing = index; render(); }}, 'Remove')));
    });
    box.appendChild(el('table', null, el('thead', null, head), el('tbody', null, ...rows)));
  }

  function removeEntry(index) {
    state.entries.splice(index, 1);
    state.removing = null;
    if (state.editing !== null) {
      closeEditor();
    }
    markDirty();
  }

  // ---- the form of one exception ----

  function openEditor(index, entry, suggestions) {
    state.editing = index;
    const values = entry || (index >= 0 ? state.entries[index] : {});
    state.fieldInputs = {};
    const grid = $('fields');
    grid.replaceChildren();
    for (const field of FIELDS) {
      const id = 'field-' + field.key;
      const attributes = {id, 'aria-required': field.required ? 'true' : null};
      const input = field.area
        ? el('textarea', {...attributes, rows: 3})
        : el('input', {...attributes, type: field.date ? 'date' : 'text', autocomplete: 'off', spellcheck: 'false'});
      input.value = values[field.key] === null || values[field.key] === undefined ? '' : values[field.key];
      state.fieldInputs[field.key] = input;
      const warning = el('span', {className: 'warning', role: 'status'});
      const check = () => {
        warning.textContent = core.hasInvisible(input.value)
          ? 'This has an invisible or direction-changing character. Remove it unless you put it there on purpose.' : '';
      };
      input.addEventListener('input', check);
      check();
      grid.appendChild(el('div', {className: field.area ? 'full' : null},
        el('label', {for: id}, field.label,
          field.required ? el('span', {className: 'required'}, ' required') : null),
        input, el('span', {className: 'hint'}, field.hint), warning));
    }
    const box = $('suggestions');
    box.replaceChildren();
    if (suggestions && suggestions.length > 0) {
      box.appendChild(el('p', null, 'Which findings should it accept?'));
      suggestions.forEach((option, i) => {
        const radio = el('input', {type: 'radio', name: 'suggestion', checked: i === 0,
          onchange: () => applySuggestion(option)});
        box.appendChild(el('label', {className: 'suggestion'}, radio, ' ', option.label));
      });
      applySuggestion(suggestions[0]);
    }
    $('h-editor').textContent = index >= 0 ? 'Edit the exception' : 'New exception';
    showErrors([]);
    $('editor').hidden = false;
    $('editor').scrollIntoView({block: 'nearest'});
    state.fieldInputs.reason.focus();
  }

  function applySuggestion(option) {
    for (const key of core.SELECTOR_KEYS) {
      state.fieldInputs[key].value = option.fields[key] === undefined ? '' : option.fields[key];
    }
  }

  function closeEditor() {
    state.editing = null;
    $('editor').hidden = true;
  }

  function showErrors(messages) {
    const list = $('entry-errors');
    list.replaceChildren(...messages.map((m) => el('li', null, m)));
  }

  function applyEntry() {
    const raw = {};
    for (const field of FIELDS) {
      raw[field.key] = state.fieldInputs[field.key].value;
    }
    let entry;
    try {
      entry = core.checkEntry(raw, {blankIsAbsent: true});
    } catch (e) {
      if (!(e instanceof core.ReadError)) {
        throw e;
      }
      showErrors(['This exception ' + e.message + '.']);
      return;
    }
    if (state.editing >= 0) {
      state.entries[state.editing] = entry;
    } else {
      state.entries.push(entry);
    }
    closeEditor();
    markDirty();
  }

  // ---- the file ----

  async function pickFile(input) {
    if (window.showOpenFilePicker) {
      try {
        const [handle] = await window.showOpenFilePicker({
          multiple: false, types: [{description: 'JSON', accept: {'application/json': ['.json']}}]});
        return {file: await handle.getFile(), handle};
      } catch (e) {
        if (e && e.name === 'AbortError') {
          return null;
        }
        throw e;
      }
    }
    input.click();
    return null;
  }

  async function loadExceptions(file, handle) {
    showError($('file-error'), '');
    if (file.size > core.MAX_BYTES) {
      showError($('file-error'), file.name + ' is too large (limit ' + core.MAX_BYTES + ' bytes).');
      return;
    }
    try {
      const text = await readText(file);
      const parsed = core.readExceptions(text);
      state.entries = parsed.entries;
      state.savedText = text;
      state.fileName = file.name;
      state.handle = handle || null;
      state.opened = true;
      state.dirty = false;
      state.removing = null;
      closeEditor();
      render();
    } catch (e) {
      if (!(e instanceof core.ReadError)) {
        throw e;
      }
      // Nothing is opened: an editor that skipped what it could not read would lose it on save.
      showError($('file-error'), file.name + ' ' + e.message + '. The file was not opened.');
    }
  }

  function confirmDiscard() {
    return !state.dirty || window.confirm('There are changes that are not saved. Leave them out?');
  }

  async function onOpenFile() {
    if (!confirmDiscard()) {
      return;
    }
    const picked = await pickFile($('file-input'));
    if (picked) {
      await loadExceptions(picked.file, picked.handle);
    }
  }

  function onNewFile() {
    if (!confirmDiscard()) {
      return;
    }
    state.entries = [];
    state.fileName = 'exceptions.json';
    state.handle = null;
    state.savedText = null;
    state.opened = true;
    state.dirty = false;
    state.removing = null;
    closeEditor();
    showError($('file-error'), '');
    render();
  }

  function download(content) {
    const url = URL.createObjectURL(new Blob([content], {type: 'application/json'}));
    const link = el('a', {href: url, download: state.fileName});
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  /** True when the file on disk is no longer what this page opened or wrote last. */
  async function changedOnDisk() {
    if (!state.handle || state.savedText === null) {
      return false;
    }
    try {
      return (await readText(await state.handle.getFile())) !== state.savedText;
    } catch (e) {
      return true;
    }
  }

  async function onSave() {
    showError($('file-error'), '');
    let content;
    try {
      content = core.writeExceptions(state.entries);
    } catch (e) {
      if (!(e instanceof core.ReadError)) {
        throw e;
      }
      showError($('file-error'), 'The file ' + e.message + '.');
      return;
    }
    try {
      if (await changedOnDisk()) {
        showError($('file-error'), state.fileName + ' has changed on disk since it was opened here, so nothing was'
          + ' written. Use Download to keep your changes, and open the file again.');
        return;
      }
      if (!state.handle && window.showSaveFilePicker) {
        state.handle = await window.showSaveFilePicker({suggestedName: state.fileName,
          types: [{description: 'JSON', accept: {'application/json': ['.json']}}]});
        state.fileName = state.handle.name;
      }
      if (state.handle) {
        const writable = await state.handle.createWritable();
        await writable.write(content);
        await writable.close();
        state.savedText = content;
        state.dirty = false;
        render();
        return;
      }
    } catch (e) {
      if (e && e.name === 'AbortError') {
        return;
      }
      showError($('file-error'), 'The file could not be written (' + (e && e.name ? e.name : 'error')
        + '). Use Download and copy the file into place.');
      return;
    }
    download(content);
    state.dirty = false;
    render();
  }

  function onDownload() {
    let content;
    try {
      content = core.writeExceptions(state.entries);
    } catch (e) {
      if (!(e instanceof core.ReadError)) {
        throw e;
      }
      showError($('file-error'), 'The file ' + e.message + '.');
      return;
    }
    showError($('file-error'), '');
    download(content);
    state.dirty = false;
    render();
  }

  // ---- the report ----

  async function loadReport(file) {
    showError($('report-error'), '');
    try {
      const report = core.readReport(await readText(file));
      state.findings = report.findings;
      $('report-status').textContent = file.name + ': ' + report.findings.length
        + (report.findings.length === 1 ? ' finding' : ' findings')
        + (report.version ? ', made by fix-first ' + report.version : '');
      $('report-tools').hidden = false;
      renderFindings();
    } catch (e) {
      if (!(e instanceof core.ReadError)) {
        throw e;
      }
      state.findings = null;
      $('report-tools').hidden = true;
      showError($('report-error'), file.name + ': ' + e.message);
    }
  }

  async function onOpenReport() {
    const picked = await pickFile($('report-input'));
    if (picked) {
      await loadReport(picked.file);
    }
  }

  function renderFindings() {
    const box = $('findings');
    box.replaceChildren();
    if (state.findings === null) {
      return;
    }
    const needle = $('filter').value.trim().toLowerCase();
    const matching = state.findings.filter((f) => needle === '' || [f.tool, f.ruleId, f.uri, f.packageName,
      f.priority, f.cves.join(' ')].join('\n').toLowerCase().includes(needle));
    if (matching.length === 0) {
      box.appendChild(el('p', {className: 'empty'}, 'No finding matches.'));
      return;
    }
    const head = el('tr', null, ...['#', 'Priority', 'Finding', 'Where', '']
      .map((name) => el('th', {scope: 'col'}, name)));
    const rows = matching.slice(0, MAX_FINDINGS_SHOWN).map((f) => el('tr', null,
      el('td', null, String(f.rank)),
      el('td', null, isolated(f.priority)),
      el('td', {className: 'wrap'}, isolated('[' + f.tool + '] ' + f.ruleId
        + (f.cves.length > 0 && f.cves.join(' ') !== f.ruleId ? ' (' + f.cves.join(', ') + ')' : '')),
        core.findingHasInvisible(f) ? invisibleBadge() : null),
      el('td', {className: 'wrap'}, isolated((f.packageName === null ? '' : f.packageName
        + (f.packageVersion === null ? '' : ' ' + f.packageVersion) + ', ')
        + f.uri + (f.line > 0 ? ':' + f.line : ''))),
      el('td', null, el('button', {type: 'button', onclick: () => addFromFinding(f)}, 'Add exception'))));
    box.appendChild(el('table', null, el('thead', null, head), el('tbody', null, ...rows)));
    if (matching.length > MAX_FINDINGS_SHOWN) {
      box.appendChild(el('p', {className: 'hint'}, 'Showing the first ' + MAX_FINDINGS_SHOWN + ' of '
        + matching.length + '. Use the filter to find the others.'));
    }
  }

  function addFromFinding(finding) {
    state.opened = true;
    openEditor(-1, null, core.suggestionsFor(finding));
    render();
  }

  // ---- the page ----

  function render() {
    renderSummary();
    renderEntries();
    $('save').disabled = !state.opened;
    $('download').disabled = !state.opened;
    $('file-status').textContent = state.opened
      ? state.fileName + ', ' + state.entries.length + (state.entries.length === 1 ? ' exception' : ' exceptions')
        + (state.dirty ? ', changes not saved' : '')
      : 'No file open.';
  }

  function start() {
    $('today').value = new Date().toISOString().slice(0, 10);
    $('today').addEventListener('change', render);
    $('soon-days').addEventListener('input', render);
    $('only-soon').addEventListener('change', render);
    $('open-file').addEventListener('click', onOpenFile);
    $('new-file').addEventListener('click', onNewFile);
    $('save').addEventListener('click', onSave);
    $('download').addEventListener('click', onDownload);
    $('add-entry').addEventListener('click', () => { state.opened = true; openEditor(-1); render(); });
    $('apply-entry').addEventListener('click', applyEntry);
    $('cancel-entry').addEventListener('click', closeEditor);
    $('open-report').addEventListener('click', onOpenReport);
    $('filter').addEventListener('input', renderFindings);
    $('file-input').addEventListener('change', async (event) => {
      const file = event.target.files[0];
      event.target.value = '';
      if (file && confirmDiscard()) {
        await loadExceptions(file, null);
      }
    });
    $('report-input').addEventListener('change', async (event) => {
      const file = event.target.files[0];
      event.target.value = '';
      if (file) {
        await loadReport(file);
      }
    });
    window.addEventListener('beforeunload', (event) => {
      if (state.dirty) {
        event.preventDefault();
        event.returnValue = '';
      }
    });
    render();
  }

  start();
})();
