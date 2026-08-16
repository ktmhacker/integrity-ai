/* Integrity AI frontend.
 *
 * Two security-relevant conventions run through this file:
 *
 * 1. Nothing from the server is ever assigned to innerHTML. Every value goes in
 *    via textContent, so a company name containing markup renders as text and
 *    cannot execute. Combined with the CSP (script-src 'self', no
 *    unsafe-inline), that closes the reflected-XSS path.
 * 2. The JWT is held in a module-scoped variable, not localStorage or a
 *    cookie. It dies with the tab, and script on the page cannot read it out of
 *    a storage API.
 */

'use strict';

let token = null;
let session = { username: null, role: null };

/* ---------------------------------------------------------------- helpers */

const $ = (id) => document.getElementById(id);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

function field(term, value) {
  const wrap = el('div', 'fact');
  wrap.append(el('dt', null, term), el('dd', null, value));
  return wrap;
}

function money(value) {
  return 'INR ' + Number(value).toLocaleString('en-IN');
}

function formatDate(value) {
  if (!value) return '—';
  return new Date(value).toLocaleDateString('en-IN', {
    year: 'numeric', month: 'short', day: 'numeric',
  });
}

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers);
  if (options.body) headers['Content-Type'] = 'application/json';
  if (token) headers['Authorization'] = `Bearer ${token}`;

  const response = await fetch(path, Object.assign({}, options, { headers }));
  let payload = null;
  try {
    payload = await response.json();
  } catch (_) {
    payload = null;
  }
  if (!response.ok) {
    const error = new Error('request failed');
    error.status = response.status;
    error.payload = payload;
    throw error;
  }
  return payload;
}

/** Pull a readable message out of FastAPI's several error shapes. */
function errorMessage(error) {
  const detail = error.payload && error.payload.detail;
  if (!detail) return `Request failed (${error.status || 'network'}).`;
  if (typeof detail === 'string') return detail;
  if (detail.message) return detail.message;
  return 'Request failed.';
}

function violationsOf(error) {
  const detail = error.payload && error.payload.detail;
  return (detail && detail.violations) || [];
}

/* ------------------------------------------------------------------ views */

function showView(name) {
  document.querySelectorAll('.tab').forEach((tab) => {
    tab.classList.toggle('active', tab.dataset.view === name);
  });
  document.querySelectorAll('.view').forEach((view) => {
    view.hidden = view.id !== `view-${name}`;
  });
  if (name === 'audit' && token) loadAudit();
}

/* Views that need a session. The security demo deliberately does not - it is
 * the opener, and it exposes nothing but ciphertext and rejected payloads. */
const AUTHENTICATED_VIEWS = ['screen', 'verify', 'audit'];

function applySession(targetView) {
  const signedIn = Boolean(token);
  $('login-panel').hidden = signedIn;
  $('signout').hidden = !signedIn;
  $('session-label').textContent = signedIn
    ? `${session.username} · ${session.role}`
    : 'Not signed in';

  // Signed out, the tabs that need a session are visibly unavailable rather
  // than opening onto an empty panel.
  document.querySelectorAll('.tab').forEach((tab) => {
    tab.disabled = !signedIn && AUTHENTICATED_VIEWS.includes(tab.dataset.view);
  });

  showView(targetView || (signedIn ? 'screen' : 'security'));
}

/* ------------------------------------------------------------------ login */

$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const errorBox = $('login-error');
  errorBox.hidden = true;

  try {
    const result = await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        username: $('username').value,
        password: $('password').value,
      }),
    });
    token = result.access_token;
    session = { username: result.username, role: result.role };
    $('password').value = '';
    applySession('screen');
  } catch (error) {
    errorBox.textContent =
      error.status === 429
        ? 'Too many attempts. Wait a minute and try again.'
        : errorMessage(error);
    errorBox.hidden = false;
  }
});

$('signout').addEventListener('click', () => {
  token = null;
  session = { username: null, role: null };
  clear($('results'));
  $('detail').hidden = true;
  applySession('security');
});

document.querySelectorAll('.tab').forEach((tab) => {
  tab.addEventListener('click', () => showView(tab.dataset.view));
});

/* ------------------------------------------------------- tender screening */

/* The seeded cartel, by company name. Names are stable; CINs encode the
 * incorporation year and are derived at seed time, so they are resolved
 * through the search API rather than hardcoded here. */
const DEMO_TENDER = {
  ref: 'NHAI/2026/117',
  estimate: 50000000,
  bids: [
    { name: 'Silverline Roadways', amount: 33500000 },
    { name: 'Greystone Contractors', amount: 34000000 },
    { name: 'Pinnacle Earthmovers', amount: 34200000 },
    { name: 'Deccan Highways', amount: 47800000 },
  ],
};

function addBidRow(cin = '', amount = '') {
  const row = el('div', 'bid-row');

  const cinInput = el('input');
  cinInput.type = 'text';
  cinInput.placeholder = 'CIN, e.g. U45203DL2026PTC556001';
  cinInput.setAttribute('aria-label', 'Bidder CIN');
  cinInput.value = cin;
  cinInput.dataset.role = 'cin';

  const amountInput = el('input');
  amountInput.type = 'number';
  amountInput.min = '1';
  amountInput.placeholder = 'Bid amount (INR)';
  amountInput.setAttribute('aria-label', 'Bid amount');
  amountInput.value = amount;
  amountInput.dataset.role = 'amount';

  const remove = el('button', 'ghost', '×');
  remove.type = 'button';
  remove.title = 'Remove bidder';
  remove.addEventListener('click', () => row.remove());

  row.append(cinInput, amountInput, remove);
  $('bid-rows').appendChild(row);
  return row;
}

$('add-bid').addEventListener('click', () => addBidRow());

$('load-demo').addEventListener('click', async () => {
  const status = $('screen-status');
  status.textContent = 'Resolving seeded bidders…';
  try {
    const resolved = await Promise.all(
      DEMO_TENDER.bids.map(async (bid) => {
        const data = await api(
          `/api/companies/search?q=${encodeURIComponent(bid.name)}`
        );
        return { cin: data.results.length ? data.results[0].cin : '', amount: bid.amount };
      })
    );
    $('tender-ref').value = DEMO_TENDER.ref;
    $('estimated-value').value = DEMO_TENDER.estimate;
    clear($('bid-rows'));
    resolved.forEach((bid) => addBidRow(bid.cin, bid.amount));
    status.textContent = `Loaded ${resolved.length} seeded bidders. Press “Run screening”.`;
  } catch (error) {
    status.textContent = '';
    renderViolations($('screen-violations'), error);
  }
});

$('screen-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const status = $('screen-status');
  const violationBox = $('screen-violations');
  violationBox.hidden = true;
  $('screen-results').hidden = true;

  const bids = [];
  $('bid-rows').querySelectorAll('.bid-row').forEach((row) => {
    const cin = row.querySelector('[data-role=cin]').value.trim();
    const amount = row.querySelector('[data-role=amount]').value.trim();
    if (cin) {
      const bid = { cin };
      if (amount) bid.amount = Number(amount);
      bids.push(bid);
    }
  });

  if (bids.length === 0) {
    status.textContent = '';
    renderViolations(violationBox, {
      payload: { detail: { message: 'Add at least one bidder with a CIN.' } },
    });
    return;
  }

  const body = { bids };
  const ref = $('tender-ref').value.trim();
  const estimate = $('estimated-value').value.trim();
  if (ref) body.tender_ref = ref;
  if (estimate) body.estimated_value = Number(estimate);

  status.textContent = 'Screening…';
  try {
    const result = await api('/api/screen', {
      method: 'POST',
      body: JSON.stringify(body),
    });
    status.textContent = '';
    renderScreenResults(result);
  } catch (error) {
    status.textContent = '';
    renderViolations(violationBox, error);
  }
});

function reasonList(reasons) {
  const list = el('ul', 'flags');
  reasons.forEach((reason) => {
    const item = el('li', reason.severity);
    const head = el('div', 'flag-title');
    head.append(
      el('span', null, reason.title),
      el('span', `sev sev-${reason.severity}`, reason.severity)
    );
    item.append(head, el('div', 'flag-detail', reason.detail));
    if (reason.bidders && reason.bidders.length > 1) {
      item.appendChild(
        el('div', 'flag-detail linked', `Linked bidders: ${reason.bidders.join(', ')}`)
      );
    }
    item.appendChild(el('code', 'rule-code', reason.code));
    list.appendChild(item);
  });
  return list;
}

function renderScreenResults(result) {
  const panel = $('screen-results');
  clear(panel);
  panel.hidden = false;

  const head = el('div', 'detail-head');
  const title = el('div');
  title.append(
    el('h2', null, result.tender_ref ? `Tender ${result.tender_ref}` : 'Screening result'),
    el('div', 'muted', result.summary)
  );
  head.append(
    title,
    el('span', `badge ${result.band.toLowerCase()}`, `${result.band} risk · ${result.score}`)
  );
  panel.appendChild(head);

  if (result.tender_reasons.length) {
    panel.appendChild(el('h3', null, 'Cross-bidder findings'));
    panel.appendChild(el('p', 'muted',
      'These are only visible when bidders are compared with each other — the ' +
      'signals a per-company check cannot see.'));
    panel.appendChild(reasonList(result.tender_reasons));
  }

  panel.appendChild(el('h3', null, 'Bidders'));
  result.bidders.forEach((bidder) => {
    const card = el('div', `probe band-${bidder.band.toLowerCase()}`);
    const row = el('div', 'detail-head');
    const left = el('div');
    left.append(
      el('div', 'name', bidder.name || 'Not in registry'),
      el('div', 'cin', bidder.cin)
    );
    const right = el('div', 'bidder-meta');
    if (bidder.amount !== null && bidder.amount !== undefined) {
      right.appendChild(el('div', 'amount', money(bidder.amount)));
    }
    right.appendChild(
      el('span', `badge ${bidder.band.toLowerCase()}`, `${bidder.band} · ${bidder.score}`)
    );
    row.append(left, right);
    card.appendChild(row);

    if (bidder.reasons.length) {
      card.appendChild(reasonList(bidder.reasons));
    } else {
      card.appendChild(el('p', 'muted', 'No adverse findings against this bidder.'));
    }
    panel.appendChild(card);
  });
}

// Start with a couple of empty rows so the form is usable immediately.
addBidRow();
addBidRow();

/* ----------------------------------------------------------------- search */

$('search-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const status = $('search-status');
  const violationBox = $('violations');
  violationBox.hidden = true;
  clear($('results'));
  $('detail').hidden = true;
  status.textContent = 'Searching…';

  try {
    const data = await api(
      `/api/companies/search?q=${encodeURIComponent($('search-input').value)}`
    );
    status.textContent = `${data.count} match${data.count === 1 ? '' : 'es'} for “${data.query}”`;
    renderResults(data.results);
  } catch (error) {
    status.textContent = '';
    renderViolations(violationBox, error);
  }
});

function renderViolations(box, error) {
  clear(box);
  box.append(el('strong', null, errorMessage(error)));
  const violations = violationsOf(error);
  if (violations.length) {
    const list = el('ul');
    violations.forEach((v) => {
      const item = el('li');
      item.append(el('code', null, v.rule), document.createTextNode(` — ${v.detail}`));
      list.appendChild(item);
    });
    box.appendChild(list);
  }
  box.hidden = false;
}

function renderResults(results) {
  const list = $('results');
  clear(list);
  results.forEach((company) => {
    const item = el('li');
    const left = el('div');
    left.append(el('div', 'name', company.name), el('div', 'cin', company.cin));
    const button = el('button', 'ghost', 'Verify');
    button.addEventListener('click', () => loadDetail(company.cin));
    item.append(left, button);
    list.appendChild(item);
  });
}

/* ----------------------------------------------------------------- detail */

async function loadDetail(cin) {
  const panel = $('detail');
  clear(panel);
  panel.hidden = false;
  panel.appendChild(el('p', 'muted', 'Loading…'));

  try {
    const company = await api(`/api/companies/${encodeURIComponent(cin)}`);
    renderDetail(panel, company);
  } catch (error) {
    clear(panel);
    panel.appendChild(el('p', 'error', errorMessage(error)));
  }
}

function renderDetail(panel, company) {
  clear(panel);

  const head = el('div', 'detail-head');
  const title = el('div');
  title.append(el('h2', null, company.name), el('div', 'cin', company.cin));
  const band = el('span', `badge ${company.risk_band}`,
    company.risk_band === 'clear'
      ? 'No flags'
      : `${company.risk_band} risk · ${company.risk_score}`);
  head.append(title, band);
  panel.appendChild(head);

  if (company.is_blacklisted && company.blacklist_reason) {
    const warning = el('div', 'violations');
    warning.append(
      el('strong', null, 'Debarred from public procurement'),
      el('div', null, company.blacklist_reason)
    );
    panel.appendChild(warning);
  }

  const facts = el('div', 'facts');
  facts.append(
    field('Registry status', company.status),
    field('Incorporated', formatDate(company.incorporation_date)),
    field('State', company.registered_state),
    field('Paid-up capital', money(company.paid_up_capital)),
    field('Authorised capital', money(company.authorised_capital)),
    field('Last annual filing', formatDate(company.last_filing_date)),
    field('Registered address', company.registered_address),
    field('Directors on record', company.director_count)
  );
  panel.appendChild(facts);

  panel.appendChild(el('h3', null, 'Risk findings'));
  if (company.risk_flags.length === 0) {
    panel.appendChild(el('p', 'muted', 'No adverse findings against this bidder.'));
  } else {
    const list = el('ul', 'flags');
    company.risk_flags.forEach((flag) => {
      const item = el('li', flag.severity);
      item.append(
        el('div', 'flag-title', flag.title),
        el('div', 'flag-detail', flag.detail)
      );
      list.appendChild(item);
    });
    panel.appendChild(list);
  }

  panel.appendChild(el('h3', null, 'Directors'));
  panel.appendChild(el('p', 'muted',
    'Personal data is encrypted at rest and redacted by default. Revealing it ' +
    'requires the officer role and writes an audit record.'));
  panel.appendChild(directorTable(company.directors));

  const reveal = el('button', 'primary', 'Reveal director PII (audited)');
  if (session.role !== 'officer') {
    reveal.disabled = true;
    reveal.textContent = `Officer role required (you are ${session.role})`;
  }
  reveal.addEventListener('click', () => revealPii(panel, company.cin, reveal));
  panel.appendChild(reveal);
}

function directorTable(directors) {
  const wrap = el('div', 'table-wrap');
  const table = el('table');

  const head = el('tr');
  ['Name', 'DIN', 'Residential address', 'Appointed', 'Other directorships', 'Status']
    .forEach((label) => head.appendChild(el('th', null, label)));
  table.appendChild(head);

  directors.forEach((director) => {
    const row = el('tr');
    const redacted = !director.pii_visible;

    row.appendChild(el('td', redacted ? 'redacted' : null, director.full_name));
    row.appendChild(el('td', redacted ? 'redacted' : null, director.din));
    row.appendChild(el('td', redacted ? 'redacted' : null, director.residential_address));
    row.appendChild(el('td', null, formatDate(director.appointed_on)));
    row.appendChild(el('td', null, director.other_directorships));
    row.appendChild(el('td', null, director.is_disqualified ? 'Disqualified' : 'Active'));
    table.appendChild(row);
  });

  wrap.appendChild(table);
  return wrap;
}

async function revealPii(panel, cin, button) {
  button.disabled = true;
  button.textContent = 'Decrypting…';
  try {
    const directors = await api(`/api/companies/${encodeURIComponent(cin)}/directors`);
    const oldTable = panel.querySelector('.table-wrap');
    panel.replaceChild(directorTable(directors), oldTable);
    button.textContent = 'PII revealed — this access was logged';
  } catch (error) {
    button.disabled = false;
    button.textContent =
      error.status === 403
        ? 'Refused: officer role required'
        : `Refused: ${errorMessage(error)}`;
  }
}

/* ------------------------------------------------------------ security demo */

$('run-suite').addEventListener('click', async () => {
  const output = $('probe-output');
  clear(output);
  output.appendChild(el('p', 'muted', 'Running…'));
  try {
    const data = await api('/api/demo/injection');
    clear(output);
    output.appendChild(el('div', 'summary-banner',
      (data.all_neutralised ? '✓ ' : '✗ ') + data.summary));
    data.probes.forEach((probe) => output.appendChild(renderProbe(probe)));
  } catch (error) {
    clear(output);
    output.appendChild(el('p', 'error', errorMessage(error)));
  }
});

$('run-probe').addEventListener('click', async () => {
  const output = $('probe-output');
  clear(output);
  try {
    const probe = await api('/api/demo/injection', {
      method: 'POST',
      body: JSON.stringify({ payload: $('payload-input').value }),
    });
    output.appendChild(renderProbe(probe));
  } catch (error) {
    output.appendChild(el('p', 'error', errorMessage(error)));
  }
});

function renderProbe(probe) {
  const card = el('div', `probe ${probe.outcome === 'neutralised' ? 'neutralised' : 'compromised'}`);
  card.appendChild(el('h3', null, probe.label));

  const list = el('dl');
  const layer1 = probe.layer_1_validation;
  const layer2 = probe.layer_2_parameterised_query;
  const integrity = probe.integrity_check;

  list.append(el('dt', null, 'Payload received'));
  list.appendChild(el('dd')).appendChild(el('pre', null, probe.payload_received));

  list.append(el('dt', null, 'Layer 1 — input validation'));
  const verdict = el('dd');
  verdict.appendChild(el('span',
    `verdict ${layer1.verdict === 'rejected' ? 'stop' : 'pass'}`,
    layer1.verdict));
  verdict.appendChild(el('div', 'flag-detail', layer1.explanation));
  layer1.violations.forEach((v) => {
    verdict.appendChild(el('div', 'flag-detail', `• ${v.rule}: ${v.detail}`));
  });
  list.appendChild(verdict);

  list.append(el('dt', null, 'Layer 2 — statement actually executed'));
  const executed = el('dd');
  executed.appendChild(el('pre', null, layer2.statement_executed));
  executed.appendChild(el('div', 'flag-detail',
    `Bound values: ${JSON.stringify(layer2.bound_parameters)}`));
  executed.appendChild(el('div', 'flag-detail',
    `Rows matched: ${layer2.rows_matched} — the payload was ${layer2.treated_as}.`));
  list.appendChild(executed);

  list.append(el('dt', null, 'What a vulnerable implementation would have run'));
  const naive = el('dd');
  naive.appendChild(el('pre', 'struck', probe.vulnerable_alternative_never_executed));
  naive.appendChild(el('div', 'flag-detail', 'Never executed by this application.'));
  list.appendChild(naive);

  list.append(el('dt', null, 'Integrity check'));
  list.appendChild(el('dd', null,
    `companies table exists: ${integrity.companies_table_exists} · ` +
    `rows before ${integrity.row_count_before} → after ${integrity.row_count_after} · ` +
    `outcome: ${probe.outcome}`));

  card.appendChild(list);
  return card;
}

$('run-encryption').addEventListener('click', async () => {
  const output = $('encryption-output');
  clear(output);
  try {
    const data = await api('/api/demo/encryption-at-rest');
    if (data.error) {
      output.appendChild(el('p', 'error', data.error));
      return;
    }
    output.appendChild(el('div', 'summary-banner', data.summary));

    const card = el('div', 'probe neutralised');
    card.appendChild(el('h3', null, `${data.company.name} — as stored on disk`));
    data.as_stored_in_postgres.forEach((row) => {
      const list = el('dl');
      list.append(el('dt', null, 'full_name'));
      list.appendChild(el('dd')).appendChild(el('pre', null, row.full_name));
      list.append(el('dt', null, 'residential_address'));
      list.appendChild(el('dd')).appendChild(el('pre', null, row.residential_address));
      list.append(el('dt', null, 'din_fingerprint (keyed HMAC, not reversible)'));
      list.appendChild(el('dd')).appendChild(el('pre', null, row.din_fingerprint));
      card.appendChild(list);
    });
    output.appendChild(card);

    const notes = el('ul', 'flags');
    data.notes.forEach((note) => notes.appendChild(el('li', 'low', note)));
    output.appendChild(notes);
  } catch (error) {
    output.appendChild(el('p', 'error', errorMessage(error)));
  }
});

/* ------------------------------------------------------------------ audit */

$('refresh-audit').addEventListener('click', loadAudit);

async function loadAudit() {
  const output = $('audit-output');
  clear(output);
  try {
    const entries = await api('/api/audit?limit=60');
    const wrap = el('div', 'table-wrap');
    const table = el('table');
    const head = el('tr');
    ['When', 'User', 'Action', 'Target', 'Source IP', 'Detail']
      .forEach((label) => head.appendChild(el('th', null, label)));
    table.appendChild(head);

    entries.forEach((entry) => {
      const row = el('tr');
      row.appendChild(el('td', null, new Date(entry.timestamp).toLocaleString('en-IN')));
      row.appendChild(el('td', null, entry.username));
      row.appendChild(el('td', null, entry.action));
      row.appendChild(el('td', null, entry.target || '—'));
      row.appendChild(el('td', null, entry.source_ip || '—'));
      row.appendChild(el('td', null, entry.detail || '—'));
      table.appendChild(row);
    });
    wrap.appendChild(table);
    output.appendChild(wrap);
  } catch (error) {
    output.appendChild(el('p', 'error',
      error.status === 403
        ? 'The audit trail is restricted to officers and auditors.'
        : errorMessage(error)));
  }
}

applySession();
