import * as T from './plan.js';

// ───────────────────────────── state

let P = null;       // decrypted program
let VAULT = null;   // ciphertext envelope from vault.json
let wired = false;
const S = { view: 'today', date: T.fmtD(new Date()), week: 1, fresh: true, levelup: false, lastToday: null };
const VIEWS = ['today', 'week', 'fuel', 'status', 'codex'];
const today = () => T.fmtD(new Date());

// ───────────────────────────── helpers

const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const fmt = (n, d = 0) => Number(n).toLocaleString('en-GB', { minimumFractionDigits: d, maximumFractionDigits: d });
const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const shortDate = s => { const d = T.parseD(s); return `${d.getDate()} ${MON[d.getMonth()]}`; };
const longDate = s => `${T.DAYS[T.dowOf(s)]} ${shortDate(s)}`;
const app = () => document.getElementById('app');
const RANK_ART = { recruit: 1, trainee: 2, scout: 3, vanguard: 4, beyond: 5 };
const artFor = ph => `art/rank-${RANK_ART[ph?.theme] || 1}-${ph?.theme || 'recruit'}.webp`;
const phaseNow = () => { const w = T.weekOf(P, today()); return w >= 1 ? T.phaseOf(P, Math.min(w, 24)) : P.phases[0]; };
function applyTheme() {
  document.documentElement.dataset.rank = String(RANK_ART[phaseNow().theme] || 1);
}
// Same line all day, a different one tomorrow.
function lineOf(m, d) {
  let h = 0;
  for (const c of d + m.name) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return m.lines[h % m.lines.length];
}
function mentorCard(id, d) {
  const m = P.mentors && P.mentors[id];
  if (!m) return '';
  const initial = m.name.replace(/^(Captain|Dr\.)\s+/, '')[0];
  return `<aside class="mentor" aria-label="${esc(m.name)}, ${esc(m.role)}">
    <span class="mentor-face"><span class="mentor-mono" aria-hidden="true">${esc(initial)}</span><img src="${esc(m.img)}" alt="" loading="lazy" onerror="this.remove()"></span>
    <div class="mentor-body"><p class="mentor-name">${esc(m.name)}<small>${esc(m.role)}</small></p><p class="mentor-line">${esc(lineOf(m, d))}</p></div>
  </aside>`;
}
function mentorForDay(pl) {
  if (pl.kind !== 'session') return 'halvard';
  if (pl.s.zone === 'rest') return 'isak';
  if (pl.s.blocks.some(b => b.type === 'lift')) return 'halvard';
  return 'tomas';
}
const typeLabel = t => ({ train: 'Training day', light: 'Light day', maintenance: 'Maintenance' })[t] || '';

const ICON = {
  left: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 5l-7 7 7 7"/></svg>',
  right: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 5l7 7-7 7"/></svg>',
  today: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 18h18"/><path d="M7 18a5 5 0 0 1 10 0"/><path d="M12 6v3M5.6 9.6l1.8 1.8M18.4 9.6l-1.8 1.8"/></svg>',
  week: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/></svg>',
  fuel: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3c.8 3.5 5 5.2 5 10a5 5 0 0 1-10 0c0-2.6 1.6-3.8 2.3-5.6 1.2 1 1.7 2.3 1.7 3.6 1.2-2 1.6-4.8 1-8z"/></svg>',
  status: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 20l6-9 4 5 3-4 5 8z"/><circle cx="17" cy="6" r="2"/></svg>',
  codex: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 3h10l4 4v14H5z"/><path d="M15 3v4h4M8 12h8M8 16h5"/></svg>',
};
const TABS = [['today', 'Today'], ['week', 'Week'], ['fuel', 'Fuel'], ['status', 'Journey'], ['codex', 'Notes']];

// ───────────────────────────── device log (localStorage, this device only)

const STORE = 'arise.log.v1';
let LOG = loadLog();

function loadLog() {
  try {
    const x = JSON.parse(localStorage.getItem(STORE));
    if (x && x.days) return { bench: {}, meta: {}, ...x };
  } catch { /* storage blocked or corrupt: start clean */ }
  return { days: {}, bench: {}, meta: {} };
}
function saveLog() { try { localStorage.setItem(STORE, JSON.stringify(LOG)); } catch { /* private mode */ } }
const peek = d => LOG.days[d] || {};
const day = d => (LOG.days[d] ||= {});

// ───────────────────────────── crypto and remembered keys

const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function deriveKey(pass, v) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: unb64(v.salt), iterations: v.iter },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}

async function openVault(v, key) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(v.iv) }, key, unb64(v.ct));
  return JSON.parse(new TextDecoder().decode(pt));
}

// Keys are stored as non-extractable CryptoKeys: the page can use one but
// never read it back out. Keyed by salt, so a new passphrase orphans old keys.
function idb() {
  return new Promise((res, rej) => {
    const r = indexedDB.open('arise', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('keys');
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function keyOp(mode, fn) {
  try {
    const db = await idb();
    return await new Promise(res => {
      const q = fn(db.transaction('keys', mode).objectStore('keys'));
      q.onsuccess = () => res(q.result ?? null);
      q.onerror = () => res(null);
    });
  } catch { return null; }
}
const keyGet = id => keyOp('readonly', s => s.get(id));
const keyPut = (id, k) => keyOp('readwrite', s => s.put(k, id));
const keyDel = id => keyOp('readwrite', s => s.delete(id));

// ───────────────────────────── plan-derived state

const planFor = d => T.resolve(P, d, peek(d).override);

function blockDone(d, pl, i) {
  const b = pl.s.blocks[i];
  const x = peek(d);
  if (b.type === 'note') return true;
  if (b.type === 'lift') {
    return T.exercisesFor(P, b.ref, pl.w, pl.flags)
      .every(e => (x.sets?.[e.id] || []).filter(Boolean).length >= e.sets);
  }
  return !!x.blocks?.[i];
}

function sessionDone(d, pl) {
  const x = peek(d);
  if (x.sessionDone) return true;
  if (pl.kind === 'prologue') return pl.tasks.every((_, i) => x.tasks?.[i]);
  if (pl.kind !== 'session') return false;
  // A rest day has nothing required, so it counts once you tick anything
  // (or the session goal). Otherwise a future rest day would show as done.
  const required = pl.s.blocks.map((b, i) => [b, i]).filter(([b]) => !b.optional && b.type !== 'note');
  if (!required.length) return pl.s.blocks.some((_, i) => x.blocks?.[i]);
  return required.every(([, i]) => blockDone(d, pl, i));
}

function goals(d, pl) {
  const x = peek(d);
  const N = P.nutrition;
  return [
    { id: 'session', label: "Today's session", have: sessionDone(d, pl) ? 1 : 0, need: 1, tap: true },
    { id: 'protein', label: 'Protein', have: x.protein || 0, need: pl.fuel.p, unit: 'g', steps: [-10, 10, 25] },
    { id: 'water', label: 'Water', have: x.water || 0, need: N.waterL, unit: 'L', steps: [-0.5, 0.5], dec: 1 },
    { id: 'steps', label: `${fmt(N.steps)}+ steps`, have: x.steps ? 1 : 0, need: 1, tap: true },
    { id: 'sleep', label: 'Slept 7 h or more', have: (x.sleep || 0) >= 7 ? 1 : 0, need: 1 },
    { id: 'weigh', label: 'Morning weigh-in', have: x.weight ? 1 : 0, need: 1 },
    { id: 'kitchen', label: `Kitchen closed by ${N.kitchenClose}`, have: x.kitchen ? 1 : 0, need: 1, tap: true },
  ];
}

function questDone(d) {
  const pl = planFor(d);
  if (pl.kind !== 'session' && pl.kind !== 'prologue') return false;
  return goals(d, pl).every(g => g.have >= g.need);
}

const level = () => 1 + Object.keys(LOG.days).filter(questDone).length;

function avg7(d) {
  let sum = 0, n = 0;
  for (let i = 0; i < 7; i++) {
    const x = LOG.days[T.addDays(d, -i)];
    if (x && x.weight) { sum += x.weight; n++; }
  }
  return n >= 3 ? sum / n : null;
}

function lastLoad(id, before) {
  const keys = Object.keys(LOG.days).filter(k => k < before).sort().reverse();
  for (const k of keys) {
    const v = LOG.days[k].loads?.[id];
    if (v != null) return v;
  }
  return null;
}

function topLoad(ids) {
  let best = null;
  for (const x of Object.values(LOG.days)) for (const id of ids) {
    const v = Number(x.loads?.[id]);
    if (v && (best == null || v > best)) best = v;
  }
  return best;
}

const median = a => { const s = [...a].sort((x, y) => x - y); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };

// Which of the "when it stalls" rules the log currently trips.
function stallFlags() {
  const t = today();
  const hit = new Set();
  const a0 = avg7(t), a1 = avg7(T.addDays(t, -7)), a2 = avg7(T.addDays(t, -14));
  if (a0 != null && a1 != null && a2 != null) {
    if (Math.abs(a1 - a0) < 0.2 && Math.abs(a2 - a1) < 0.2) hit.add('stall');
    if (a1 - a0 > 1.2 && a2 - a1 > 1.2) hit.add('fast');
  }
  const rhr = Object.keys(LOG.days).sort().filter(d => LOG.days[d].rhr).map(d => [d, LOG.days[d].rhr]);
  if (rhr.length >= 10) {
    const last3 = rhr.slice(-3);
    const base = median(rhr.slice(-17, -3).map(([, v]) => v));
    if (T.diffDays(t, last3[0][0]) <= 4 && last3.every(([, v]) => v >= base + 7)) hit.add('rhr');
  }
  return hit;
}

// ───────────────────────────── small pieces

function zoneChip(z) {
  if (!z) return '';
  if (z === 'rest') return '<span class="z z-rest">Rest</span>';
  return `<span class="z z-${z.slice(1)}">${z}</span>`;
}

const notice = (kind, text) => `<p class="notice notice-${kind}">${esc(text)}</p>`;

function banners(pl) {
  if (pl.kind !== 'session') return '';
  const f = pl.flags, c = P.copy, out = [];
  if (f.holiday) out.push(notice('warm', c.holidayBanner));
  else if (f.deload) out.push(notice('warm', c.deloadBanner));
  if (f.test) out.push(notice('sys', c.testBanner));
  if (f.panel) out.push(notice('red', c.panelBanner));
  return out.join('');
}

function warnFor(pl) {
  if (pl.kind === 'prologue') return P.copy.prologueWarn;
  if (pl.flags.holiday) return P.copy.holidayWarn;
  if (pl.flags.deload) return P.copy.deloadWarn;
  return pl.s.warn;
}

function hero(ph, sub = '') {
  ph ||= phaseNow();
  const grad = P.goals[0];
  const left = T.diffDays(grad.date, today());
  return `<section class="hero hero-${RANK_ART[ph.theme] || 1}" style="--art:url('${artFor(ph)}')">
    <div class="hero-in">
      <p class="hero-rank"><span>Rank ${esc(ph.rank)}</span>${esc(ph.name)}</p>
      <p class="hero-sub">${esc(sub || (left > 0 ? `${left} days to ${grad.name.toLowerCase()}` : grad.name))}</p>
    </div>
  </section>`;
}

function dayHeader(d, pl) {
  let meta = '';
  if (pl.kind === 'prologue' || pl.kind === 'before') {
    const n = T.diffDays(P.start, d);
    meta = `Day zero, ${n} day${n === 1 ? '' : 's'} to week 1`;
  } else if (pl.kind === 'locked') {
    meta = pl.ph ? `Week ${pl.w}, ${pl.ph.name}` : `Week ${pl.w}, after graduation`;
  } else {
    meta = `Week ${pl.w} of 24, ${pl.s.name}`;
  }
  const isToday = d === today();
  return `<header class="dayhead">
    <button class="icon-btn" data-act="date" data-d="-1" aria-label="Previous day">${ICON.left}</button>
    <div class="dayhead-mid">
      <h1 class="dayhead-date">${isToday ? '<span class="dh-today">Today</span>' : ''}${longDate(d)}</h1>
      <p class="dayhead-meta">${esc(meta)}</p>
    </div>
    <button class="icon-btn" data-act="date" data-d="1" aria-label="Next day">${ICON.right}</button>
  </header>${isToday ? '' : '<button class="back-today" data-act="date" data-d="0">Back to today</button>'}`;
}

// ───────────────────────────── Today

function questWindow(d, pl) {
  const gs = goals(d, pl);
  const got = gs.filter(g => g.have >= g.need).length;
  const done = got === gs.length;
  const name = pl.kind === 'prologue' ? pl.name : pl.s.name;
  const cls = ['win', 'quest', done && 'is-done', S.fresh && 'enter', S.levelup && 'levelup'].filter(Boolean).join(' ');
  const pct = Math.round(got / gs.length * 100);
  const held = level() - 1;
  return `<section class="${cls}" aria-label="Today's orders">
    <div class="ring-row">
      <div class="ring" style="--p:${pct}" role="img" aria-label="${got} of ${gs.length} done"><b>${got}<small>/${gs.length}</small></b></div>
      <div><p class="win-title">Today's orders</p><p class="quest-call">${esc(name)}</p></div>
    </div>
    <ul class="goals">${gs.map(goalRow).join('')}</ul>
    ${done
      ? `<p class="quest-done">Day held. ${held} day${held === 1 ? '' : 's'} held so far.</p>`
      : `<p class="quest-warn">${esc(warnFor(pl))}</p>`}
  </section>`;
}

function goalRow(g) {
  const ok = g.have >= g.need;
  const tick = '<span class="tick" aria-hidden="true"></span>';
  const label = g.tap
    ? `<button class="goal-name" data-act="goal" data-g="${g.id}" aria-pressed="${ok}">${tick}${esc(g.label)}</button>`
    : `<span class="goal-name">${tick}${esc(g.label)}</span>`;
  const f = v => fmt(v, g.dec || 0);
  const steps = g.steps
    ? `<span class="goal-steps">${g.steps.map(n =>
        `<button class="step" data-act="qty" data-g="${g.id}" data-n="${n}" aria-label="${n > 0 ? 'Add' : 'Remove'} ${Math.abs(n)} ${g.unit === 'g' ? 'grams' : 'litres'} of ${g.label.toLowerCase()}">${n > 0 ? '+' : '−'}${Math.abs(n)}</button>`).join('')}</span>`
    : '';
  return `<li class="goal${ok ? ' ok' : ''}">${label}${steps}<span class="goal-ctr">${f(g.have)} / ${f(g.need)}${g.unit ? ' ' + g.unit : ''}</span></li>`;
}

function fuelStrip(pl) {
  const f = pl.fuel;
  return `<button class="fuelstrip" data-act="nav" data-v="fuel">
    <span class="fs-type">${typeLabel(f.type)}</span>
    <span class="fs-kcal">${fmt(f.kcal)}<small>kcal</small></span>
    <span class="fs-mac"><span>P ${f.p}</span><span>C ${f.c}</span><span>F ${f.f}</span></span>
  </button>`;
}

function exRow(d, e) {
  const x = peek(d);
  const sets = x.sets?.[e.id] || [];
  const last = lastLoad(e.id, d);
  const load = x.loads?.[e.id] ?? '';
  const pips = Array.from({ length: e.sets }, (_, i) =>
    `<button class="pip${sets[i] ? ' on' : ''}" data-act="set" data-ex="${e.id}" data-i="${i}" aria-pressed="${!!sets[i]}" aria-label="${esc(e.name)}, set ${i + 1} of ${e.sets}">${i + 1}</button>`).join('');
  return `<div class="ex">
    <div class="ex-top"><span class="ex-name">${esc(e.name)}</span><span class="ex-rx">${e.sets} × ${esc(e.reps)}</span></div>
    ${e.note ? `<p class="ex-note">${esc(e.note)}</p>` : ''}
    <div class="ex-ctl">
      <div class="pips">${pips}</div>
      <label class="load"><input type="number" inputmode="decimal" step="0.5" min="0" data-chg="load" data-ex="${e.id}" value="${esc(load)}" placeholder="${last != null ? esc(last) : '–'}" aria-label="${esc(e.name)} load in kilograms"><span>kg</span></label>
    </div>
    ${last != null ? `<p class="last">Last time ${esc(last)} kg</p>` : ''}
  </div>`;
}

function blockHTML(d, pl, b, i) {
  const easy = T.easyWeek(pl.flags);
  if (b.type === 'note') return `<li class="blk blk-note"><p>${esc(b.text)}</p></li>`;
  const done = blockDone(d, pl, i);

  if (b.type === 'lift') {
    const L = P.lifts[b.ref];
    return `<li class="blk blk-lift${done ? ' done' : ''}">
      <div class="blk-head"><span class="blk-tick" aria-hidden="true"></span><span class="blk-title">${esc(L.name)}</span><span class="blk-sub">${esc(L.focus)}</span></div>
      <div class="exs">${T.exercisesFor(P, b.ref, pl.w, pl.flags).map(e => exRow(d, e)).join('')}</div>
      <p class="fine">${esc(easy ? P.liftRules.deload : P.liftRules.progression)}</p>
    </li>`;
  }

  let title = '', body = '', zone = b.zone, swapped = false;
  if (b.type === 'cardio') {
    if (easy && b.deload) { title = b.deload; zone = 'Z2'; swapped = true; } else title = b.text;
  } else if (b.type === 'ladder') {
    title = pl.sid === 'p2g' ? `Long easy run, ladder week ${pl.w}` : `Walk–jog ladder, week ${pl.w}`;
    body = `<p>${esc(P.ladder.weeks[pl.w])}</p><p class="fine">${esc(P.ladder.rule)}</p>`;
    zone = 'Z2';
  } else if (b.type === 'metcon') {
    if (easy) { title = P.metcon.deload; zone = 'Z2'; swapped = true; }
    else {
      const n = (pl.w - 1) % 3;
      const low = pl.ph.id === 1;
      title = `Metcon, circuit ${n + 1}${low ? ', low-impact' : ''}`;
      zone = low ? 'Z4' : 'Z5';
      body = `<ol class="moves">${P.metcon.circuits[n].map(m =>
        `<li>${esc(low ? m.low : m.std)} <small>${esc(m.target)}</small></li>`).join('')}</ol><p class="fine">${esc(P.metcon.format)}</p>`;
    }
  } else if (b.type === 'core') {
    const L = T.coreLetter(P, pl.tpl, pl.slot, pl.w);
    const c = P.core[L];
    title = `Core ${L}: ${c.name}`;
    body = `<p>${esc(c.moves)}</p><p class="fine">${esc(c.format)}</p>`;
  } else if (b.type === 'football') {
    title = 'Football';
    zone = 'Z4';
    body = `<p>${esc(b.text)}</p><p class="fine">${esc(b.alt)}</p>`;
  }

  return `<li class="blk${done ? ' done' : ''}${b.optional ? ' optional' : ''}">
    <button class="blk-head" data-act="block" data-i="${i}" aria-pressed="${done}">
      <span class="blk-tick" aria-hidden="true"></span><span class="blk-title">${esc(title)}</span>${swapped ? '<span class="tag">Deload swap</span>' : ''}${zoneChip(zone)}
    </button>
    ${body ? `<div class="blk-body">${body}</div>` : ''}
  </li>`;
}

function sessionBody(d, pl) {
  const opts = pl.tpl.map((id, i) =>
    `<option value="${i}"${i === pl.slot ? ' selected' : ''}>${T.DAYS[i]}: ${esc(P.sessions[id].name)}</option>`).join('');
  return `<section class="sect">
    <div class="sect-head"><h2>${esc(pl.s.name)}</h2>${zoneChip(pl.s.zone)}</div>
    ${pl.s.note ? `<p class="notice">${esc(pl.s.note)}</p>` : ''}
    <ol class="blocks">${pl.s.blocks.map((b, i) => blockHTML(d, pl, b, i)).join('')}</ol>
    <label class="swap">Doing a different session today?
      <select data-chg="override">${opts}</select>
    </label>
  </section>`;
}

function prologueBody(d, pl) {
  const x = peek(d);
  return `<section class="sect">
    <div class="sect-head"><h2>${esc(pl.name)}</h2></div>
    <ol class="blocks">${pl.tasks.map((t, i) => `<li class="blk${x.tasks?.[i] ? ' done' : ''}">
      <button class="blk-head" data-act="task" data-i="${i}" aria-pressed="${!!x.tasks?.[i]}"><span class="blk-tick" aria-hidden="true"></span><span class="blk-title">${esc(t)}</span></button>
    </li>`).join('')}</ol>
  </section>`;
}

function quickLog(d) {
  const x = peek(d);
  const f = (k, label, unit, step, mode = 'decimal') => `<label class="q">
    <span class="q-label">${label}</span>
    <span class="q-in"><input type="number" inputmode="${mode}" step="${step}" min="0" data-chg="field" data-k="${k}" value="${x[k] ?? ''}"><small>${unit}</small></span>
  </label>`;
  return `<section class="sect">
    <div class="sect-head"><h2>Quick log</h2><span class="sect-aside">Stays on this device</span></div>
    <div class="qlog">
      ${f('weight', 'Weight on waking', 'kg', '0.1')}
      ${f('rhr', 'Resting HR', 'bpm', '1', 'numeric')}
      ${f('sleep', 'Sleep last night', 'h', '0.25')}
      ${f('kcal', 'Calories eaten', 'kcal', '1', 'numeric')}
    </div>
  </section>`;
}

function viewToday() {
  const d = S.date;
  const pl = planFor(d);
  const head = dayHeader(d, pl);
  if (pl.kind === 'before') return head + notice('sys', `Day zero is ${longDate(Object.keys(P.prologueDays).sort()[0])}.`);
  if (pl.kind === 'locked') {
    return head + `<section class="win locked">
      <p class="win-title">Not written yet</p>
      <p class="quest-call">${esc(pl.ph ? pl.ph.name : 'After graduation')}</p>
      <p class="muted">${esc(P.copy.lockedPhase)}</p>
      ${pl.ph ? `<p class="fine">${esc(pl.ph.summary)}</p>` : ''}
    </section>` + quickLog(d);
  }
  return hero(pl.ph) + head + banners(pl) + mentorCard(mentorForDay(pl), d) + questWindow(d, pl) + fuelStrip(pl)
    + (pl.kind === 'prologue' ? prologueBody(d, pl) : sessionBody(d, pl)) + quickLog(d);
}

// ───────────────────────────── Week

function arc(w) {
  return `<section class="sect">
    <div class="sect-head"><h2>The ranks</h2></div>
    <ol class="arc">${P.phases.map(p => {
      const state = w > p.weeks[1] ? 'past' : w >= p.weeks[0] ? 'now' : 'next';
      const range = `${shortDate(T.weekMonday(P, p.weeks[0]))} – ${shortDate(T.addDays(T.weekMonday(P, p.weeks[1]), 6))}`;
      return `<li class="arc-p ${state}${p.locked ? ' locked' : ''}">
        <span class="arc-rank" aria-label="Rank ${p.rank}">${p.rank}</span>
        <div><p class="arc-name">${esc(p.name)}<small>Weeks ${p.weeks[0]}–${p.weeks[1]}, ${range}</small></p><p class="arc-sum">${esc(p.summary)}</p></div>
      </li>`;
    }).join('')}</ol>
  </section>`;
}

function viewWeek() {
  const w = S.week;
  const ph = T.phaseOf(P, w);
  const f = T.flagsOf(P, w);
  const mon = T.weekMonday(P, w);
  const t = today();
  const nowW = T.weekOf(P, t);

  const rows = T.DAYS.map((dn, i) => {
    const d = T.addDays(mon, i);
    const pl = planFor(d);
    const done = sessionDone(d, pl);
    const qd = questDone(d);
    return `<li><button class="wk-row${d === t ? ' is-today' : ''}${done ? ' done' : ''}" data-act="goto" data-date="${d}">
      <span class="wk-day"><b>${dn}</b><small>${T.parseD(d).getDate()}</small></span>
      <span class="wk-name">${esc(pl.s.name)}${pl.slot !== pl.dflt ? '<small>Swapped</small>' : ''}</span>
      ${zoneChip(pl.s.zone)}
      <span class="wk-kcal">${fmt(pl.fuel.kcal)}</span>
      <span class="wk-state">${qd ? '<span aria-label="Day held">◆</span>' : done ? '<span aria-label="Session done">✓</span>' : ''}</span>
    </button></li>`;
  }).join('');

  const tpl = P.templates[T.templateOf(P, ph, w)];
  const ids = [...new Set(tpl)];
  const lifts = [...new Set(ids.flatMap(id => P.sessions[id].blocks.filter(b => b.type === 'lift').map(b => P.lifts[b.ref].name)))];
  const cores = tpl.map((id, i) => P.sessions[id].blocks.some(b => b.type === 'core') ? `${T.DAYS[i]} ${T.coreLetter(P, tpl, i, w)}` : null).filter(Boolean);
  const hasLadder = ids.some(id => P.sessions[id].blocks.some(b => b.type === 'ladder'));
  const hasMetcon = ids.some(id => P.sessions[id].blocks.some(b => b.type === 'metcon'));
  const { avg } = T.weekFuel(P, w);
  const easy = T.easyWeek(f);

  return `<header class="dayhead">
      <button class="icon-btn" data-act="week" data-d="-1" ${w <= 1 ? 'disabled' : ''} aria-label="Previous week">${ICON.left}</button>
      <div class="dayhead-mid">
        <h1 class="dayhead-date">${w === nowW ? '<span class="dh-today">This</span>' : ''}Week ${w}</h1>
        <p class="dayhead-meta">${shortDate(mon)} – ${shortDate(T.addDays(mon, 6))}, ${esc(ph.name)}</p>
      </div>
      <button class="icon-btn" data-act="week" data-d="1" ${w >= 24 ? 'disabled' : ''} aria-label="Next week">${ICON.right}</button>
    </header>
    ${nowW >= 1 && nowW <= 24 && w !== nowW ? '<button class="back-today" data-act="thisweek">Back to this week</button>' : ''}
    ${banners({ kind: 'session', flags: f })}
    <section class="sect">
      <ol class="wk">${rows}</ol>
      <p class="wk-avg">Average <b>${fmt(avg)}</b> kcal a day${f.holiday ? ' (maintenance week)' : ''}. Tap a day to open it.</p>
    </section>
    <section class="sect">
      <div class="sect-head"><h2>This week's specifics</h2></div>
      <dl class="kv">
        ${hasLadder ? `<div><dt>Run</dt><dd>${esc(P.ladder.weeks[w])}</dd></div>` : ''}
        ${hasMetcon ? `<div><dt>Metcon</dt><dd>${easy ? 'Swapped for Zone 2' : `Circuit ${(w - 1) % 3 + 1}, ${ph.id === 1 ? 'low-impact column' : 'standard column'}`}</dd></div>` : ''}
        <div><dt>Core</dt><dd>${cores.join(', ')}</dd></div>
        <div><dt>Lifting</dt><dd>${esc(lifts.join(', '))}${easy ? '. Sets halved.' : ''}</dd></div>
      </dl>
    </section>
    ${arc(w)}`;
}

// ───────────────────────────── Fuel

function viewFuel() {
  const d = S.date;
  const pl = planFor(d);
  const head = dayHeader(d, pl);
  if (!pl.fuel) return head + notice('sys', 'No targets for this date.');
  const f = pl.fuel, x = peek(d), N = P.nutrition;

  const bar = (cls, label, have, need, unit, dec = 0) => {
    const pct = have == null ? 100 : Math.min(100, (have / need) * 100);
    return `<div class="mbar mbar-${cls}">
      <div class="mbar-top"><span>${label}</span><span class="mbar-n">${have != null ? `${fmt(have, dec)} / ` : ''}${fmt(need, dec)} ${unit}</span></div>
      <div class="mbar-track"><i style="width:${pct.toFixed(1)}%"></i></div>
    </div>`;
  };

  const feeds = N.feeds.map((fd, i) => `<li class="feed${x.feeds?.[i] ? ' done' : ''}">
    <button class="feed-btn" data-act="feed" data-i="${i}" aria-pressed="${!!x.feeds?.[i]}">
      <span class="blk-tick" aria-hidden="true"></span><span class="feed-name">${esc(fd.name)}</span><span class="feed-p">${fd.protein} g</span>
    </button>
    <p class="feed-when">${esc(fd.when)}. ${esc(fd.note)}</p>
  </li>`).join('');

  let week = '';
  if (pl.w >= 1) {
    const { days, avg } = T.weekFuel(P, pl.w);
    week = `<section class="sect">
      <div class="sect-head"><h2>Week ${pl.w} targets</h2><span class="sect-aside">Average ${fmt(avg)} kcal</span></div>
      <div class="wkcal">${days.map((p, i) => `<div class="${p.fuel.type}${p.date === d ? ' sel' : ''}"><small>${T.DAYS[i]}</small><b>${fmt(p.fuel.kcal)}</b></div>`).join('')}</div>
    </section>`;
  }

  const skim = LOG.meta.milk === 'skim';
  const items = N.smoothie.items.map(it => skim && it.alt ? { ...it, ...it.alt, amount: it.amount } : it);
  const tot = items.reduce((a, i) => ({ kcal: a.kcal + i.kcal, p: a.p + i.p, c: a.c + i.c, f: a.f + i.f }), { kcal: 0, p: 0, c: 0, f: 0 });
  const smoothie = `<section class="sect">
      <div class="sect-head"><h2>The smoothie</h2><span class="sect-aside">${esc(N.feeds[0].when)}</span></div>
      <div class="card smoothie">
        <p class="sm-tot"><b>${fmt(tot.kcal)}</b><small>kcal</small><span>P ${fmt(tot.p)}</span><span>C ${fmt(tot.c)}</span><span>F ${fmt(tot.f)}</span></p>
        <div class="seg" role="group" aria-label="Milk">
          <button class="seg-b" data-act="milk" data-v="whole" aria-pressed="${!skim}">Whole milk</button>
          <button class="seg-b" data-act="milk" data-v="skim" aria-pressed="${skim}">Skim milk</button>
        </div>
        <ul class="sm-list">${items.map(i => `<li><span class="sm-name">${esc(skim && i.alt ? i.alt.name : i.name)}<small>${esc(i.amount)}</small></span><span class="sm-n">${fmt(i.kcal)}<small>kcal</small></span><span class="sm-n">${fmt(i.p, i.p < 10 ? 1 : 0)}<small>g P</small></span></li>`).join('')}</ul>
        <p class="fine">${esc(N.smoothie.note)}</p>
      </div>
    </section>`;
  const proteins = `<section class="sect">
      <div class="sect-head"><h2>Protein swaps</h2><span class="sect-aside">Any of these for lunch or dinner</span></div>
      <ul class="swaps">${N.proteins.map(x => `<li class="card"><p class="sw-name">${esc(x.name)}<small>${esc(x.portion)}</small></p><p class="sw-n"><b>${x.p} g</b> protein · ${fmt(x.kcal)} kcal</p><p class="fine">${esc(x.note)}</p></li>`).join('')}</ul>
    </section>`;
  const plates = `<section class="sect">
      <div class="sect-head"><h2>Plates</h2><span class="sect-aside">Raw weights unless it says cooked</span></div>
      <div class="plates">${N.plates.map(pt => `<div class="card plate"><p class="plate-name">${esc(pt.name)}</p><ul>${pt.items.map(i => `<li>${esc(i)}</li>`).join('')}</ul><p class="plate-n">≈ ${fmt(pt.kcal)} kcal · ${pt.p} g protein</p></div>`).join('')}</div>
    </section>`;

  return head + mentorCard('mira', d) + `<section class="win fuel">
      <div class="win-head"><span class="win-title">Today's fuel</span><span class="win-count">${typeLabel(f.type)}</span></div>
      <p class="kcal-big">${fmt(f.kcal)}<small>kcal</small></p>
      ${bar('p', 'Protein', x.protein || 0, f.p, 'g')}
      <div class="steps-row">${[-10, 10, 25].map(n => `<button class="step" data-act="qty" data-g="protein" data-n="${n}" aria-label="${n > 0 ? 'Add' : 'Remove'} ${Math.abs(n)} grams of protein">${n > 0 ? '+' : '−'}${Math.abs(n)} g</button>`).join('')}</div>
      ${bar('c', 'Carbs', null, f.c, 'g')}
      ${bar('f', 'Fat', null, f.f, 'g')}
      ${bar('w', 'Water', x.water || 0, N.waterL, 'L', 1)}
      <p class="fine">Fibre ${N.fibreG} g or more. Kitchen closes at ${N.kitchenClose}.</p>
    </section>
    <section class="sect">
      <div class="sect-head"><h2>The structure</h2><span class="sect-aside">Tick a feed to add its protein</span></div>
      <ol class="feeds">${feeds}</ol>
    </section>
    ${smoothie}
    ${plates}
    ${proteins}
    ${week}
    <section class="sect">
      <div class="sect-head"><h2>Why it's built this way</h2></div>
      <dl class="why">${N.principles.map(p => `<div><dt>${esc(p.t)}</dt><dd>${esc(p.why)}</dd></div>`).join('')}</dl>
    </section>
    <section class="sect">
      <div class="sect-head"><h2>Hard rules</h2></div>
      <ul class="rules">${N.hardRules.map(r => `<li>${esc(r)}</li>`).join('')}</ul>
    </section>`;
}

// ───────────────────────────── Status

function gates(w) {
  let cells = '';
  for (let i = 1; i <= 24; i++) {
    const p = T.phaseOf(P, i);
    const easy = T.easyWeek(T.flagsOf(P, i));
    cells += `<i class="g p${p.id}${i < w ? ' past' : i === w ? ' now' : ''}${easy ? ' easy' : ''}"></i>`;
  }
  const legend = P.phases.filter(p => !p.locked).map(p =>
    `<span style="grid-column:${p.weeks[0]} / span ${p.weeks[1] - p.weeks[0] + 1}">${p.rank}</span>`).join('');
  return `<div class="gates" role="img" aria-label="Week ${w} of 24. Short bars are deload and holiday weeks.">${cells}</div><div class="gates-legend" aria-hidden="true">${legend}</div>`;
}

function weightChart() {
  const t = today();
  const W = 340, H = 200, L = 30, R = 10, TOP = 12, B = 24;
  const t0 = -3, t1 = 24 * 7;
  const pts = Object.keys(LOG.days).filter(d => LOG.days[d].weight)
    .map(d => [T.diffDays(d, P.start), LOG.days[d].weight, d])
    .filter(([x]) => x >= t0 && x <= t1).sort((a, b) => a[0] - b[0]);
  const ys = [...pts.map(p => p[1]), P.startWeightKg, P.goals[0].kg];
  const lo = Math.floor(Math.min(...ys) - 1), hi = Math.ceil(Math.max(...ys) + 1);
  const X = x => L + (x - t0) / (t1 - t0) * (W - L - R);
  const Y = y => TOP + (hi - y) / (hi - lo) * (H - TOP - B);
  const path = arr => arr.map(([x, y], i) => `${i ? 'L' : 'M'}${X(x).toFixed(1)} ${Y(y).toFixed(1)}`).join(' ');

  const plan = path(P.trajectory.filter(([w]) => w <= 24).map(([w, kg]) => [w * 7, kg]));
  const avg = path(pts.map(([x, , d]) => [x, avg7(d)]).filter(([, a]) => a != null));
  const step = hi - lo > 12 ? 5 : 2;
  let grid = '';
  for (let v = Math.ceil(lo / step) * step; v <= hi; v += step) {
    grid += `<line x1="${L}" x2="${W - R}" y1="${Y(v).toFixed(1)}" y2="${Y(v).toFixed(1)}"/><text x="${L - 5}" y="${(Y(v) + 3.5).toFixed(1)}" text-anchor="end">${v}</text>`;
  }
  const ticks = P.phases.filter(p => p.weeks[0] <= 24).map(p => {
    const x = X((p.weeks[0] - 1) * 7).toFixed(1);
    return `<line x1="${x}" x2="${x}" y1="${TOP}" y2="${H - B}"/><text x="${(+x + 3).toFixed(1)}" y="${H - B + 14}">${p.rank}</text>`;
  }).join('');
  const tx = T.diffDays(t, P.start);
  const now = tx >= t0 && tx <= t1 ? `<line class="now" x1="${X(tx).toFixed(1)}" x2="${X(tx).toFixed(1)}" y1="${TOP}" y2="${H - B}"/>` : '';
  const dots = pts.map(([x, y]) => `<circle cx="${X(x).toFixed(1)}" cy="${Y(y).toFixed(1)}" r="1.8"/>`).join('');

  return `<figure class="chart">
    <svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Bodyweight: the plan against your 7-day average">
      <g class="grid">${grid}</g><g class="ticks">${ticks}</g>${now}
      <path class="plan" d="${plan}"/><g class="dots">${dots}</g>${avg ? `<path class="avg" d="${avg}"/>` : ''}
    </svg>
    <figcaption><span class="lg lg-plan">Plan</span><span class="lg lg-avg">Your 7-day average</span><span class="lg lg-dot">Weigh-ins</span></figcaption>
  </figure>`;
}

function viewStatus() {
  const t = today();
  const w = T.weekOf(P, t);
  const ph = w >= 1 ? T.phaseOf(P, w) : null;
  const rank = ph ? ph.rank : 'I';
  const a = avg7(t);
  const start = P.startWeightKg;
  const planNow = T.planKg(P, Math.max(0, T.diffDays(t, P.start)));

  const cds = P.goals.map(g => {
    const n = T.diffDays(g.date, t);
    return `<div class="cd">
      <p class="cd-n">${n}<small>days</small></p>
      <p class="cd-name">${esc(g.name)}: ${g.kg} kg at ${esc(g.bf)}</p>
      <p class="cd-what">${esc(g.what)}</p>
      <p class="fine">${longDate(g.date)} ${T.parseD(g.date).getFullYear()}</p>
    </div>`;
  }).join('');

  const stat = (label, value, unit = '', hit = false) =>
    `<div class="stat${hit ? ' hit' : ''}"><dt>${label}</dt><dd>${value}${unit ? `<small>${unit}</small>` : ''}</dd></div>`;
  const thr = P.health.thresholds.map(th => {
    const target = start * (1 - th.pct / 100);
    const reached = a != null && a <= target;
    return stat(esc(P.labels.thresholdStat.replace('{pct}', th.pct)), reached ? 'Reached' : a != null ? fmt(a - target, 1) : fmt(target, 1), reached ? '' : a != null ? 'kg to go' : 'kg target', reached);
  }).join('');
  const rhrs = Object.keys(LOG.days).sort().filter(d => LOG.days[d].rhr).slice(-7).map(d => LOG.days[d].rhr);
  const rhr = rhrs.length ? rhrs.reduce((x, y) => x + y, 0) / rhrs.length : null;
  const sq = topLoad(['back-squat', 'goblet-squat']);
  const dl = topLoad(['trap-bar-dl']);
  const ip = topLoad(['incline-db-press']);

  const weeks = P.special.tests;
  const bench = `<div class="scroller"><table class="bench">
    <thead><tr><th scope="col">Test</th>${weeks.map(k => `<th scope="col">Wk ${k}</th>`).join('')}</tr></thead>
    <tbody>${P.tests.map(tt => `<tr><th scope="row">${esc(tt.name)}<small>${esc(tt.target)}</small></th>${weeks.map(k =>
      `<td><input data-chg="bench" data-w="${k}" data-t="${tt.id}" value="${esc(LOG.bench[k]?.[tt.id] ?? '')}" placeholder="${esc(tt.unit)}" aria-label="${esc(tt.name)}, week ${k}"></td>`).join('')}</tr>`).join('')}</tbody>
  </table></div>`;
  const testDates = weeks.map(k => k === 0 ? 'week 0 is day zero' : `wk ${k} is ${shortDate(T.weekMonday(P, k))}`).join(', ');

  return hero(ph, `Week ${Math.max(0, w)} of 24`) + `<section class="win status">
      <div class="st-grid">
        <div class="st-rank"><span>${rank}</span><small>Rank</small></div>
        <dl class="st-dl">
          <div><dt>Name</dt><dd>${esc(P.player.name)}</dd></div>
          <div><dt>Days held</dt><dd>${level() - 1}</dd></div>
          <div><dt>Rank</dt><dd>${esc(ph ? ph.name : 'Day zero')}</dd></div>
          <div><dt>Week</dt><dd>${Math.max(0, w)} of 24</dd></div>
        </dl>
      </div>
      ${gates(w)}
      <p class="fine">Five ranks, Recruit to Beyond the Walls, one per block. A day counts as held when every one of today's orders is ticked.</p>
    </section>
    ${mentorCard('tomas', t)}
    <section class="sect"><div class="cds">${cds}</div></section>
    <section class="sect">
      <div class="sect-head"><h2>Bodyweight</h2><span class="sect-aside">Plan today ${fmt(planNow, 1)} kg</span></div>
      ${weightChart()}
      <dl class="stats">
        ${stat('7-day average', a != null ? fmt(a, 1) : '–', a != null ? 'kg' : 'needs 3 weigh-ins')}
        ${stat(`Change from ${fmt(start)} kg`, a != null ? `${a <= start ? '−' : '+'}${fmt(Math.abs(start - a), 1)}` : '–', a != null ? 'kg' : '', a != null && a < start)}
        ${thr}
        ${stat('Resting HR', rhr != null ? fmt(rhr) : '–', rhr != null ? 'bpm' : '')}
        ${stat('Top squat', sq != null ? fmt(sq, 1) : '–', sq != null ? 'kg' : '')}
        ${stat('Top trap-bar deadlift', dl != null ? fmt(dl, 1) : '–', dl != null ? 'kg' : '')}
        ${stat('Top incline press', ip != null ? fmt(ip, 1) : '–', ip != null ? 'kg per hand' : '')}
      </dl>
    </section>
    <section class="sect">
      <div class="sect-head"><h2>Benchmarks</h2></div>
      ${bench}
      <p class="fine">Test on a fresh day: ${testDates}. Protocols are in Notes, under Benchmark protocols.</p>
    </section>`;
}

// ───────────────────────────── Codex

function viewCodex() {
  const hits = stallFlags();
  const t = today();
  const sec = (id, title, body, open = false, badge = '') =>
    `<details class="codex" id="cx-${id}"${open ? ' open' : ''}><summary>${esc(title)}${badge}</summary><div class="codex-body">${body}</div></details>`;

  const rules = `<ul class="rulelist">${P.rules.map(r =>
    `<li class="${hits.has(r.id) ? 'hit' : ''}"><b>${esc(r.signal)}</b>${esc(r.action)}</li>`).join('')}</ul>
    <p class="fine">Check every Sunday against your 7-day average and act on this list, not on how the week felt. Weight, resting HR and trend rules flag themselves from your log.</p>`;

  const B = P.health;
  const start = P.startWeightKg;
  const a = avg7(t);
  const thresholds = B.thresholds.map(th => {
    const kg = start * th.pct / 100;
    const target = start - kg;
    const week = [...Array(25).keys()].find(w => T.planKg(P, w * 7) <= target);
    return `<li><b>${th.pct}%: ${fmt(kg, 1)} kg lost, ${fmt(target, 1)} kg</b>${esc(th.what)} On plan around week ${week}.${a != null ? (a <= target ? ' You are past it.' : ` ${fmt(a - target, 1)} kg to go.`) : ''}</li>`;
  }).join('');
  const panelDates = P.special.panel.map(w => `week ${w} (${shortDate(T.weekMonday(P, w))} – ${shortDate(T.addDays(T.weekMonday(P, w), 6))})`).join(', ');
  const health = `<p>${esc(B.summary)}</p>
    <div class="scroller"><table class="plain">
      <thead><tr><th scope="col">Marker</th><th scope="col">Result</th><th scope="col">Range</th><th scope="col">Note</th></tr></thead>
      <tbody>${B.baseline.map(r => `<tr><th scope="row">${esc(r.marker)}</th><td class="flag-${r.flag}">${esc(r.result)}</td><td>${esc(r.ref)}</td><td>${esc(r.note)}</td></tr>`).join('')}</tbody>
    </table></div>
    <p class="fine">${esc(B.source)}.</p>
    <h3>Thresholds</h3><ul class="rulelist">${thresholds}</ul>
    <h3>Re-test</h3><p>Book for ${panelDates}.</p>
    <ul class="rules">${B.retest.map(r => `<li>${esc(r)}</li>`).join('')}</ul>
    <h3>Rules that follow</h3><ul class="rules">${B.rules.map(r => `<li>${esc(r)}</li>`).join('')}</ul>`;

  const since = LOG.meta.since;
  const sinceDays = since ? T.diffDays(t, since) : null;
  const streak = `<div class="streak">
      <label class="streak-date">${esc(P.labels.streakSince)} <input type="date" data-chg="since" value="${esc(since || '')}" max="${t}"></label>
      ${sinceDays != null && sinceDays >= 0 ? `<p class="streak-n">${sinceDays}<small>day${sinceDays === 1 ? '' : 's'}</small></p>` : `<p class="fine">${esc(P.labels.streakEmpty)}</p>`}
    </div>
    <div class="scroller"><table class="plain">
      <thead><tr><th scope="col">Days</th><th scope="col">What happens</th><th scope="col">What to do</th></tr></thead>
      <tbody>${P.streak.timeline.map(r => `<tr><th scope="row">${esc(r.days)}</th><td>${esc(r.what)}</td><td>${esc(r.do)}</td></tr>`).join('')}</tbody>
    </table></div>
    <p>${esc(P.streak.nrt)}</p>`;

  const leaks = `<ul class="rulelist">${P.leaks.map(l => `<li><b>${esc(l.name)}</b>${esc(l.rule)} <span class="why-inline">${esc(l.why)}</span></li>`).join('')}</ul>`;
  const zones = `<div class="scroller"><table class="plain">
      <thead><tr><th scope="col">Zone</th><th scope="col">Heart rate</th><th scope="col">RPE</th><th scope="col">Feels like</th></tr></thead>
      <tbody>${P.zones.map(z => `<tr><th scope="row">${zoneChip(z.z)} ${esc(z.name)}</th><td>${esc(z.hr)}</td><td>${esc(z.rpe)}</td><td>${esc(z.feel)}</td></tr>`).join('')}</tbody>
    </table></div>
    <p class="fine">Based on an estimated max of ${P.hrMax} bpm. The talk test beats any formula: if you can't finish a sentence, you're above Zone 2.</p>`;
  const sleep = `<ul class="rulelist">${P.sleep.map(s => `<li><b>${esc(s.t)}</b>${esc(s.why)}</li>`).join('')}</ul>`;
  const supps = `<ul class="rulelist">${P.supplements.take.map(s => `<li><b>${esc(s.name)}</b>${esc(s.why)}</li>`).join('')}</ul>
    <p class="notice notice-red">${esc(P.supplements.skip)}</p>`;
  const evidence = `<ul class="rulelist">${P.evidence.map(e => `<li><b>${esc(e.claim)}</b>${esc(e.finding)} <span class="why-inline">${esc(e.source)}</span></li>`).join('')}</ul>`;
  const tests = `<ul class="rulelist">${P.tests.map(tt => `<li><b>${esc(tt.name)}</b>${esc(tt.protocol)} <span class="why-inline">Target: ${esc(tt.target)}</span></li>`).join('')}</ul>`;
  const device = `<p>Your log (weights, sets, loads, benchmarks) lives in this browser only. Export it now and then so a cleared cache can't take it.</p>
    <div class="btn-row">
      <button class="btn" data-act="export">Export log</button>
      <label class="btn">Import log<input class="vh" type="file" accept="application/json,.json" data-chg="import"></label>
      <button class="btn" data-act="lock">Lock this device</button>
    </div>`;

  const badge = hits.size ? `<span class="badge">${hits.size} triggered</span>` : '';
  return `<header class="pagehead"><h1>Notes</h1><p class="dayhead-meta">The rules, the reasons, and your health numbers.</p></header>
    ${mentorCard('isak', t)}
    ${sec('stall', 'When it stalls', rules, hits.size > 0, badge)}
    ${sec('health', P.labels.health, health)}
    ${sec('streak', P.labels.streak, streak)}
    ${sec('leaks', 'Your four leaks', leaks)}
    ${sec('zones', 'Heart rate zones', zones)}
    ${sec('sleep', 'Sleep', sleep)}
    ${sec('supps', 'Supplements', supps)}
    ${sec('tests', 'Benchmark protocols', tests)}
    ${sec('evidence', 'The evidence', evidence)}
    ${sec('device', 'This device', device)}`;
}

// ───────────────────────────── render + events

function renderTabs() {
  const nav = document.getElementById('tabs');
  nav.hidden = false;
  nav.innerHTML = TABS.map(([v, label]) =>
    `<button class="tab" data-act="nav" data-v="${v}"${S.view === v ? ' aria-current="page"' : ''}>${ICON[v]}<span>${label}</span></button>`).join('');
}

function render() {
  const view = { today: viewToday, week: viewWeek, fuel: viewFuel, status: viewStatus, codex: viewCodex }[S.view];
  // Keep <details> open state across re-renders on the Codex page.
  const open = [...document.querySelectorAll('details.codex[open]')].map(d => d.id);
  applyTheme();
  app().innerHTML = view();
  open.forEach(id => document.getElementById(id)?.setAttribute('open', ''));
  renderTabs();
  S.fresh = false;
  S.levelup = false;
}

function go(v) {
  if (!VIEWS.includes(v)) return;
  S.view = v;
  if (location.hash.slice(1) !== v) history.replaceState(null, '', '#' + v);
  window.scrollTo(0, 0);
}

let toastTimer;
function toast(msg, cls = '') {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = `toast show ${cls}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.className = 'toast'; }, 2600);
}

const ACT = {
  nav: el => go(el.dataset.v),
  date: el => { const n = Number(el.dataset.d); S.date = n === 0 ? today() : T.addDays(S.date, n); },
  goto: el => { S.date = el.dataset.date; go('today'); },
  week: el => { S.week = Math.min(24, Math.max(1, S.week + Number(el.dataset.d))); },
  thisweek: () => { S.week = Math.min(24, Math.max(1, T.weekOf(P, today()))); },
  set: el => {
    const x = day(S.date);
    const a = ((x.sets ||= {})[el.dataset.ex] ||= []);
    const i = Number(el.dataset.i);
    a[i] = !a[i];
  },
  block: el => { const x = day(S.date); (x.blocks ||= {}); x.blocks[el.dataset.i] = !x.blocks[el.dataset.i]; },
  task: el => { const x = day(S.date); (x.tasks ||= {}); x.tasks[el.dataset.i] = !x.tasks[el.dataset.i]; },
  goal: el => {
    const x = day(S.date);
    const g = el.dataset.g;
    if (g === 'session') {
      const pl = planFor(S.date);
      x.sessionDone = !sessionDone(S.date, pl);
      if (!x.sessionDone) delete x.sessionDone;
    } else x[g] = !x[g];
  },
  qty: el => {
    const x = day(S.date);
    const g = el.dataset.g;
    x[g] = Math.max(0, Math.round(((x[g] || 0) + Number(el.dataset.n)) * 10) / 10);
  },
  feed: el => {
    const x = day(S.date);
    x.feeds ||= {};
    const i = el.dataset.i;
    const p = P.nutrition.feeds[i].protein;
    x.feeds[i] = !x.feeds[i];
    x.protein = Math.max(0, (x.protein || 0) + (x.feeds[i] ? p : -p));
  },
  export: () => {
    const blob = new Blob([JSON.stringify(LOG, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `tatakae-log-${today()}.json`;
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  },
  milk: el => { if (el.dataset.v === 'skim') LOG.meta.milk = 'skim'; else delete LOG.meta.milk; },
  lock: async () => { if (VAULT) await keyDel(VAULT.salt); location.reload(); },
};

const CHG = {
  field: el => {
    const x = day(S.date);
    const v = parseFloat(el.value);
    if (Number.isFinite(v) && v > 0) x[el.dataset.k] = v; else delete x[el.dataset.k];
  },
  load: el => {
    const x = day(S.date);
    x.loads ||= {};
    const v = parseFloat(el.value);
    if (Number.isFinite(v) && v >= 0) x.loads[el.dataset.ex] = v; else delete x.loads[el.dataset.ex];
  },
  override: el => {
    const x = day(S.date);
    const v = Number(el.value);
    // Block ticks belong to the old session's layout, so they reset on a swap.
    delete x.blocks;
    delete x.sessionDone;
    if (v === T.dowOf(S.date)) delete x.override; else x.override = v;
  },
  bench: el => {
    const v = el.value.trim();
    const w = el.dataset.w;
    LOG.bench[w] ||= {};
    if (v) LOG.bench[w][el.dataset.t] = v; else delete LOG.bench[w][el.dataset.t];
  },
  since: el => { if (el.value) LOG.meta.since = el.value; else delete LOG.meta.since; },
  import: async el => {
    const file = el.files && el.files[0];
    if (!file) return;
    try {
      const x = JSON.parse(await file.text());
      if (!x || typeof x.days !== 'object') throw new Error('shape');
      LOG.days = { ...LOG.days, ...x.days };
      LOG.bench = { ...LOG.bench, ...(x.bench || {}) };
      LOG.meta = { ...LOG.meta, ...(x.meta || {}) };
      toast(`Imported ${Object.keys(x.days).length} days.`);
    } catch {
      toast("That file isn't a log export from this app.");
    }
  },
};

async function mutate(fn) {
  const before = questDone(S.date);
  await fn();
  saveLog();
  if (!before && questDone(S.date)) {
    S.levelup = true;
    toast('Day held. Tatakae.', 'levelup');
  }
  render();
}

function wire() {
  document.addEventListener('click', e => {
    const el = e.target.closest('[data-act]');
    if (!el || el.disabled || !P) return;
    const fn = ACT[el.dataset.act];
    if (!fn) return;
    e.preventDefault();
    mutate(() => fn(el));
  });
  document.addEventListener('change', e => {
    const el = e.target.closest('[data-chg]');
    if (!el || !P) return;
    const fn = CHG[el.dataset.chg];
    if (fn) mutate(() => fn(el));
  });
  window.addEventListener('hashchange', () => {
    const v = location.hash.slice(1);
    if (VIEWS.includes(v) && v !== S.view) { S.view = v; render(); }
  });
  // An app left open overnight should roll over to the new day.
  document.addEventListener('visibilitychange', () => {
    if (document.hidden || !P) return;
    const t = today();
    if (S.lastToday && S.lastToday !== t) {
      if (S.date === S.lastToday) S.date = t;
      S.lastToday = t;
      render();
    }
  });
}

// ───────────────────────────── gate + boot

function renderGate(err = '') {
  document.getElementById('tabs').hidden = true;
  app().innerHTML = `<section class="gate">
    <p class="gate-mark">Tatakae</p>
    <p class="gate-sub">Beyond the walls by May.</p>
    <form class="win enter" id="gate-form">
      <p class="quest-call">Enter your key to open the plan.</p>
      <label class="gate-label" for="gate-key">Key</label>
      <input id="gate-key" name="key" type="password" autocomplete="current-password" autocapitalize="off" spellcheck="false" required>
      <label class="gate-remember"><input type="checkbox" id="gate-remember" checked> Remember on this device</label>
      <button class="btn-primary" type="submit">Unlock</button>
      <p class="gate-err" role="alert">${esc(err)}</p>
    </form>
  </section>`;
  const form = document.getElementById('gate-form');
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = form.querySelector('button[type=submit]');
    btn.disabled = true;
    btn.textContent = 'Checking…';
    try {
      const key = await deriveKey(document.getElementById('gate-key').value, VAULT);
      P = await openVault(VAULT, key);
      if (document.getElementById('gate-remember').checked) await keyPut(VAULT.salt, key);
      start();
    } catch {
      renderGate("That key didn't open the vault. Check it and try again.");
    }
  });
  setTimeout(() => document.getElementById('gate-key')?.focus(), 60);
}

function start() {
  S.lastToday = today();
  S.date = S.lastToday;
  S.week = Math.min(24, Math.max(1, T.weekOf(P, S.lastToday)));
  const h = location.hash.slice(1);
  if (VIEWS.includes(h)) S.view = h;
  if (!wired) { wire(); wired = true; }
  S.fresh = true;
  render();
}

async function boot() {
  if ('serviceWorker' in navigator && location.protocol === 'https:') {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }
  // Local preview only: ?dev on localhost reads an unencrypted copy that is never deployed.
  const dev = ['localhost', '127.0.0.1'].includes(location.hostname) && new URLSearchParams(location.search).has('dev');
  if (dev) {
    P = await (await fetch('program.dev.json', { cache: 'no-store' })).json();
    return start();
  }
  try {
    VAULT = await (await fetch('vault.json', { cache: 'no-cache' })).json();
  } catch {
    app().innerHTML = notice('red', "Couldn't reach the vault. Check your connection and reload.");
    return;
  }
  const k = await keyGet(VAULT.salt);
  if (k) {
    try { P = await openVault(VAULT, k); return start(); } catch { await keyDel(VAULT.salt); }
  }
  renderGate();
}

boot();
