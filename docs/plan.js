// Pure date and plan logic. Shared by the browser app and scripts/test.mjs.
// Takes the decrypted program (P) as an argument; holds no data of its own.

export const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

export function parseD(s) {
  const [y, m, d] = s.split('-').map(Number);
  return new Date(y, m - 1, d);
}

export function fmtD(dt) {
  return `${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, '0')}-${String(dt.getDate()).padStart(2, '0')}`;
}

export function addDays(s, n) {
  const d = parseD(s);
  d.setDate(d.getDate() + n);
  return fmtD(d);
}

// a − b in whole days. Rounded so DST-length days don't produce off-by-one.
export function diffDays(a, b) {
  return Math.round((parseD(a) - parseD(b)) / 864e5);
}

export function dowOf(s) {
  return (parseD(s).getDay() + 6) % 7;
}

export function weekOf(P, s) {
  const n = diffDays(s, P.start);
  return n < 0 ? 0 : Math.floor(n / 7) + 1;
}

export function weekMonday(P, w) {
  return addDays(P.start, (w - 1) * 7);
}

export function phaseOf(P, w) {
  return P.phases.find(p => w >= p.weeks[0] && w <= p.weeks[1]) || null;
}

export function flagsOf(P, w) {
  const x = P.special;
  return {
    deload: x.deload.includes(w),
    holiday: x.holiday.includes(w),
    test: x.tests.includes(w),
    panel: x.panel.includes(w),
  };
}

export const easyWeek = f => f.deload || f.holiday;

// A phase's template, unless the week has its own (the warm-up weeks).
export function templateOf(P, ph, w) {
  return (P.weekTemplates && P.weekTemplates[w]) || ph.template;
}

const hasCore = (P, id) => P.sessions[id].blocks.some(b => b.type === 'core');

// Core rotations cycle A→D continuously across weeks, so a 3-core-day
// phase still reaches rotation D.
export function coreLetter(P, tpl, slot, w) {
  const per = tpl.filter(id => hasCore(P, id)).length;
  const before = tpl.slice(0, slot).filter(id => hasCore(P, id)).length;
  return 'ABCD'[(before + (w - 1) * per) % 4];
}

export function exercisesFor(P, ref, w, flags) {
  return P.lifts[ref].exercises.map(e => {
    const x = e.swap && w >= e.swap.from ? { ...e, ...e.swap } : { ...e };
    delete x.swap;
    delete x.from;
    x.sets = easyWeek(flags) ? Math.ceil(e.sets / 2) : e.sets;
    return x;
  });
}

export function fuelFor(P, ph, dayType, flags) {
  const N = P.nutrition.plans;
  if (flags.holiday) return { ...N.maintenance, type: 'maintenance' };
  const type = dayType === 'train' ? 'train' : 'light';
  return { ...N[ph ? ph.nutrition : 'standard'][type], type };
}

// Everything the UI needs to know about one date.
export function resolve(P, date, override) {
  const w = weekOf(P, date);
  if (w === 0) {
    const pro = P.prologueDays[date];
    if (!pro) return { kind: 'before', w, date };
    const flags = flagsOf(P, 0);
    return { kind: 'prologue', w, date, name: pro.name, tasks: pro.tasks, flags, fuel: fuelFor(P, null, pro.day, flags) };
  }
  const ph = phaseOf(P, w);
  if (!ph || ph.locked) return { kind: 'locked', w, date, ph };
  const tpl = P.templates[templateOf(P, ph, w)];
  const dflt = dowOf(date);
  const slot = Number.isInteger(override) && override >= 0 && override < 7 ? override : dflt;
  const sid = tpl[slot];
  const s = P.sessions[sid];
  const flags = flagsOf(P, w);
  return { kind: 'session', w, date, ph, tpl, slot, dflt, sid, s, flags, fuel: fuelFor(P, ph, s.day, flags) };
}

// Planned bodyweight t days after the start, interpolated between trajectory points.
export function planKg(P, t) {
  const pts = P.trajectory.map(([w, kg]) => [w * 7, kg]);
  if (t <= pts[0][0]) return pts[0][1];
  for (let i = 1; i < pts.length; i++) {
    const [t1, k1] = pts[i];
    const [t0, k0] = pts[i - 1];
    if (t <= t1) return k0 + (k1 - k0) * (t - t0) / (t1 - t0);
  }
  return pts[pts.length - 1][1];
}

// Default (no overrides) kcal for each day of week w, plus the average.
export function weekFuel(P, w) {
  const mon = weekMonday(P, w);
  const days = DAYS.map((_, i) => resolve(P, addDays(mon, i)));
  const kcals = days.map(d => d.fuel ? d.fuel.kcal : null).filter(v => v != null);
  const avg = kcals.length ? kcals.reduce((a, b) => a + b, 0) / kcals.length : null;
  return { days, avg };
}
