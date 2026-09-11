// Offline checks: program structure, every date through week 24 resolves,
// macros add up to their kcal, weekly averages hit the plan, and the vault
// round-trips. Run: npm test
import fs from 'node:fs';
import assert from 'node:assert/strict';
import { SRC, encryptJSON, decryptJSON, validate } from './build.mjs';
import * as T from '../docs/plan.js';

const P = JSON.parse(fs.readFileSync(SRC, 'utf8'));
let checks = 0;
const ok = (cond, msg) => { assert.ok(cond, msg); checks++; };

// structure
const errs = validate(P);
ok(errs.length === 0, errs.join('\n'));
ok(T.dowOf(P.start) === 0, 'program start must be a Monday');

// macros add up (4/4/9) within 60 kcal of the stated target
const macroPlans = [];
for (const [name, plan] of Object.entries(P.nutrition.plans)) {
  if (plan.kcal) macroPlans.push([name, plan]);
  else for (const [t, m] of Object.entries(plan)) macroPlans.push([`${name}.${t}`, m]);
}
for (const [name, m] of macroPlans) {
  const sum = m.p * 4 + m.c * 4 + m.f * 9;
  ok(Math.abs(sum - m.kcal) <= 60, `${name}: macros sum to ${sum}, target ${m.kcal}`);
}

// feeds reach the protein target
const feedP = P.nutrition.feeds.reduce((a, f) => a + f.protein, 0);
ok(feedP >= 195, `feeds only plan ${feedP} g protein`);

// every date resolves
const first = Object.keys(P.prologueDays).sort()[0];
const last = T.addDays(T.weekMonday(P, 24), 6);
let d = first, n = 0;
while (d <= last) {
  const pl = T.resolve(P, d);
  ok(['prologue', 'session'].includes(pl.kind), `${d} resolved to ${pl.kind}`);
  ok(pl.fuel && pl.fuel.kcal > 0, `${d} has no fuel`);
  if (pl.kind === 'session') {
    for (const b of pl.s.blocks) {
      if (b.type === 'ladder') ok(P.ladder.weeks[pl.w], `${d}: no ladder step for week ${pl.w}`);
      if (b.type === 'lift') ok(T.exercisesFor(P, b.ref, pl.w, pl.flags).every(e => e.sets >= 1 && e.id && e.name), `${d}: bad exercise list`);
    }
  }
  d = T.addDays(d, 1); n++;
}
ok(n === 3 + 24 * 7, `expected ${3 + 24 * 7} days, walked ${n}`);
ok(T.weekOf(P, '2027-02-28') === 24 && T.weekOf(P, '2027-03-01') === 25, 'week 24 should end 28 Feb 2027');
ok(T.flagsOf(P, T.weekOf(P, '2027-01-01')).holiday, 'New Year should fall in the holiday week');

// weekly averages
const rows = [];
for (let w = 1; w <= 24; w++) {
  const { avg } = T.weekFuel(P, w);
  const f = T.flagsOf(P, w);
  const ph = T.phaseOf(P, w);
  const want = f.holiday ? 2700 : ph.nutrition === 'sharp' ? 2200 : 2000;
  ok(Math.abs(avg - want) < 15, `week ${w}: avg ${avg.toFixed(0)} kcal, want ${want}`);
  rows.push(`wk${String(w).padStart(2)} P${ph.id} ${f.deload ? 'deload ' : f.holiday ? 'holiday' : '       '} ${avg.toFixed(0)} kcal`);
}

// trajectory
ok(T.planKg(P, 0) === 98 && T.planKg(P, 24 * 7) === 78, 'trajectory endpoints');
ok(Math.abs(T.planKg(P, 3.5) - 97.25) < 1e-9, 'trajectory interpolation');

// core rotation reaches every letter in phase 2
const seen = new Set();
for (let w = 7; w <= 13; w++) P.templates.p2.forEach((id, slot) => {
  if (P.sessions[id].blocks.some(b => b.type === 'core')) seen.add(T.coreLetter(P, P.templates.p2, slot, w));
});
ok(seen.size === 4, `phase 2 only reaches core rotations ${[...seen].join('')}`);

// vault round-trip, and a wrong passphrase fails closed
const v = await encryptJSON(P, 'correct horse battery');
ok(JSON.stringify(await decryptJSON(v, 'correct horse battery')) === JSON.stringify(P), 'vault round-trip');
let wrong = false;
try { await decryptJSON(v, 'wrong passphrase'); } catch { wrong = true; }
ok(wrong, 'wrong passphrase must not decrypt');
ok(!JSON.stringify(v).includes('ALT') && !JSON.stringify(v).includes('Sahil'), 'ciphertext leaks plaintext');

console.log(rows.join('\n'));
console.log(`\n${checks} checks passed.`);
