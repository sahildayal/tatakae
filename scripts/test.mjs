// Offline checks: program structure, every date through week 24 resolves,
// macros add up to their kcal, weekly averages stay in the cut's band, and the
// vault round-trips. Run: npm test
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

// feeds reach the protein target; the smoothie matches what the feed claims
const feedP = P.nutrition.feeds.reduce((a, f) => a + f.protein, 0);
ok(feedP >= P.nutrition.plans.standard.train.p, `feeds only plan ${feedP} g protein`);
const sm = P.nutrition.smoothie.items.reduce((a, i) => ({ kcal: a.kcal + i.kcal, p: a.p + i.p }), { kcal: 0, p: 0 });
ok(Math.abs(sm.p - P.nutrition.feeds[0].protein) <= 3, `smoothie is ${sm.p.toFixed(0)} g protein, feed says ${P.nutrition.feeds[0].protein}`);
ok(sm.kcal > 600 && sm.kcal < 720, `smoothie is ${sm.kcal} kcal`);

// every phase has a mentor and every mentor has lines
for (const p of P.phases.filter(p => !p.locked)) ok(P.mentors[p.mentor]?.lines.length >= 5, `phase ${p.id} mentor`);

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
const pro = Object.keys(P.prologueDays).length;
ok(n === pro + 24 * 7, `expected ${pro + 24 * 7} days, walked ${n}`);
ok(T.weekOf(P, '2027-05-15') === 24 && T.weekOf(P, '2027-05-17') === 25, 'graduation should fall in week 24');
ok(T.flagsOf(P, T.weekOf(P, '2027-01-01')).holiday, 'New Year should fall in the diet-break week');
ok(T.resolve(P, '2026-11-30').sid === 'w0a' && T.resolve(P, '2026-12-14').sid === 'p1a', 'warm-up weeks then the 6-day template');

// weekly averages: a real deficit, never a crash diet
const rows = [];
for (let w = 1; w <= 24; w++) {
  const { avg } = T.weekFuel(P, w);
  const f = T.flagsOf(P, w);
  const ph = T.phaseOf(P, w);
  if (f.holiday) ok(Math.abs(avg - P.nutrition.plans.maintenance.kcal) < 15, `week ${w}: diet break avg ${avg.toFixed(0)}`);
  else ok(avg >= 1850 && avg <= 2050, `week ${w}: avg ${avg.toFixed(0)} kcal, want 1,850–2,050`);
  rows.push(`wk${String(w).padStart(2)} ${ph.rank.padEnd(3)} ${f.deload ? 'deload ' : f.holiday ? 'break  ' : '       '} ${avg.toFixed(0)} kcal`);
}

// trajectory: ~1% a week early, never faster than 1.3%
ok(T.planKg(P, 0) === 98 && T.planKg(P, 24 * 7) === 80, 'trajectory endpoints');
for (let w = 1; w <= 24; w++) {
  const drop = T.planKg(P, (w - 1) * 7) - T.planKg(P, w * 7);
  ok(drop <= T.planKg(P, (w - 1) * 7) * 0.013 + 1e-9 || w <= 2, `week ${w} plans a ${drop.toFixed(2)} kg drop`);
}

// vault round-trip, and a wrong passphrase fails closed
const v = await encryptJSON(P, 'correct horse battery');
ok(JSON.stringify(await decryptJSON(v, 'correct horse battery')) === JSON.stringify(P), 'vault round-trip');
let wrong = false;
try { await decryptJSON(v, 'wrong passphrase'); } catch { wrong = true; }
ok(wrong, 'wrong passphrase must not decrypt');
ok(!JSON.stringify(v).includes('ALT') && !JSON.stringify(v).includes('Sahil'), 'ciphertext leaks plaintext');

console.log(rows.join('\n'));
console.log(`\n${checks} checks passed.`);
