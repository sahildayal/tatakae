// Encrypts vault/program.json into docs/vault.json (AES-256-GCM, key from
// PBKDF2-SHA256). The plaintext never enters the repo; the ciphertext is the
// backup, and `npm run restore` gets the plaintext back from it.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const SRC = path.join(ROOT, 'vault', 'program.json');
export const OUT = path.join(ROOT, 'docs', 'vault.json');
export const KEYFILE = path.join(os.homedir(), '.arise', 'passphrase');
const ITER = 600_000;

const enc = new TextEncoder();
const dec = new TextDecoder();
const b64 = u8 => Buffer.from(u8).toString('base64');
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));

export function readPassphrase() {
  if (process.env.ARISE_PASSPHRASE) return process.env.ARISE_PASSPHRASE;
  if (fs.existsSync(KEYFILE)) return fs.readFileSync(KEYFILE, 'utf8').trim();
  throw new Error(`No passphrase found. Run "npm run passphrase" first; it saves to ${KEYFILE}.`);
}

async function deriveKey(pass, salt, iter, usage) {
  const base = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter },
    base, { name: 'AES-GCM', length: 256 }, false, [usage]);
}

export async function encryptJSON(obj, pass, salt = crypto.getRandomValues(new Uint8Array(16))) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(pass, salt, ITER, 'encrypt');
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj))));
  return { v: 1, kdf: 'PBKDF2-SHA256', iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}

export async function decryptJSON(vault, pass) {
  const key = await deriveKey(pass, unb64(vault.salt), vault.iter, 'decrypt');
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(vault.iv) }, key, unb64(vault.ct));
  return JSON.parse(dec.decode(pt));
}

// Cheap structural checks so a typo fails here, not on the phone at the gym.
export function validate(P) {
  const errs = [];
  for (const [name, tpl] of Object.entries(P.templates)) {
    if (tpl.length !== 7) errs.push(`template ${name} has ${tpl.length} days, needs 7`);
    for (const id of tpl) if (!P.sessions[id]) errs.push(`template ${name} references missing session ${id}`);
  }
  for (const [id, s] of Object.entries(P.sessions)) {
    if (!['train', 'light'].includes(s.day)) errs.push(`session ${id} has day "${s.day}"`);
    for (const b of s.blocks) if (b.type === 'lift' && !P.lifts[b.ref]) errs.push(`session ${id} references missing lift ${b.ref}`);
  }
  for (const p of P.phases) {
    if (!p.locked && !P.templates[p.template]) errs.push(`phase ${p.id} references missing template ${p.template}`);
    if (!p.locked && !P.nutrition.plans[p.nutrition]) errs.push(`phase ${p.id} references missing nutrition plan ${p.nutrition}`);
  }
  for (const [w, t] of Object.entries(P.weekTemplates || {})) {
    if (!P.templates[t]) errs.push(`week ${w} references missing template ${t}`);
  }
  for (const p of P.phases) {
    if (p.mentor && !P.mentors?.[p.mentor]) errs.push(`phase ${p.id} references missing mentor ${p.mentor}`);
  }
  return errs;
}

async function main() {
  const pass = readPassphrase();

  if (process.argv.includes('--restore')) {
    const P = await decryptJSON(JSON.parse(fs.readFileSync(OUT, 'utf8')), pass);
    fs.mkdirSync(path.dirname(SRC), { recursive: true });
    fs.writeFileSync(SRC, JSON.stringify(P, null, 2) + '\n');
    console.log(`Restored ${path.relative(ROOT, SRC)} from the vault.`);
    return;
  }

  const P = JSON.parse(fs.readFileSync(SRC, 'utf8'));
  const errs = validate(P);
  if (errs.length) {
    console.error('program.json has problems:\n  ' + errs.join('\n  '));
    process.exit(1);
  }

  // Same passphrase → keep the salt, so devices that remembered the key stay unlocked.
  let salt;
  if (fs.existsSync(OUT)) {
    try {
      const old = JSON.parse(fs.readFileSync(OUT, 'utf8'));
      await decryptJSON(old, pass);
      salt = unb64(old.salt);
    } catch { /* new passphrase: new salt */ }
  }

  const vault = await encryptJSON(P, pass, salt);
  fs.writeFileSync(OUT, JSON.stringify(vault) + '\n');
  console.log(`Encrypted ${path.relative(ROOT, SRC)} → ${path.relative(ROOT, OUT)}` +
    (salt ? ' (same key; unlocked devices stay unlocked).' : ' (new key; every device unlocks again once).'));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(e => { console.error(e.message); process.exit(1); });
}
