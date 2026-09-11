// Sets the dashboard passphrase: prompts (hidden) twice, saves it to
// ~/.arise/passphrase, re-encrypts the vault, and pushes the new ciphertext.
// Run it in your own terminal — it needs a real keyboard for hidden input.
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { KEYFILE, SRC } from './build.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function askHidden(q) {
  return new Promise(resolve => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    let muted = false;
    rl._writeToOutput = s => { if (!muted) rl.output.write(s); };
    rl.question(q, answer => { rl.close(); rl.output.write('\n'); resolve(answer); });
    muted = true;
  });
}

const run = (cmd, args) => execFileSync(cmd, args, { cwd: ROOT, stdio: 'inherit' });

async function main() {
  if (!process.stdin.isTTY) {
    console.error('Run this in your own terminal (it needs hidden keyboard input): npm run passphrase');
    process.exit(1);
  }
  if (!fs.existsSync(SRC)) {
    console.log('vault/program.json is missing; restoring it with the current passphrase first.');
    run('node', ['scripts/build.mjs', '--restore']);
  }

  const a = await askHidden('New passphrase (10+ characters, typing is hidden): ');
  if (a.length < 10) { console.error('Too short. Use 10 or more characters; a few random words works well.'); process.exit(1); }
  const b = await askHidden('Same again: ');
  if (a !== b) { console.error("Those didn't match. Nothing changed."); process.exit(1); }

  fs.mkdirSync(path.dirname(KEYFILE), { recursive: true });
  fs.writeFileSync(KEYFILE, a + '\n', { mode: 0o600 });
  console.log(`Saved to ${KEYFILE}.`);

  run('node', ['scripts/build.mjs']);
  try {
    run('git', ['add', 'docs/vault.json']);
    run('git', ['commit', '-m', 'Rotate vault key']);
    run('git', ['push']);
    console.log('Pushed. The site picks up the new key in a minute or two; unlock each device once with it.');
  } catch {
    console.log('Vault re-encrypted locally. Commit and push docs/vault.json when ready.');
  }
}

main().catch(e => { console.error(e.message); process.exit(1); });
