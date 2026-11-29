# Tatakae (repo: ARISE)

A private training dashboard, served from GitHub Pages. Rank art and mentor portraits go in `docs/art/` as `.webp` (see `~/.arise/tatakae-art-prompts.md`); the app falls back to painted gradients until they exist.

Everything personal lives in `docs/vault.json`, encrypted with AES-256-GCM under a key derived from a passphrase (PBKDF2-SHA256, 600k iterations). This repo holds only the app shell and that ciphertext. The page decrypts in the browser; a device that unlocks can remember a non-extractable key in IndexedDB. Logs (weights, sets, loads) stay in that device's localStorage and export as JSON.

No build step, no dependencies. Node 20+ for the scripts.

```sh
npm run passphrase   # set or change the passphrase (own terminal), re-encrypt, push
npm run build        # re-encrypt vault/program.json → docs/vault.json
npm run restore      # decrypt docs/vault.json → vault/program.json
npm test             # offline checks: structure, dates, macros, weekly averages, crypto
```

`vault/` is gitignored. The passphrase is read from `ARISE_PASSPHRASE` or `~/.arise/passphrase`.
