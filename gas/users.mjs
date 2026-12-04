#!/usr/bin/env node
// Manage Chatter logins (stored in the Apps Script login server).
//   node users.mjs add <username> [password]   (no password = generate one)
//   node users.mjs remove <username>
//   node users.mjs list
// Only salted hashes are kept: users.json here (gitignored) and the script's properties.
// Plain passwords are shown once, when you add them.
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const file = join(here, 'users.json');
const { url, adminKey } = JSON.parse(readFileSync(join(here, 'config.json'), 'utf8'));
const users = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
const [cmd, rawName, rawPass] = process.argv.slice(2);
const name = (rawName || '').trim().toLowerCase();

// Must match hash() in Code.js: sha256 applied 1000 times to (salt + password).
function hash(password, salt) {
  let h = createHash('sha256').update(salt + password, 'utf8').digest();
  for (let i = 1; i < 1000; i++) h = createHash('sha256').update(h).digest();
  return h.toString('base64');
}

async function push() {
  const r = await fetch(url, {
    method: 'POST', redirect: 'follow', headers: { 'Content-Type': 'text/plain' },
    body: JSON.stringify({ action: 'admin', key: adminKey, users }),
  });
  const data = await r.json();
  if (data.status !== 200) throw new Error('Server refused: ' + (data.error || r.status));
  writeFileSync(file, JSON.stringify(users, null, 2));
  return data.users;
}

if (cmd === 'add' && name) {
  if (!/^[a-z0-9_-]{2,32}$/.test(name)) throw new Error('Usernames: 2-32 letters, numbers, _ or -');
  const password = rawPass || randomBytes(9).toString('base64url');
  const salt = randomBytes(16).toString('base64');
  const existed = !!users[name];
  users[name] = { salt, hash: hash(password, salt) };
  await push();
  console.log(`${existed ? 'Updated' : 'Added'}  username: ${name}   password: ${password}`);
} else if (cmd === 'remove' && name) {
  if (!users[name]) { console.log(`No user "${name}".`); process.exit(1); }
  delete users[name];
  await push();
  console.log(`Removed ${name}. Their session ends within 30 seconds.`);
} else if (cmd === 'list') {
  const names = Object.keys(users);
  console.log(names.length ? names.join('\n') : '(no users yet)');
} else {
  console.log('Usage:\n  node users.mjs add <username> [password]\n  node users.mjs remove <username>\n  node users.mjs list');
}
