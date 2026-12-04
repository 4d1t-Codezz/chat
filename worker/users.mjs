#!/usr/bin/env node
// Manage Chatter logins.
//   node users.mjs add <username> [password]   (no password = generate one)
//   node users.mjs remove <username>
//   node users.mjs list
// Only salted hashes are kept (users.json, gitignored) and uploaded as the
// Worker's USERS secret. Plain passwords are shown once, when you add them.
import { pbkdf2Sync, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const file = join(here, 'users.json');
const users = existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : {};
const [cmd, rawName, rawPass] = process.argv.slice(2);
const name = (rawName || '').trim().toLowerCase();

function push() {
  writeFileSync(file, JSON.stringify(users, null, 2));
  execFileSync('npx', ['-y', 'wrangler@4.168.0', 'secret', 'put', 'USERS'], {
    cwd: here, input: JSON.stringify(users), stdio: ['pipe', 'ignore', 'inherit'],
  });
}

if (cmd === 'add' && name) {
  if (!/^[a-z0-9_-]{2,32}$/.test(name)) throw new Error('Usernames: 2-32 letters, numbers, _ or -');
  const password = rawPass || randomBytes(9).toString('base64url');
  const salt = randomBytes(16);
  const hash = pbkdf2Sync(password, salt, 100_000, 32, 'sha256');
  const existed = !!users[name];
  users[name] = { salt: salt.toString('base64'), hash: hash.toString('base64') };
  push();
  console.log(`${existed ? 'Updated' : 'Added'}  username: ${name}   password: ${password}`);
} else if (cmd === 'remove' && name) {
  if (!users[name]) { console.log(`No user "${name}".`); process.exit(1); }
  delete users[name];
  push();
  console.log(`Removed ${name}. Their session ends within 30 seconds.`);
} else if (cmd === 'list') {
  const names = Object.keys(users);
  console.log(names.length ? names.join('\n') : '(no users yet)');
} else {
  console.log('Usage:\n  node users.mjs add <username> [password]\n  node users.mjs remove <username>\n  node users.mjs list');
}
