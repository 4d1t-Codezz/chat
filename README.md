# Chatter

A simple AI chat at https://4d1t-codezz.github.io/chat/

- **Site login:** usernames and passwords you hand out. One device per account at a time.
  The login server is a Google Apps Script web app in `gas/` (runs on your personal Google account,
  so school/work filters that block other hosts still let it through).
- **AI:** each person connects a free [Puter](https://puter.com) account once per browser; Puter pays for the GPT models.

## Managing logins

Run from `gas/` (needs `gas/config.json`, which stays on this Mac):

```bash
node users.mjs add alex            # makes a random password and prints it
node users.mjs add alex MyPass123  # or set one yourself (also resets a password)
node users.mjs remove alex         # kicks them out within 30 seconds
node users.mjs list
```

Only salted hashes are stored (`gas/users.json`, not committed, plus the script's properties).

To change the server code: edit `gas/Code.js`, then `npx @google/clasp push` and
`npx @google/clasp update-deployment AKfycbzN2J8vRn7XLlfS49A-bIMze24kdIgUmAI7DekoYBsFZwXb9RBJm7VUYXG56X57KVvD` from `gas/`.

## One device at a time

The site sends a heartbeat every 30 seconds. While an account has a live session, a login from
anywhere else is refused. Signing out frees it right away; closing the tab frees it after about 90 seconds.
