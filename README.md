# Chatter

A simple AI chat at https://4d1t-codezz.github.io/chat/

- **Site login:** usernames and passwords you hand out. One device per account at a time.
  The login server is a Cloudflare Worker in `worker/` (https://chat-auth.magnol-client-demo.workers.dev).
- **AI:** each person connects a free [Puter](https://puter.com) account once per browser; Puter pays for the GPT models.

## Managing logins

Run from `worker/` (needs `npx wrangler login` once):

```bash
node users.mjs add alex            # makes a random password and prints it
node users.mjs add alex MyPass123  # or set one yourself (also resets a password)
node users.mjs remove alex         # kicks them out within 30 seconds
node users.mjs list
```

Only salted hashes are stored (`worker/users.json`, not committed, plus the Worker's `USERS` secret).

## One device at a time

The site sends a heartbeat every 30 seconds. While an account has a live session, a login from
anywhere else is refused. Signing out frees it right away; closing the tab frees it after about 90 seconds.
