// Chatter login server (Google Apps Script web app).
// Accounts: script property "users" = {"name": {"salt": b64, "hash": b64}}
//   hash = base64(sha256^1000(salt + password)), made by ../worker/users.mjs.
// One script lock wraps every request, so "one device per account" can't race.

var TTL_MS = 90000;          // no heartbeat for 90s = account free again
var MAX_FAILS = 5;
var LOCKOUT_MS = 5 * 60000;
var ITER = 1000;

function doGet() { return out({ status: 404, error: 'Not found' }); }

function doPost(e) {
  var b = {};
  try { b = JSON.parse(e.postData.contents); } catch (_) {}
  var lock = LockService.getScriptLock();
  lock.waitLock(15000);
  try {
    if (b.action === 'login') return out(login(b));
    if (b.action === 'ping') return out(ping(b));
    if (b.action === 'logout') return out(logout(b));
    if (b.action === 'admin') return out(admin(b));
    return out({ status: 404, error: 'Not found' });
  } finally {
    lock.releaseLock();
  }
}

function props() { return PropertiesService.getScriptProperties(); }
function getJSON(k, d) { var v = props().getProperty(k); try { return v ? JSON.parse(v) : d; } catch (_) { return d; } }
function setJSON(k, v) { props().setProperty(k, JSON.stringify(v)); }
function users() { return getJSON('users', {}); }

function login(b) {
  var name = String(b.username || '').trim().toLowerCase();
  var pass = String(b.password || '');
  var now = Date.now();
  if (!name || !pass) return { status: 400, error: 'Enter a username and password.' };

  var fails = getJSON('fail:' + name, { n: 0, until: 0 });
  if (fails.until > now) return { status: 429, error: 'Too many wrong passwords. Try again in a few minutes.' };

  var u = users()[name];
  var ok = u ? hash(pass, u.salt) === u.hash : (hash(pass, 'x'), false);
  if (!ok) {
    fails.n += 1;
    if (fails.n >= MAX_FAILS) { fails.n = 0; fails.until = now + LOCKOUT_MS; }
    setJSON('fail:' + name, fails);
    return { status: 401, error: 'Wrong username or password.' };
  }
  props().deleteProperty('fail:' + name);

  var sess = getJSON('sess:' + name, null);
  if (sess && now - sess.lastSeen < TTL_MS) {
    return { status: 409, error: 'This account is already in use on another device. Sign out there first, or wait a minute after it closes.' };
  }
  var token = name + '.' + Utilities.getUuid().replace(/-/g, '') + Utilities.getUuid().replace(/-/g, '');
  setJSON('sess:' + name, { token: token, lastSeen: now });
  return { status: 200, token: token, username: name };
}

function ping(b) {
  var token = String(b.token || '');
  var name = token.split('.')[0];
  if (!users()[name]) return { status: 401, error: 'Signed out.' };
  var sess = getJSON('sess:' + name, null);
  var now = Date.now();
  if (!sess || sess.token !== token || now - sess.lastSeen >= TTL_MS) {
    return { status: 401, error: 'Your session ended. Please sign in again.' };
  }
  sess.lastSeen = now;
  setJSON('sess:' + name, sess);
  return { status: 200, username: name };
}

function logout(b) {
  var token = String(b.token || '');
  var name = token.split('.')[0];
  var sess = getJSON('sess:' + name, null);
  if (sess && sess.token === token) props().deleteProperty('sess:' + name);
  return { status: 200 };
}

// Used by users.mjs. The first call sets the admin key; later calls must match it.
function admin(b) {
  var key = props().getProperty('adminKey');
  if (!b.key || String(b.key).length < 32) return { status: 403, error: 'Forbidden' };
  if (!key) props().setProperty('adminKey', b.key);
  else if (key !== b.key) return { status: 403, error: 'Forbidden' };
  if (b.users && typeof b.users === 'object') {
    var keep = b.users;
    setJSON('users', keep);
    Object.keys(props().getProperties()).forEach(function (k) {
      if (k.indexOf('sess:') === 0 && !keep[k.slice(5)]) props().deleteProperty(k);
    });
  }
  return { status: 200, users: Object.keys(users()) };
}

function hash(pass, salt) {
  var h = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, salt + pass, Utilities.Charset.UTF_8);
  for (var i = 1; i < ITER; i++) h = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, h);
  return Utilities.base64Encode(h);
}

function out(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}
