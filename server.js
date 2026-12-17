require('dotenv').config({ quiet: true }); // Load .env before anything else - auth.js reads JWT_SECRET at import time

const express = require('express');
const http = require('http');
const socketIO = require('socket.io');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const net = require('net');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const { rateLimit, ipKeyGenerator } = require('express-rate-limit');
const auth = require('./auth');
const db = require('./database');
const emailService = require('./email');

const JWT_SECRET = auth.JWT_SECRET; // (generated and remembered by auth.js if not set in .env)

// Returns subfolder names found under public/images/cards (each is a deck style).
// Falls back to ['default'] if the folder is missing/empty so the app never has zero options.
function getAvailableDecks() {
  try {
    const cardsDir = path.join(__dirname, 'public', 'images', 'cards');
    if (!fs.existsSync(cardsDir)) return ['default'];
    const folders = fs.readdirSync(cardsDir, { withFileTypes: true })
      .filter(entry => entry.isDirectory())
      .map(entry => entry.name);
    return folders.length > 0 ? folders : ['default'];
  } catch (error) {
    console.error('Error reading card deck directories:', error);
    return ['default'];
  }
}

// Returns subfolder names found under public/sounds (each is a sound pack).
function getAvailableSoundPacks() {
  try {
    const soundsDir = path.join(__dirname, 'public', 'sounds');
    if (!fs.existsSync(soundsDir)) return ['default'];
    const folders = fs.readdirSync(soundsDir, { withFileTypes: true })
      .filter(entry => entry.isDirectory())
      .map(entry => entry.name);
    return folders.length > 0 ? folders : ['default'];
  } catch (error) {
    console.error('Error reading sound pack directories:', error);
    return ['default'];
  }
}

// --- Input sanitization helpers -------------------------------------------
// Display names, room names, and avatars all get broadcast to every other
// connected client and rendered via innerHTML, so anything accepted here
// needs to be safe by construction. This is a second, server-side layer -
// the client also HTML-escapes everything before display - but keeping
// garbage out of game state and the database in the first place matters too
// (game state gets persisted into game_history, for one).

// Trims, strips control characters, and caps length. Control characters have
// no legitimate use in a display name and could otherwise smuggle things
// like ANSI escape sequences into server logs and other players' consoles.
function sanitizeDisplayName(name, maxLength, fallback) {
  if (typeof name !== 'string') return fallback;
  const cleaned = name.replace(/[\x00-\x1F\x7F]/g, '').trim();
  if (!cleaned) return fallback;
  return cleaned.slice(0, maxLength);
}

// --- Player identity: public IDs vs. reconnect tokens ------------------------
// Every player has TWO different values, and they must never be mixed up:
//
//   player.id             PUBLIC. Random, generated here on the server, sent to
//                         every client in the game state and used to refer to a
//                         player ("target this id", "this id is the current
//                         turn"). It is not a secret and proves nothing. It is
//                         only ever letters/digits/underscore, so it is also
//                         safe to drop into the inline onclick handlers in
//                         index.html.
//
//   player.reconnectToken SECRET. Random, generated here on the server and
//                         handed ONLY to the player's own socket (in the
//                         createRoom/joinRoom/switchToPlayer/attemptReconnect
//                         reply). It is never included in game state, room
//                         previews or the lobby room list. Presenting it is
//                         what lets a (guest) player take their seat back after
//                         a disconnect. Logged-in players are matched by their
//                         verified account instead (and may also use it).
//
// (Previously one client-chosen value did both jobs and was broadcast to
// everyone, so anyone watching a room - or just the lobby - could take over a
// player's seat and read their hidden cards.)
function newPublicId() {
  return 'p_' + crypto.randomBytes(8).toString('hex');
}
function newReconnectToken() {
  return crypto.randomBytes(24).toString('hex');
}
function tokensMatch(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0 || a.length !== b.length) return false;
  return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
}
// Client-supplied tokens: must be a plain string of sane length before we even compare.
function cleanTokenInput(value) {
  return (typeof value === 'string' && value.length > 0 && value.length <= 128) ? value : null;
}
// Is `userData` (a lobby socket entry) the owner of a seat in `room`?
// Logged-in users are matched by account. Guests must present the secret token,
// and only count while their seat is actually disconnected (so "Rejoin" only
// shows when there is something to rejoin).
function ownsSeatInRoom(room, userData) {
  return room.players.some(p => {
    if (p.hasLeft) return false;
    if (userData.userId && p.userId === userData.userId) return true;
    return p.disconnected && tokensMatch(p.reconnectToken, userData.reconnectToken);
  });
}

// Avatars are either a short emoji/text glyph or the filename of an image
// that actually exists in public/images/avatars. Anything else - including
// anything HTML/script-looking - is rejected so the caller keeps their
// existing avatar (or the default) instead.
function isValidAvatarValue(avatar) {
  if (typeof avatar !== 'string' || avatar.length === 0 || avatar.length > 100) return false;

  // Looks like a filename - only accept it if it's actually one of the
  // images on disk, so nothing arbitrary can ride along disguised as one.
  if (/\.(png|jpe?g|gif|webp)$/i.test(avatar)) {
    try {
      const avatarDir = path.join(__dirname, 'public', 'images', 'avatars');
      return fs.existsSync(avatarDir) && fs.readdirSync(avatarDir).includes(avatar);
    } catch (error) {
      return false;
    }
  }

  // Otherwise, treat it as an emoji/short text avatar: reject any HTML
  // metacharacters and cap it to a handful of code points (generous enough
  // for even multi-codepoint emoji sequences).
  if (/[<>&"'`]/.test(avatar)) return false;
  return [...avatar].length <= 8;
}

// --- Socket input hardening -------------------------------------------------
// Socket.IO does NOT catch errors thrown inside event handlers: a single
// exception takes down the whole Node process (and every game running in
// it). Clients also fully control what they send - the payload can be
// missing, the ack callback can be missing, and any field can be any type.
// Every handler is therefore registered through onSafe() (see the
// io.on('connection') block), which guarantees:
//   1. the payload is always a plain object and the callback always a function
//   2. roomCode fields are always short alphanumeric strings (anything else
//      becomes '' and simply resolves to "Room not found")
//   3. an unexpected exception is logged and answered with an error reply
//      instead of crashing the server
// Individual handlers/game functions still validate the fields they use.
const ROOM_CODE_PATTERN = /^[A-Za-z0-9]{1,12}$/;
const ROOM_CODE_FIELDS = ['roomCode', 'currentRoomCode'];
const CHAT_MODES = ['separate', 'unified', 'none'];
const MAX_CHAT_LENGTH = 200;

// --- Chat + game log limits (begin) ------------------------------------------
// The game log is re-sent, in full, to every player and spectator on every
// game-state update, so anything that can grow it without limit is a
// bandwidth/memory amplifier. Chat is capped separately and more tightly so a
// chat flood can never push real game history out of the log.
const MAX_LOG_ENTRIES = 600;         // total entries kept per room
const MAX_CHAT_LOG_ENTRIES = 150;    // of which at most this many may be chat
const MAX_LOBBY_CHAT_HISTORY = 200;  // lobby chat replayed to every new connection

// Returns clean chat text, or null if the message should be dropped. Must be a
// string; control characters and text-direction overrides (which can scramble
// how a line is displayed) are replaced with spaces; 1-200 characters.
function cleanChatText(value) {
  if (typeof value !== 'string') return null;
  const cleaned = value.replace(/[\x00-\x1F\x7F\u202A-\u202E\u2066-\u2069]/g, ' ').trim();
  if (!cleaned || cleaned.length > MAX_CHAT_LENGTH) return null;
  return cleaned;
}

// Drops the oldest chat entries beyond the chat cap, then the oldest entries
// of any kind beyond the total cap.
function trimGameLog(log) {
  let chatCount = 0;
  for (const entry of log) {
    if (entry.type === 'chat') chatCount++;
  }
  for (let i = 0; chatCount > MAX_CHAT_LOG_ENTRIES && i < log.length;) {
    if (log[i].type === 'chat') {
      log.splice(i, 1);
      chatCount--;
    } else {
      i++;
    }
  }
  if (log.length > MAX_LOG_ENTRIES) {
    log.splice(0, log.length - MAX_LOG_ENTRIES);
  }
}

// Every log entry gets an increasing id. Because old entries get trimmed off,
// clients can't tell what's new by comparing array lengths - they compare ids.
function appendLog(room, entry) {
  entry.id = ++room.logSeq;
  room.gameLog.push(entry);
  trimGameLog(room.gameLog);
}
// --- Chat + game log limits (end) --------------------------------------------

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function safeSocketHandler(eventName, handler) {
  return (...args) => {
    const last = args[args.length - 1];
    const callback = typeof last === 'function' ? last : () => {};
    const data = isPlainObject(args[0]) ? args[0] : {};

    for (const field of ROOM_CODE_FIELDS) {
      if (field in data && !(typeof data[field] === 'string' && ROOM_CODE_PATTERN.test(data[field]))) {
        data[field] = '';
      }
    }

    try {
      handler(data, callback);
    } catch (error) {
      console.error(`Error in socket handler "${eventName}":`, error);
      try {
        callback({ success: false, error: 'Something went wrong. Please try again.' });
      } catch (_) { /* callback already used or client gone - nothing more to do */ }
    }
  };
}

// --- Abuse limits ---------------------------------------------------------------
// Many legitimate players can share one IP address (a household, a school, an
// office, a VPN), so limits that count per IP are deliberately HIGH backstops
// against floods, not something a busy group of friends should ever meet. The
// strict limits are tied to one specific thing - one account, one username, one
// connection. Every number can be changed in .env (see _env.example).
function envInt(name, fallback) {
  const value = parseInt(process.env[name], 10);
  return Number.isFinite(value) && value > 0 ? value : fallback;
}
const LIMITS = {
  maxConnectionsPerIp: envInt('MAX_CONNECTIONS_PER_IP', 200),               // open connections at once
  connectionsPerMinutePerIp: envInt('CONNECTIONS_PER_MINUTE_PER_IP', 600),  // new connections per minute
  apiRequestsPer15MinPerIp: envInt('API_REQUESTS_PER_15MIN_PER_IP', 3000),  // all /api requests
  registrationsPerHourPerIp: envInt('REGISTRATIONS_PER_HOUR_PER_IP', 30),
  failedLoginsPer15MinPerIp: envInt('FAILED_LOGINS_PER_15MIN_PER_IP', 100), // wrong passwords, all usernames
  failedLoginsPer15MinPerAccount: envInt('FAILED_LOGINS_PER_ACCOUNT_AND_IP', 10), // wrong passwords for ONE username from one IP
  chatMessagesPer10SecPerIp: envInt('CHAT_MESSAGES_PER_10S_PER_IP', 200),
  roomsCreatedPerMinPerIp: envInt('ROOMS_CREATED_PER_MIN_PER_IP', 60),
  maxRooms: envInt('MAX_ROOMS', 2000),
  maxSpectatorsPerRoom: envInt('MAX_SPECTATORS_PER_ROOM', 100)
};
const connectionsPerIp = new Map(); // ip -> open connections right now

// Which websites' pages may open a socket connection to this server. A browser
// always tells the server which site a page came from (the Origin header), so
// other websites can't quietly make your visitors' browsers connect here. Pages
// served from this server itself are always allowed; add other addresses (a
// separate front-end domain, etc.) with ALLOWED_ORIGINS, or switch the check off
// with ALLOW_ANY_ORIGIN=true. Non-browser clients send no Origin and aren't affected.
const ALLOWED_ORIGINS = new Set();
(process.env.APP_BASE_URL ? [process.env.APP_BASE_URL] : []).concat((process.env.ALLOWED_ORIGINS || '').split(','))
  .map(value => value.trim()).filter(Boolean)
  .forEach(value => { try { ALLOWED_ORIGINS.add(new URL(value).origin.toLowerCase()); } catch (error) { /* ignore malformed entries */ } });
const ALLOW_ANY_ORIGIN = process.env.ALLOW_ANY_ORIGIN === 'true';
const lastOriginWarning = new Map();

function isAllowedSocketOrigin(req) {
  const origin = req.headers.origin;
  if (!origin || ALLOW_ANY_ORIGIN) return true;

  let originUrl;
  try { originUrl = new URL(origin); } catch (error) { return false; }
  if (ALLOWED_ORIGINS.has(originUrl.origin.toLowerCase())) return true;

  // Same site as the page that is being served: Origin's host matches the Host
  // we were addressed as (or, behind a proxy we trust, the forwarded one)
  const hosts = [req.headers.host];
  if (TRUST_PROXY_MODE !== 'off') hosts.push(req.headers['x-forwarded-host']);
  const sameSite = hosts.filter(Boolean)
    .flatMap(value => String(value).split(',')).map(value => value.trim().toLowerCase())
    .includes(originUrl.host.toLowerCase());
  if (sameSite) return true;

  const now = Date.now();
  if (now - (lastOriginWarning.get(origin) || 0) > 60000) {
    lastOriginWarning.set(origin, now);
    console.warn(`Rejected a socket connection from the website ${origin}. If that is one of YOUR addresses, add it to ALLOWED_ORIGINS in .env.`);
  }
  return false;
}

// --- IP address helpers ---
// The same visitor can show up as "1.2.3.4" or "::ffff:1.2.3.4" depending on how
// they connected, so bans and comparisons treat those as one address.
function normalizeIp(ip) {
  if (typeof ip !== 'string') return '';
  let value = ip.trim().toLowerCase();
  if (value.startsWith('::ffff:') && net.isIPv4(value.slice(7))) value = value.slice(7);
  return value;
}
function ipVariants(ip) {
  const normalized = normalizeIp(ip);
  const variants = new Set([typeof ip === 'string' ? ip.trim() : '', normalized]);
  if (net.isIPv4(normalized)) variants.add('::ffff:' + normalized);
  return Array.from(variants).filter(Boolean);
}
function sameIp(a, b) {
  const left = normalizeIp(a);
  return left !== '' && left === normalizeIp(b);
}

// Express 4 doesn't catch errors from async route handlers (the request would
// just hang), so async routes go through this.
function asyncRoute(handler, failureMessage = 'Something went wrong') {
  return (req, res, next) => {
    Promise.resolve(handler(req, res, next)).catch((error) => {
      if (res.headersSent) return;
      if (error && error.code === 'PASSWORD_BUSY') {
        return res.status(503).json({ success: false, error: 'The server is busy. Please try again in a moment.' });
      }
      console.error(`${failureMessage}:`, error);
      res.status(500).json({ success: false, error: failureMessage });
    });
  };
}

// Chat is limited per connection (strict), per logged-in account across ALL of its
// connections (strict - opening more tabs doesn't buy more messages) and per IP
// (a high backstop for guests and floods).
function isChatRateLimited(socket, clientIP, authenticatedUser, kind) {
  if (isSocketRateLimited(`${socket.id}:${kind}`, 5, 10000)) return true;
  if (authenticatedUser && isSocketRateLimited(`u:${authenticatedUser.id}:${kind}`, 5, 10000)) return true;
  return isSocketRateLimited(`ip:${clientIP}:${kind}`, LIMITS.chatMessagesPer10SecPerIp, 10000);
}

const app = express();
const server = http.createServer(app);

// --- Security headers -------------------------------------------------------
// Every script and stylesheet the pages use is now served by this server itself (the Tailwind
// stylesheet is built into public/tailwind.css, and the socket.io client comes from
// /socket.io/socket.io.js), so the policy allows NOTHING from other sites. That matters because
// logins are kept in localStorage, where any script that runs on the page could read them.
//
// helmet's defaults would break this app outright: script-src-attr defaults to 'none', which blocks
// every inline onclick="..." handler (used throughout the pages). 'unsafe-inline' is unavoidable
// for scripts and styles without a much larger refactor, so this policy stops anything being
// pulled in from OUTSIDE (a compromised CDN, an injected <script src>), but it is not a defence
// against script injected inline - which is what escaping all displayed text is for.
//
// Defaults to report-only: violations show up in the browser console instead of anything being
// blocked, so a misjudged directive can't break a live deployment. Set CSP_ENFORCE=true once
// you've loaded each page with the console open and seen no violations (see README.md).
// Some browsers (older Safari in particular) don't count 'self' as covering a WebSocket to the same
// host, so name it explicitly. Only used when the Host header looks like a plain hostname[:port].
function cspWebSocketSource(scheme) {
  return (req) => {
    const host = String((req && req.headers && req.headers.host) || '');
    return /^[a-z0-9.-]+(:\d{1,5})?$/i.test(host) ? `${scheme}://${host}` : "'self'";
  };
}

const CSP_ENFORCE = process.env.CSP_ENFORCE === 'true';
if (!CSP_ENFORCE) {
  console.log('ℹ️  Content-Security-Policy is running in report-only mode (violations are logged in the browser console, nothing is blocked). Set CSP_ENFORCE=true once verified - see README.md "Configuration".');
}

app.use(helmet({
  contentSecurityPolicy: {
    reportOnly: !CSP_ENFORCE,
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      scriptSrcAttr: ["'unsafe-inline'"], // covers onclick="..." and similar inline event handler attributes
      styleSrc: ["'self'", "'unsafe-inline'"], // Tailwind's CDN injects <style> tags at runtime; a handful of pages also use inline style=""
      imgSrc: ["'self'", 'data:'],
      fontSrc: ["'self'"],
      connectSrc: ["'self'", cspWebSocketSource('ws'), cspWebSocketSource('wss')], // all API/socket.io traffic is same-origin
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"], // this app is never meant to be embedded in another site's iframe
      upgradeInsecureRequests: null // would force same-origin requests to https:// even during plain local `npm start` testing over http://
    }
  },
  frameguard: { action: 'deny' } // X-Frame-Options fallback for older/non-CSP-aware clients, matching frameAncestors above
}));

const io = socketIO(server, {
  // No blanket CORS: the pages are served by this same server, so browsers don't
  // need it, and allowRequest below refuses connections started from other websites.
  allowRequest: (req, callback) => callback(null, isAllowedSocketOrigin(req)),
  maxHttpBufferSize: 16 * 1024, // the largest legitimate message is a 200-character chat line
  pingTimeout: 10000, // How long to wait for pong before disconnect (10s)
  pingInterval: 5000, // How often to send ping (5s)
  connectTimeout: 10000 // Connection timeout
});

app.use(express.json({ limit: '10kb' }));

// --- Client IP resolution behind a reverse proxy/CDN -----------------------
// Controls how (and whether) proxy-supplied headers are trusted when
// resolving a request's real client IP - used for rate limiting, IP bans,
// and anything else that keys off "who is making this request". Getting
// this wrong in either direction is bad: trusting headers with nothing
// actually in front of you hands attackers full control over their own
// apparent IP, while failing to trust a header a real proxy did set
// collapses every visitor onto that proxy's own IP (breaking rate limits
// and bans for everyone at once, since they'd all share one key).
//
// Defaults to trusting nothing, which is the correct/safe choice for a bare
// `node server.js` with no proxy in front - this app is meant to be easy for
// anyone to self-host, and plenty of people will run it exactly that way.
// Set the TRUST_PROXY env var to opt in to one of:
//   "cloudflare"  - trust Cloudflare's CF-Connecting-IP header. Correct for
//                   both a standard Cloudflare-proxied domain and a
//                   Cloudflare Tunnel (cloudflared) in front of this app -
//                   in either case Cloudflare's edge is the only thing that
//                   can set this header for traffic that reaches you, and
//                   there's no chain length to worry about (see caveat
//                   below). This is what you want if you followed the
//                   Cloudflare Tunnel setup in the README.
//   a number, e.g. "1" or "2" - trust that many hops of X-Forwarded-For (and
//                   X-Real-IP as a single-value fallback), for a generic
//                   reverse proxy/CDN setup that isn't Cloudflare. 1 = a
//                   single reverse proxy directly in front of Node; 2 = e.g.
//                   a CDN in front of that reverse proxy.
//
// Caveat that applies to every mode above: they all assume the only way
// traffic can reach this process is through the proxy/tunnel you've
// configured. If Node's port is also separately reachable directly (a
// misconfigured firewall, a Cloudflare Tunnel alongside an exposed port,
// etc.), an attacker can hit that path and set these headers themselves,
// same as if TRUST_PROXY were never set at all.
const TRUST_PROXY_RAW = (process.env.TRUST_PROXY || '').trim().toLowerCase();
const TRUST_PROXY_MODE = TRUST_PROXY_RAW === 'cloudflare'
  ? 'cloudflare'
  : /^[1-9]\d*$/.test(TRUST_PROXY_RAW)
    ? 'hops'
    : 'off';
const TRUST_PROXY_HOPS = TRUST_PROXY_MODE === 'hops' ? parseInt(TRUST_PROXY_RAW, 10) : 0;

if (TRUST_PROXY_MODE === 'cloudflare') {
  app.set('trust proxy', 1); // cloudflared/Cloudflare's edge is a single hop in front of us
} else if (TRUST_PROXY_MODE === 'hops') {
  app.set('trust proxy', TRUST_PROXY_HOPS);
}
// mode 'off' (the default): leave Express's own default (false) in place -
// we don't ask it to trust anything either.

if (TRUST_PROXY_MODE === 'off' && (process.env.TRUST_PROXY || '').trim()) {
  console.warn(`⚠️  TRUST_PROXY="${process.env.TRUST_PROXY}" not recognized - expected "cloudflare" or a positive number. Falling back to trusting no proxy at all.`);
}

// Resolves the real client IP given a request's headers and the address of
// whoever is *directly* connected to us (never a header value - that's the
// one thing here a client can't spoof, since it comes from the TCP socket
// itself). Used for both plain HTTP requests and Socket.IO handshakes so the
// two stay consistent.
function resolveClientIp(headers, directRemoteAddr) {
  if (TRUST_PROXY_MODE === 'cloudflare') {
    // Set exclusively by Cloudflare's edge and reflects the actual visitor
    // regardless of X-Forwarded-For chain length - no hop-counting needed.
    return headers['cf-connecting-ip'] || directRemoteAddr || 'unknown';
  }

  if (TRUST_PROXY_MODE === 'hops') {
    // X-Forwarded-For is a left-to-right chain: "who this hop received the
    // request from", with each trusted proxy appending its own observed
    // address to the end as it forwards the request onward. The address
    // our own trust boundary actually observed is therefore the Nth entry
    // counting from the *right* (N = TRUST_PROXY_HOPS) - anything left of
    // that could be anything the original client (or an untrusted
    // intermediary) claimed. Naively taking the first/leftmost entry hands
    // an attacker their pick of IP even when a proxy is correctly in front.
    const forwardedFor = headers['x-forwarded-for'];
    if (forwardedFor) {
      const chain = forwardedFor.split(',').map(ip => ip.trim()).filter(Boolean);
      const trustedIndex = chain.length - TRUST_PROXY_HOPS;
      if (trustedIndex >= 0 && trustedIndex < chain.length) {
        return chain[trustedIndex];
      }
      // Chain shorter than the configured trust depth (misconfigured hop
      // count, or a hop didn't append as expected) - don't guess at an
      // unverified entry; fall through to the options below instead.
    }
    // Some proxies (e.g. nginx's $remote_addr) set this single-value header
    // instead of, or alongside, X-Forwarded-For.
    if (headers['x-real-ip']) {
      return headers['x-real-ip'];
    }
  }

  // mode 'off', or nothing usable matched above: use the raw connection
  // address only - the one thing here a client can never spoof.
  return directRemoteAddr || 'unknown';
}

// Helper to get client IP address
function getClientIP(req) {
  return resolveClientIp(req.headers, req.socket?.remoteAddress || req.connection?.remoteAddress);
}

// --- Rate limiting ---
// Uses the same proxy-aware getClientIP() the ban system already relies on, rather than
// Express's built-in req.ip directly, so HTTP and Socket.IO requests are resolved through
// identical logic (see resolveClientIp above) instead of two different code paths that could
// disagree with each other.
// ipKeyGenerator() is express-rate-limit's own helper for safely normalizing IPv6 addresses
// in custom keys - required to avoid an IPv6-based bypass of the limit.
function rateLimitKey(req) {
  return ipKeyGenerator(getClientIP(req));
}

const tooManyMessage = (text) => ({ success: false, error: text });
const limiterDefaults = { standardHeaders: true, legacyHeaders: false };
const FIFTEEN_MINUTES = 15 * 60 * 1000;

// Catch-all safety net for every /api/ route. (Generous: a household or a class
// browsing profiles, leaderboards and settings all share this one counter.)
const generalApiLimiter = rateLimit({
  ...limiterDefaults,
  windowMs: FIFTEEN_MINUTES,
  max: LIMITS.apiRequestsPer15MinPerIp,
  keyGenerator: rateLimitKey,
  message: tooManyMessage('Too many requests. Please slow down and try again shortly.')
});
app.use('/api/', generalApiLimiter);

// Logging in. Only WRONG passwords count, so signing in normally (from several
// devices, over and over) never uses any of this up. Two limits:
//  - per username from one IP: stops guessing one account's password (strict)
//  - per IP in total: stops trying one password against many usernames (generous
//    enough for a class full of people mistyping at the same moment)
const loginAccountLimiter = rateLimit({
  ...limiterDefaults,
  windowMs: FIFTEEN_MINUTES,
  max: LIMITS.failedLoginsPer15MinPerAccount,
  skipSuccessfulRequests: true,
  keyGenerator: (req) => `${rateLimitKey(req)}:${String(req.body?.username ?? '').toLowerCase().slice(0, 64)}`,
  message: tooManyMessage('Too many failed attempts for this account. Please try again in 15 minutes.')
});
const loginIpLimiter = rateLimit({
  ...limiterDefaults,
  windowMs: FIFTEEN_MINUTES,
  max: LIMITS.failedLoginsPer15MinPerIp,
  skipSuccessfulRequests: true,
  keyGenerator: rateLimitKey,
  message: tooManyMessage('Too many failed login attempts from this network. Please try again in 15 minutes.')
});

// Password change / account deletion: limited per ACCOUNT (not per IP, which used
// to make everyone on a shared connection share one tiny bucket), failures only.
const accountActionLimiter = rateLimit({
  ...limiterDefaults,
  windowMs: FIFTEEN_MINUTES,
  max: 10,
  skipSuccessfulRequests: true,
  keyGenerator: (req) => {
    const token = req.headers.authorization?.split(' ')[1] || req.body?.token;
    const verification = typeof token === 'string' ? auth.verifyToken(token) : { success: false };
    return verification.success ? `u:${verification.user.id}` : rateLimitKey(req);
  },
  message: tooManyMessage('Too many attempts. Please try again in 15 minutes.')
});

// "Forgot password" sends an email, so it is limited per account (so nobody's inbox
// can be flooded - however many IPs the requests come from) and, more loosely, per
// IP. These count requests for names that don't exist too, so the limit itself
// can't be used to find out which accounts exist.
const forgotAccountLimiter = rateLimit({
  ...limiterDefaults,
  windowMs: 60 * 60 * 1000,
  max: 5,
  keyGenerator: (req) => `id:${String(req.body?.identifier ?? '').trim().toLowerCase().slice(0, 100)}`,
  message: tooManyMessage('Too many reset requests for this account. Please try again later.')
});
const forgotIpLimiter = rateLimit({
  ...limiterDefaults,
  windowMs: FIFTEEN_MINUTES,
  max: 30,
  keyGenerator: rateLimitKey,
  message: tooManyMessage('Too many reset requests from this network. Please try again later.')
});
const resetIpLimiter = rateLimit({
  ...limiterDefaults,
  windowMs: FIFTEEN_MINUTES,
  max: 30,
  keyGenerator: rateLimitKey,
  message: tooManyMessage('Too many attempts. Please try again later.')
});

// Verification emails go to an address somebody typed in, so they're capped per ACCOUNT (an
// account can't be used to flood a stranger's inbox) as well as per IP. Every request counts.
const emailSendLimiter = rateLimit({
  ...limiterDefaults,
  windowMs: 60 * 60 * 1000,
  max: 5,
  keyGenerator: (req) => {
    const token = req.headers.authorization?.split(' ')[1] || req.body?.token;
    const verification = typeof token === 'string' ? auth.verifyToken(token) : { success: false };
    return verification.success ? `u:${verification.user.id}` : rateLimitKey(req);
  },
  message: tooManyMessage('Too many verification emails requested. Please try again later.')
});

// Creating accounts - not trying to guess a secret, but worth capping so one
// address can't mass-produce accounts. (Sized so a classroom can all sign up.)
const accountCreationLimiter = rateLimit({
  ...limiterDefaults,
  windowMs: 60 * 60 * 1000,
  max: LIMITS.registrationsPerHourPerIp,
  keyGenerator: rateLimitKey,
  message: tooManyMessage('Too many accounts created from this network. Please try again later.')
});

// Check if IP is banned
function isIPBanned(ip) {
  if (!ip || ip === 'unknown') return false;
  
  try {
    const variants = ipVariants(ip);
    const banned = db.prepare(`SELECT id FROM banned_ips WHERE ip_address IN (${variants.map(() => '?').join(',')})`).get(...variants);
    return !!banned;
  } catch (e) {
    console.error('Error checking IP ban:', e);
    return false;
  }
}

// Middleware to check IP bans on HTTP requests
app.use((req, res, next) => {
  const ip = getClientIP(req);
  
  // Skip IP check for static files
  if (req.path.startsWith('/public/') || req.path.match(/\.(js|css|png|jpg|jpeg|gif|ico)$/)) {
    return next();
  }
  
  if (isIPBanned(ip)) {
    return res.status(403).json({ 
      error: 'Access denied. Your IP address has been banned.',
      banned: true 
    });
  }
  
  next();
});

// Authentication routes
app.post('/api/register', accountCreationLimiter, asyncRoute(async (req, res) => {
  const { username, password, email } = req.body;
  const result = await auth.register(username, password, email);
  
  if (result.success) {
    // The verification token is for the email only - it must never reach the browser
    const { _verification, ...publicResult } = result;
    if (_verification) {
      emailService.sendVerificationEmail(_verification.email, _verification.token).catch(err => {
        console.error('Error sending verification email:', err);
      });
    }
    res.json({ ...publicResult, emailVerificationSent: !!_verification });
  } else {
    res.status(400).json(result);
  }
}, 'Registration failed'));

app.post('/api/login', loginIpLimiter, loginAccountLimiter, asyncRoute(async (req, res) => {
  const { username, password } = req.body;
  const result = await auth.login(username, password);
  
  if (result.success) {
    res.json(result);
  } else {
    res.status(401).json(result);
  }
}, 'Login failed'));

app.post('/api/verify', (req, res) => {
  const { token } = req.body;
  const result = auth.verifyToken(token);
  
  if (result.success) {
    // Check ban status
    const banStatus = checkBanStatus(result.user.id);
    if (banStatus.banned) {
      return res.status(403).json({ 
        success: false, 
        error: 'Account permanently banned',
        banned: true
      });
    }
    if (banStatus.timedOut) {
      return res.status(403).json({ 
        success: false, 
        error: `Account timed out until ${new Date(banStatus.expiresAt).toLocaleString()}`,
        timedOut: true,
        expiresAt: banStatus.expiresAt
      });
    }
    
    // Add role to response
    const user = db.prepare('SELECT role FROM users WHERE id = ?').get(result.user.id);
    res.json({ ...result, role: user?.role || 'user' });
  } else {
    res.status(401).json(result);
  }
});

// Guest login (for backward compatibility)
app.post('/api/guest', accountCreationLimiter, (req, res) => {
  const guestId = `guest_${Date.now()}_${Math.random().toString(36).substr(2, 9)}`;
  res.json({
    success: true,
    isGuest: true,
    guestId: guestId,
    username: `Guest${Math.floor(Math.random() * 9999)}`
  });
});

// Update user deck preference
app.post('/api/user/deck-preference', (req, res) => {
  const { token, deckPreference } = req.body;
  
  // Verify token
  const verification = auth.verifyToken(token);
  if (!verification.success) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  
  // Validate deck preference
  const validDecks = getAvailableDecks();
  if (!validDecks.includes(deckPreference)) {
    return res.status(400).json({ error: 'Invalid deck preference' });
  }
  
  try {
    // Update deck preference
    const updateDeck = db.prepare(`
      UPDATE users
      SET deck_preference = ?
      WHERE id = ?
    `);
    updateDeck.run(deckPreference, verification.user.id);
    db.saveDatabase();
    
    res.json({
      success: true,
      deck_preference: deckPreference
    });
  } catch (error) {
    console.error('Error updating deck preference:', error);
    res.status(500).json({ error: 'Failed to update deck preference' });
  }
});

// GET /api/avatars/images - Get list of available avatar images
app.get('/api/avatars/images', (req, res) => {
  const fs = require('fs');
  const path = require('path');
  const avatarDir = path.join(__dirname, 'public', 'images', 'avatars');
  
  try {
    if (!fs.existsSync(avatarDir)) {
      return res.json({ images: [] });
    }
    
    const files = fs.readdirSync(avatarDir);
    const imageFiles = files.filter(file => {
      const ext = path.extname(file).toLowerCase();
      return ['.png', '.jpg', '.jpeg', '.gif', '.webp'].includes(ext);
    });
    
    res.json({ images: imageFiles });
  } catch (error) {
    console.error('Error reading avatar directory:', error);
    res.status(500).json({ error: 'Failed to load avatar images' });
  }
});

// GET /api/decks - Get list of available card deck styles (one per subfolder of public/images/cards)
app.get('/api/decks', (req, res) => {
  res.json({ decks: getAvailableDecks() });
});

// GET /api/sound-packs - Get list of available sound packs (one per subfolder of public/sounds)
app.get('/api/sound-packs', (req, res) => {
  res.json({ soundPacks: getAvailableSoundPacks() });
});

// GET /api/user/settings - Get current user settings
app.get('/api/user/settings', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1] || req.query.token;
  const verification = auth.verifyToken(token);
  if (!verification.success) return res.status(401).json({ error: 'Unauthorized' });
  
  try {
    const user = db.prepare('SELECT deck_preference, sound_preference, privacy_settings, bio, email, email_verified, pending_email, profanity_filter, avatar FROM users WHERE id = ?').get(verification.user.id);
    const privacy = JSON.parse(user.privacy_settings || '{}');
    res.json({
      deckPreference: user.deck_preference || 'default',
      soundPreference: user.sound_preference || 'default',
      bio: user.bio || '',
      email: user.email || '',
      emailVerified: user.email_verified === 1,
      pendingEmail: user.pending_email || '',
      profanityFilter: user.profanity_filter === 1,
      avatar: user.avatar || '👤',
      privacy: {
        showIndividualStats: privacy.showIndividualStats === true,
        showWinRate: privacy.showWinRate === true,
        showAchievements: privacy.showAchievements === true,
        showMatchHistory: privacy.showMatchHistory === true,
        showOnLeaderboards: privacy.showOnLeaderboards !== false
      }
    });
  } catch (error) {
    console.error('Error fetching settings:', error);
    res.status(500).json({ error: 'Failed to fetch settings' });
  }
});

// POST /api/user/settings - Save user settings
app.post('/api/user/settings', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1] || req.body.token;
  const verification = auth.verifyToken(token);
  if (!verification.success) return res.status(401).json({ error: 'Unauthorized' });
  
  try {
    const { privacy, deckPreference, soundPreference, bio, profanityFilter, avatar } = req.body;
    
    // Build update
    const user = db.prepare('SELECT deck_preference, sound_preference, privacy_settings, bio, email, profanity_filter, avatar FROM users WHERE id = ?').get(verification.user.id);
    const currentPrivacy = JSON.parse(user.privacy_settings || '{}');
    // Only the known switches, and only real true/false values. (This used to spread
    // whatever the client sent straight into the stored settings.)
    const PRIVACY_KEYS = ['showIndividualStats', 'showWinRate', 'showAchievements', 'showMatchHistory', 'showOnLeaderboards'];
    const newPrivacy = {};
    PRIVACY_KEYS.forEach(key => {
      if (typeof currentPrivacy[key] === 'boolean') newPrivacy[key] = currentPrivacy[key];
    });
    if (isPlainObject(privacy)) {
      PRIVACY_KEYS.forEach(key => {
        if (typeof privacy[key] === 'boolean') newPrivacy[key] = privacy[key];
      });
    }
    
    const validDecks = getAvailableDecks();
    const newDeck = validDecks.includes(deckPreference) ? deckPreference : user.deck_preference;
    
    const validSoundPacks = getAvailableSoundPacks();
    const newSound = validSoundPacks.includes(soundPreference) ? soundPreference : user.sound_preference;
    
    // Limit bio to 250 characters
    const newBio = typeof bio === 'string' ? bio.substring(0, 250) : user.bio || '';
    
    // (The email address is NOT changed here any more. It needs the current password and a
    // confirmation link - see POST /api/user/email.)

    // Profanity filter (boolean to integer)
    const newProfanityFilter = profanityFilter === true ? 1 : 0;
    
    // Avatar validation - allow emoji (short) or image filenames that
    // actually exist on disk. Anything else (including HTML/script-looking
    // content) is rejected and the user keeps their existing avatar.
    const newAvatar = isValidAvatarValue(avatar) ? avatar : (user.avatar || '👤');
    
    db.prepare('UPDATE users SET privacy_settings = ?, deck_preference = ?, sound_preference = ?, bio = ?, profanity_filter = ?, avatar = ? WHERE id = ?')
      .run(JSON.stringify(newPrivacy), newDeck, newSound, newBio, newProfanityFilter, newAvatar, verification.user.id);
    db.saveDatabase();
    
    res.json({ success: true });
  } catch (error) {
    console.error('Error saving settings:', error);
    res.status(500).json({ error: 'Failed to save settings' });
  }
});

// POST /api/user/email - Set, change or remove your email address.
// Needs your current password. A new address is emailed a confirmation link and isn't used for
// anything (in particular password reset) until it has been confirmed.
app.post('/api/user/email', accountActionLimiter, emailSendLimiter, asyncRoute(async (req, res) => {
  const token = req.headers.authorization?.split(' ')[1] || req.body.token;
  const verification = auth.verifyToken(token);
  if (!verification.success) return res.status(401).json({ error: 'Unauthorized' });

  const { email, currentPassword } = req.body;
  const result = await auth.changeEmail(verification.user.id, currentPassword, email);
  if (!result.success) {
    return res.status(400).json({ error: result.error });
  }

  if (result.verification) {
    emailService.sendVerificationEmail(result.verification.email, result.verification.token).catch(err => {
      console.error('Error sending verification email:', err);
    });
  }
  res.json({ success: true, status: result.status });
}, 'Failed to update email'));

// POST /api/user/email/resend - Send the confirmation link again
app.post('/api/user/email/resend', emailSendLimiter, (req, res) => {
  const token = req.headers.authorization?.split(' ')[1] || req.body.token;
  const verification = auth.verifyToken(token);
  if (!verification.success) return res.status(401).json({ error: 'Unauthorized' });

  const result = auth.resendEmailVerification(verification.user.id);
  if (!result.success) return res.status(400).json({ error: result.error });

  emailService.sendVerificationEmail(result.verification.email, result.verification.token).catch(err => {
    console.error('Error sending verification email:', err);
  });
  res.json({ success: true });
});

// POST /api/verify-email - Confirm an address from the emailed link (no login needed: the link is the proof)
app.post('/api/verify-email', resetIpLimiter, (req, res) => {
  const result = auth.confirmEmailWithToken(req.body && req.body.token);
  if (result.success) {
    res.json({ success: true });
  } else {
    res.status(400).json({ success: false, error: result.error });
  }
});

// POST /api/user/change-password - Change user password
app.post('/api/user/change-password', accountActionLimiter, asyncRoute(async (req, res) => {
  const token = req.headers.authorization?.split(' ')[1] || req.body.token;
  const verification = auth.verifyToken(token);
  if (!verification.success) return res.status(401).json({ error: 'Unauthorized' });
  
  try {
    const { currentPassword, newPassword } = req.body;
    
    if (typeof currentPassword !== 'string' || typeof newPassword !== 'string' || !currentPassword || !newPassword) {
      return res.status(400).json({ error: 'Current password and new password are required' });
    }
    
    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }
    if (newPassword.length > 72) {
      return res.status(400).json({ error: 'New password must be 72 characters or fewer' });
    }
    
    // Get user's current password hash
    const user = db.prepare('SELECT password_hash, token_version FROM users WHERE id = ?').get(verification.user.id);
    
    // Verify current password
    const isValid = await auth.comparePassword(currentPassword, user.password_hash);
    
    if (!isValid) {
      return res.status(400).json({ error: 'Current password is incorrect' });
    }
    
    // Hash new password and update. Bumping token_version invalidates any
    // other tokens for this account (e.g. a stolen one this change is meant
    // to shut out) - but that would also invalidate the token this very
    // request just authenticated with, so issue a fresh one below rather
    // than leaving the user's own session broken immediately after a
    // successful password change.
    const newHash = await auth.hashPassword(newPassword);
    // Read the version again after the waits above, so two simultaneous changes
    // can't both start from the same number
    const latest = db.prepare('SELECT token_version FROM users WHERE id = ?').get(verification.user.id);
    const newTokenVersion = ((latest && latest.token_version) || 0) + 1;
    db.prepare('UPDATE users SET password_hash = ?, token_version = ? WHERE id = ?').run(newHash, newTokenVersion, verification.user.id);
    db.saveDatabaseNow();

    const newToken = auth.signToken(verification.user.id, verification.user.username, newTokenVersion);
    
    res.json({ success: true, message: 'Password updated successfully', token: newToken });
  } catch (error) {
    if (error && error.code === 'PASSWORD_BUSY') throw error;
    console.error('Error changing password:', error);
    res.status(500).json({ error: 'Failed to change password' });
  }
}, 'Failed to change password'));

// POST /api/user/delete-account - Permanently delete your own account
app.post('/api/user/delete-account', accountActionLimiter, asyncRoute(async (req, res) => {
  const token = req.headers.authorization?.split(' ')[1] || req.body.token;
  const verification = auth.verifyToken(token);
  if (!verification.success) return res.status(401).json({ error: 'Unauthorized' });

  try {
    const { password } = req.body;
    const result = await auth.deleteAccount(verification.user.id, password);

    if (result.success) {
      res.json(result);
    } else {
      res.status(400).json(result);
    }
  } catch (error) {
    if (error && error.code === 'PASSWORD_BUSY') throw error;
    console.error('Error deleting account:', error);
    res.status(500).json({ error: 'Failed to delete account' });
  }
}, 'Failed to delete account'));

// POST /api/forgot-password - Request a password reset email
// Always returns the same generic message regardless of whether the account
// exists, has an email on file, or the email send actually succeeded - this
// endpoint must never be usable to test whether a given username/email has
// an account (user enumeration).
app.post('/api/forgot-password', forgotIpLimiter, forgotAccountLimiter, async (req, res) => {
  const GENERIC_MESSAGE = 'If an account with that username or email exists, we\'ve sent password reset instructions to its email address.';

  try {
    const { identifier } = req.body;
    const result = auth.requestPasswordReset(identifier);

    if (result.found && result.email && result.token) {
      // Fire-and-forget: email sending is not awaited into the response,
      // and its outcome never changes what we tell the client.
      emailService.sendPasswordResetEmail(result.email, result.token).catch(err => {
        console.error('Error sending password reset email:', err);
      });
    }

    res.json({ success: true, message: GENERIC_MESSAGE });
  } catch (error) {
    console.error('Error in forgot-password:', error);
    // Still return the generic message - don't leak internal errors either
    res.json({ success: true, message: GENERIC_MESSAGE });
  }
});

// POST /api/reset-password - Complete a password reset using the emailed token
app.post('/api/reset-password', resetIpLimiter, asyncRoute(async (req, res) => {
  try {
    const { token, newPassword } = req.body;
    const result = await auth.resetPasswordWithToken(token, newPassword);

    if (result.success) {
      // Kick any already-connected session for this account right now, not
      // just future reconnect attempts (token_version already blocks those)
      // - this flow exists precisely for "someone else may have access to
      // my account", so an active session needs to die immediately.
      disconnectUser(result.userId, 'Your password was reset. Please log in again.');
      res.json({ success: true });
    } else {
      res.status(400).json(result);
    }
  } catch (error) {
    if (error && error.code === 'PASSWORD_BUSY') throw error;
    console.error('Error in reset-password:', error);
    res.status(500).json({ success: false, error: 'Failed to reset password' });
  }
}, 'Failed to reset password'));

// --- Moderation: who is allowed to act on whom -------------------------------
// Roles form a ladder: user < moderator (shown as "Admin" in the UI) < admin
// (shown as "Super Admin"). Account-level actions - resetting a password,
// promoting, demoting - are only allowed on someone strictly BELOW your own
// rung. Without that, any moderator could reset the super admin's password and
// log in as them, which makes every other protection here pointless.
const ROLE_RANK = { user: 0, moderator: 1, admin: 2 };
function roleRank(role) {
  return Object.prototype.hasOwnProperty.call(ROLE_RANK, role) ? ROLE_RANK[role] : 0;
}

// User IDs arrive in JSON bodies, so they can be anything. Only a positive
// whole number (or a string of digits) counts; everything else is null.
function parseUserId(value) {
  const id = typeof value === 'number'
    ? value
    : (typeof value === 'string' && /^\d{1,12}$/.test(value) ? Number(value) : NaN);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

// Free-text "reason" fields get stored and shown in the admin log.
function cleanReason(value) {
  return (typeof value === 'string' && value.trim()) ? value.trim().slice(0, 500) : null;
}

// POST /api/moderation/reset-password - Reset user password (staff, for accounts below their own role)
app.post('/api/moderation/reset-password', requireModerator, asyncRoute(async (req, res) => {
  try {
    const userId = parseUserId(req.body.userId);
    const { newPassword } = req.body;
    
    if (!userId || typeof newPassword !== 'string' || !newPassword) {
      return res.status(400).json({ error: 'A valid user ID and new password are required' });
    }
    
    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'New password must be at least 6 characters' });
    }
    if (newPassword.length > 72) {
      return res.status(400).json({ error: 'New password must be 72 characters or fewer' });
    }
    
    const targetUser = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(userId);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Your own password: use Settings (it checks your current one). And never
    // anyone at or above your own role - a moderator resetting the super admin's
    // password would simply be a takeover of that account.
    if (targetUser.id === req.moderator.id) {
      return res.status(403).json({ error: 'Use the Settings page to change your own password' });
    }
    if (roleRank(req.moderator.role) <= roleRank(targetUser.role)) {
      console.warn(`Blocked: ${req.moderator.username} (${req.moderator.role}) tried to reset the password of ${targetUser.username} (${targetUser.role})`);
      return res.status(403).json({ error: 'You can only reset passwords for accounts below your own role' });
    }
    
    // Hash new password and update. Bumping token_version invalidates any
    // session this user already has open - correct here, since forcing a
    // fresh login with the new password is the whole point of an admin
    // resetting someone else's password (unlike the self-service change-
    // password endpoint, there's no "own session" to preserve for the
    // caller - the admin and the target account are different people).
    const newHash = await auth.hashPassword(newPassword);
    db.prepare('UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE id = ?').run(newHash, userId);
    
    // Log the action
    db.prepare(`
      INSERT INTO moderation_actions (target_user_id, moderator_user_id, action_type, reason, created_at)
      VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).run(userId, req.moderator.id, 'password_reset', 'Password reset by admin');
    
    db.saveDatabaseNow();

    // Kick any session the target already has open right now, not just
    // future reconnect attempts - matches disconnectUser()'s use for bans,
    // just with a password-reset-specific message.
    disconnectUser(Number(userId), 'Your password was reset by an administrator. Please log in again.');
    
    res.json({ success: true, message: 'Password reset successfully' });
  } catch (error) {
    if (error && error.code === 'PASSWORD_BUSY') throw error;
    console.error('Error resetting password:', error);
    res.status(500).json({ error: 'Failed to reset password' });
  }
}, 'Failed to reset password'));

// Super admin only (the 'admin' role; the UI calls it "Super Admin"). Runs after requireModerator.
function requireSuperAdmin(req, res, next) {
  if (!req.moderator || req.moderator.role !== 'admin') {
    return res.status(403).json({ error: 'Only the super admin can manage IP bans' });
  }
  next();
}

// Addresses an IP ban must never be placed on: ones that are only ever "this machine" or "inside a
// network" (loopback, private, link-local, carrier-grade NAT, multicast, reserved). Seen by the server,
// they usually mean a proxy is misconfigured (see TRUST_PROXY), and banning one would lock out
// everybody at once - including you.
const NON_BANNABLE_IPS = new net.BlockList();
[
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.168.0.0', 16], ['224.0.0.0', 4], ['240.0.0.0', 4]
].forEach(([address, prefix]) => NON_BANNABLE_IPS.addSubnet(address, prefix, 'ipv4'));
NON_BANNABLE_IPS.addAddress('::', 'ipv6');
NON_BANNABLE_IPS.addAddress('::1', 'ipv6');
NON_BANNABLE_IPS.addSubnet('fc00::', 7, 'ipv6');
NON_BANNABLE_IPS.addSubnet('fe80::', 10, 'ipv6');
NON_BANNABLE_IPS.addSubnet('ff00::', 8, 'ipv6');
function isNonBannableIp(ip) {
  const normalized = normalizeIp(ip);
  const family = net.isIPv4(normalized) ? 'ipv4' : (net.isIPv6(normalized) ? 'ipv6' : null);
  return !family || NON_BANNABLE_IPS.check(normalized, family);
}

function logIpAction(ip, actionType, moderatorId, reason) {
  db.prepare(`INSERT INTO ip_ban_log (ip_address, action_type, moderator_user_id, reason) VALUES (?, ?, ?, ?)`)
    .run(ip, actionType, moderatorId || null, reason || null);
}

// Admin middleware
function requireModerator(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1] || req.body.token || req.query.token;
  const verification = auth.verifyToken(token);
  
  if (!verification.success) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  
  const user = db.prepare('SELECT role FROM users WHERE id = ?').get(verification.user.id);
  if (!user || (user.role !== 'moderator' && user.role !== 'admin')) {
    return res.status(403).json({ error: 'Forbidden: Admin access required' });
  }
  
  // Carry the role we just read from the database (never from the token), so
  // endpoints below can apply the role hierarchy without a second lookup.
  req.moderator = { ...verification.user, role: user.role };
  next();
}

// Check if user is banned or timed out
function checkBanStatus(userId) {
  const user = db.prepare('SELECT banned, timeout_until FROM users WHERE id = ?').get(userId);
  if (!user) return { banned: false, timedOut: false };
  
  if (user.banned) {
    return { banned: true, timedOut: false, permanent: true };
  }
  
  if (user.timeout_until) {
    const timeoutDate = new Date(user.timeout_until);
    if (timeoutDate > new Date()) {
      return { banned: false, timedOut: true, expiresAt: user.timeout_until };
    } else {
      // Timeout expired, clear it
      db.prepare('UPDATE users SET timeout_until = NULL WHERE id = ?').run(userId);
      db.saveDatabaseNow();
    }
  }
  
  return { banned: false, timedOut: false };
}

// GET /api/moderation/users - List all users for admin panel
app.get('/api/moderation/users', requireModerator, (req, res) => {
  try {
    const users = db.prepare(`
      SELECT 
        id, username, role, banned, timeout_until, created_at,
        (SELECT COUNT(*) FROM game_history WHERE winner_user_id = users.id) as games_won
      FROM users
      ORDER BY created_at DESC
    `).all();
    
    const usersWithStatus = users.map(user => ({
      ...user,
      banStatus: checkBanStatus(user.id)
    }));
    
    res.json({ users: usersWithStatus });
  } catch (error) {
    console.error('Error fetching users:', error);
    res.status(500).json({ error: 'Failed to fetch users' });
  }
});

// POST /api/moderation/timeout - Timeout a user for 24 hours
app.post('/api/moderation/timeout', requireModerator, (req, res) => {
  try {
    const userId = parseUserId(req.body.userId);
    const reason = cleanReason(req.body.reason);
    
    if (!userId) {
      return res.status(400).json({ error: 'User ID required' });
    }
    
    const targetUser = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(userId);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    // Prevent timing out admins or other moderators
    if (targetUser.role === 'admin' || targetUser.role === 'moderator') {
      return res.status(403).json({ error: 'Cannot timeout admins or super admins' });
    }
    
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    
    db.prepare('UPDATE users SET timeout_until = ? WHERE id = ?').run(expiresAt, userId);
    
    db.prepare(`
      INSERT INTO moderation_actions (target_user_id, moderator_user_id, action_type, reason, duration_hours, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(userId, req.moderator.id, 'timeout', reason || 'No reason provided', 24, expiresAt);
    
    db.saveDatabaseNow();

    // Don't just block future connections - kick them out right now if
    // they're already connected, rather than leaving an active session
    // running until they happen to disconnect on their own.
    disconnectUser(Number(userId), `Account timed out until ${new Date(expiresAt).toLocaleString()}`);
    
    res.json({ success: true, message: 'User timed out for 24 hours', expiresAt });
  } catch (error) {
    console.error('Error timing out user:', error);
    res.status(500).json({ error: 'Failed to timeout user' });
  }
});

// POST /api/moderation/ban - Permanently ban a user
app.post('/api/moderation/ban', requireModerator, (req, res) => {
  try {
    const userId = parseUserId(req.body.userId);
    const reason = cleanReason(req.body.reason);
    
    if (!userId) {
      return res.status(400).json({ error: 'User ID required' });
    }
    
    const targetUser = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(userId);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    // Prevent banning admins or other moderators
    if (targetUser.role === 'admin' || targetUser.role === 'moderator') {
      return res.status(403).json({ error: 'Cannot ban admins or super admins' });
    }
    
    db.prepare('UPDATE users SET banned = 1, timeout_until = NULL WHERE id = ?').run(userId);
    
    db.prepare(`
      INSERT INTO moderation_actions (target_user_id, moderator_user_id, action_type, reason)
      VALUES (?, ?, ?, ?)
    `).run(userId, req.moderator.id, 'ban', reason || 'No reason provided');
    
    db.saveDatabaseNow();

    // Don't just block future connections - kick them out right now if
    // they're already connected, rather than leaving an active session
    // running until they happen to disconnect on their own.
    disconnectUser(Number(userId), 'Account permanently banned.');
    
    res.json({ success: true, message: 'User permanently banned' });
  } catch (error) {
    console.error('Error banning user:', error);
    res.status(500).json({ error: 'Failed to ban user' });
  }
});

// POST /api/moderation/unban - Lift ban or timeout
app.post('/api/moderation/unban', requireModerator, (req, res) => {
  try {
    const userId = parseUserId(req.body.userId);
    const reason = cleanReason(req.body.reason);
    
    if (!userId) {
      return res.status(400).json({ error: 'User ID required' });
    }
    
    if (!db.prepare('SELECT id FROM users WHERE id = ?').get(userId)) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    db.prepare('UPDATE users SET banned = 0, timeout_until = NULL WHERE id = ?').run(userId);
    
    db.prepare(`
      INSERT INTO moderation_actions (target_user_id, moderator_user_id, action_type, reason)
      VALUES (?, ?, ?, ?)
    `).run(userId, req.moderator.id, 'unban', reason || 'Ban/timeout lifted');
    
    db.saveDatabaseNow();
    
    res.json({ success: true, message: 'Ban/timeout lifted' });
  } catch (error) {
    console.error('Error unbanning user:', error);
    res.status(500).json({ error: 'Failed to unban user' });
  }
});

// GET /api/moderation/log - View moderation action log (account actions and IP bans together)
app.get('/api/moderation/log', requireModerator, (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 50, 1), 200);
    // Moderators can't manage IP bans, so they don't see the addresses either
    const canSeeIps = req.moderator.role === 'admin';

    const actions = db.prepare(`
      SELECT * FROM (
        SELECT 
          ma.id, ma.target_user_id, ma.moderator_user_id, ma.action_type, ma.reason,
          ma.duration_hours, ma.expires_at, ma.created_at,
          target.username as target_username,
          mod.username as moderator_username
        FROM moderation_actions ma
        LEFT JOIN users target ON ma.target_user_id = target.id
        LEFT JOIN users mod ON ma.moderator_user_id = mod.id
        UNION ALL
        SELECT
          -il.id, NULL, il.moderator_user_id, il.action_type, il.reason,
          NULL, NULL, il.created_at,
          il.ip_address,
          mod.username
        FROM ip_ban_log il
        LEFT JOIN users mod ON il.moderator_user_id = mod.id
      )
      ORDER BY created_at DESC, id DESC
      LIMIT ?
    `).all(limit);

    res.json({ actions: canSeeIps ? actions : actions.filter(a => !String(a.action_type).startsWith('ip_')) });
  } catch (error) {
    console.error('Error fetching mod log:', error);
    res.status(500).json({ error: 'Failed to fetch moderation log' });
  }
});

// POST /api/moderation/promote - Promote a regular user to moderator (super admin only)
app.post('/api/moderation/promote', requireModerator, (req, res) => {
  try {
    if (req.moderator.role !== 'admin') {
      return res.status(403).json({ error: 'Only admins can promote users' });
    }
    
    const userId = parseUserId(req.body.userId);
    if (!userId) {
      return res.status(400).json({ error: 'User ID required' });
    }
    
    const targetUser = db.prepare('SELECT id, role, banned FROM users WHERE id = ?').get(userId);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Only regular users can be promoted. This used to run an unconditional
    // "set role = moderator", so pointing it at a super admin quietly DEMOTED
    // them, and it happily "promoted" accounts that didn't exist.
    if (targetUser.role !== 'user') {
      return res.status(400).json({ error: 'Only regular users can be promoted' });
    }
    if (targetUser.banned) {
      return res.status(400).json({ error: 'A banned account cannot be promoted' });
    }
    
    db.prepare('UPDATE users SET role = ? WHERE id = ?').run('moderator', userId);
    
    // Log the promotion
    db.prepare(`
      INSERT INTO moderation_actions (target_user_id, moderator_user_id, action_type, reason)
      VALUES (?, ?, ?, ?)
    `).run(userId, req.moderator.id, 'promote', cleanReason(req.body.reason) || 'Promoted to admin');
    
    db.saveDatabaseNow();
    
    res.json({ success: true, message: 'User promoted to admin' });
  } catch (error) {
    console.error('Error promoting user:', error);
    res.status(500).json({ error: 'Failed to promote user' });
  }
});

// POST /api/moderation/demote - Demote a moderator to regular user (super admin only)
app.post('/api/moderation/demote', requireModerator, (req, res) => {
  try {
    if (req.moderator.role !== 'admin') {
      return res.status(403).json({ error: 'Only admins can demote users' });
    }
    
    const userId = parseUserId(req.body.userId);
    if (!userId) {
      return res.status(400).json({ error: 'User ID required' });
    }
    
    const targetUser = db.prepare('SELECT id, role FROM users WHERE id = ?').get(userId);
    if (!targetUser) {
      return res.status(404).json({ error: 'User not found' });
    }
    if (targetUser.role === 'admin') {
      return res.status(403).json({ error: 'Cannot demote super admins' });
    }
    // Used to succeed (and write a log entry) for any account at all.
    if (targetUser.role !== 'moderator') {
      return res.status(400).json({ error: 'That user is not an admin' });
    }
    
    db.prepare('UPDATE users SET role = ? WHERE id = ?').run('user', userId);
    
    // Log the demotion
    db.prepare(`
      INSERT INTO moderation_actions (target_user_id, moderator_user_id, action_type, reason)
      VALUES (?, ?, ?, ?)
    `).run(userId, req.moderator.id, 'demote', cleanReason(req.body.reason) || 'Demoted to user');
    
    db.saveDatabaseNow();
    
    res.json({ success: true, message: 'User demoted to regular user' });
  } catch (error) {
    console.error('Error demoting user:', error);
    res.status(500).json({ error: 'Failed to demote user' });
  }
});

// POST /api/moderation/ban-ip - Ban an IP address (super admin only)
app.post('/api/moderation/ban-ip', requireModerator, requireSuperAdmin, (req, res) => {
  try {
    const ip = normalizeIp(typeof req.body.ip === 'string' ? req.body.ip : '');
    
    if (!net.isIP(ip)) {
      return res.status(400).json({ error: 'A valid IP address is required' });
    }

    // Loopback, private and similar addresses are never a real visitor - banning one would lock out
    // everyone (usually it means TRUST_PROXY isn't set up for a proxy/tunnel in front of the server).
    if (isNonBannableIp(ip)) {
      return res.status(400).json({ error: 'That is a private or local address, not a visitor on the internet. Banning it could lock everyone out. (If every visitor appears to have this address, check the TRUST_PROXY setting.)' });
    }

    // Two more ways an IP ban can lock the wrong people out: banning the address you
    // are using yourself, and banning one a staff member is online from right
    // now. (Remember an IP address can be shared by many people - a whole
    // household or school - and a ban applies to all of them.)
    if (sameIp(ip, getClientIP(req))) {
      return res.status(403).json({ error: "You can't ban the IP address you are connected from" });
    }
    const staffOnlineFromThere = Array.from(lobbySockets.values())
      .some(user => (user.role === 'admin' || user.role === 'moderator') && sameIp(user.ip, ip));
    if (staffOnlineFromThere) {
      return res.status(403).json({ error: 'An admin is online from that IP address right now' });
    }
    
    // Check if already banned
    const variants = ipVariants(ip);
    const existing = db.prepare(`SELECT id FROM banned_ips WHERE ip_address IN (${variants.map(() => '?').join(',')})`).get(...variants);
    if (existing) {
      return res.status(400).json({ error: 'IP address already banned' });
    }
    
    const reason = cleanReason(req.body.reason) || 'No reason provided';
    db.prepare(`
      INSERT INTO banned_ips (ip_address, reason, banned_by)
      VALUES (?, ?, ?)
    `).run(ip, reason, req.moderator.id);
    logIpAction(ip, 'ip_ban', req.moderator.id, reason);
    
    db.saveDatabaseNow();
    
    // Disconnect any active connections from this IP
    disconnectIP(ip);
    
    res.json({ success: true, message: 'IP address banned' });
  } catch (error) {
    console.error('Error banning IP:', error);
    res.status(500).json({ error: 'Failed to ban IP' });
  }
});

// POST /api/moderation/unban-ip - Unban an IP address (super admin only).
// If you ever ban yourself out, stop the server and run: node unban-ip.js <address>
app.post('/api/moderation/unban-ip', requireModerator, requireSuperAdmin, (req, res) => {
  try {
    const ip = normalizeIp(typeof req.body.ip === 'string' ? req.body.ip : '');
    
    if (!net.isIP(ip)) {
      return res.status(400).json({ error: 'A valid IP address is required' });
    }
    
    const variants = ipVariants(ip);
    db.prepare(`DELETE FROM banned_ips WHERE ip_address IN (${variants.map(() => '?').join(',')})`).run(...variants);
    logIpAction(ip, 'ip_unban', req.moderator.id, cleanReason(req.body.reason));
    db.saveDatabaseNow();
    
    res.json({ success: true, message: 'IP address unbanned' });
  } catch (error) {
    console.error('Error unbanning IP:', error);
    res.status(500).json({ error: 'Failed to unban IP' });
  }
});

// GET /api/moderation/banned-ips - Get list of banned IPs (super admin only)
app.get('/api/moderation/banned-ips', requireModerator, requireSuperAdmin, (req, res) => {
  try {
    const bannedIPs = db.prepare(`
      SELECT 
        bi.*,
        u.username as banned_by_username
      FROM banned_ips bi
      LEFT JOIN users u ON bi.banned_by = u.id
      ORDER BY bi.banned_at DESC
    `).all();
    
    res.json({ ips: bannedIPs });
  } catch (error) {
    console.error('Error fetching banned IPs:', error);
    res.status(500).json({ error: 'Failed to fetch banned IPs' });
  }
});

// GET /api/moderation/online-users - Get currently online users with IP addresses (admin only)
app.get('/api/moderation/online-users', requireModerator, (req, res) => {
  try {
    const users = Array.from(lobbySockets.values()).map(user => {
      let avatar = '👤';
      let elo = null;
      
      // Fetch avatar and elo from database for authenticated users
      if (user.isAuthenticated && user.userId) {
        try {
          const userRecord = db.prepare('SELECT avatar FROM users WHERE id = ?').get(user.userId);
          if (userRecord && userRecord.avatar) {
            avatar = userRecord.avatar;
          }
          
          // Fetch Elo rating
          const statsRecord = db.prepare('SELECT elo_rating FROM user_stats WHERE user_id = ?').get(user.userId);
          if (statsRecord && statsRecord.elo_rating) {
            elo = statsRecord.elo_rating;
          }
        } catch (e) {
          // Ignore database errors
        }
      }
      
      return {
        username: user.username,
        isAuthenticated: user.isAuthenticated,
        userId: user.userId,
        inGame: user.inGame,
        role: user.role || 'user',
        ip: req.moderator.role === 'admin' ? (user.ip || 'unknown') : null, // addresses are for the super admin, who is the only one who can act on them
        avatar: avatar,
        elo: elo
      };
    });
    
    res.json({ users });
  } catch (error) {
    console.error('Error fetching online users:', error);
    res.status(500).json({ error: 'Failed to fetch online users' });
  }
});


// Serve static files from the 'public' directory
app.use(express.static(path.join(__dirname, 'public')));

// Root route - redirect based on auth status
app.get('/', (req, res) => {
  res.redirect('/login.html');
});

// Serve the game interface
app.get('/game.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Serve the rules page
app.get('/rules.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'rules.html'));
});

// Serve the settings page
app.get('/settings.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'settings.html'));
});

// Serve the admin page
app.get('/admin.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// Serve the lobby page
app.get('/lobby.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'lobby.html'));
});

// Serve the create game page
app.get('/create-game.html', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'create-game.html'));
});

// Game state storage
const rooms = new Map();
const disconnectionTimers = new Map(); // Map of playerId -> timeout
const DISCONNECTION_GRACE_PERIOD = 30000; // 30 seconds
const DECISION_TIMEOUT_MS = 15000; // how long anyone gets to respond / reveal / choose before the server decides for them

// --- Socket.io rate limiting ---
// express-rate-limit only works on HTTP requests, so socket events (chat spam,
// room-creation spam) need their own lightweight throttle. Tracks recent event
// timestamps per key in memory; keys are cleaned up on disconnect so this doesn't
// grow unbounded over a long-running server.
const socketEventTimestamps = new Map(); // key -> array of timestamps (ms)

function isSocketRateLimited(key, maxEvents, windowMs) {
  const now = Date.now();
  const recent = (socketEventTimestamps.get(key) || []).filter(t => now - t < windowMs);

  if (recent.length >= maxEvents) {
    socketEventTimestamps.set(key, recent); // keep pruned even when blocking
    return true;
  }

  recent.push(now);
  socketEventTimestamps.set(key, recent);
  return false;
}

// Like isSocketRateLimited(), but only LOOKS at the budget - it doesn't spend any of it.
// Used where only failures should count (see checkRoomPassword).
function isSocketRateExhausted(key, maxEvents, windowMs) {
  const now = Date.now();
  const recent = (socketEventTimestamps.get(key) || []).filter(t => now - t < windowMs);
  return recent.length >= maxEvents;
}

function recordSocketRateEvent(key) {
  const list = socketEventTimestamps.get(key) || [];
  list.push(Date.now());
  socketEventTimestamps.set(key, list);
}

// Room password check shared by previewRoom and joinRoom. Only WRONG passwords use up the
// 5-per-minute budget (per IP and room). Before, every attempt - including correct ones, and
// both the preview and the join of a single person - counted, so only about two people a
// minute from one network could get into a password-protected room.
function checkRoomPassword(room, roomCode, clientIP, supplied) {
  const key = `${clientIP}:joinRoomPassword:${roomCode}`;
  if (isSocketRateExhausted(key, 5, 60000)) {
    return { ok: false, error: 'Too many incorrect password attempts. Please wait a minute and try again.' };
  }
  const given = typeof supplied === 'string' ? supplied : '';
  if (!given) {
    // Not a guess - the client just hasn't been asked for the password yet
    return { ok: false, passwordRequired: true, error: 'This room is password protected' };
  }
  if (tokensMatch(room.password, given)) return { ok: true };
  recordSocketRateEvent(key);
  return { ok: false, passwordRequired: true, error: 'Incorrect password' };
}

function clearSocketRateLimits(socketId) {
  for (const key of socketEventTimestamps.keys()) {
    if (key.startsWith(`${socketId}:`)) {
      socketEventTimestamps.delete(key);
    }
  }
}

// clearSocketRateLimits() only removes keys prefixed with a socket.id, so
// keys scoped to something longer-lived (e.g. an IP address, for limits that
// need to survive a reconnect) are never cleaned up that way. Sweep the
// whole map periodically and drop any entry with no timestamps left inside
// a generous retention window, so a long-running server doesn't slowly
// accumulate one stale entry per unique key ever seen.
const RATE_LIMIT_RETENTION_MS = 15 * 60 * 1000; // 15 minutes - comfortably longer than any window in use
function cleanStaleRateLimitEntries() {
  const now = Date.now();
  for (const [key, timestamps] of socketEventTimestamps.entries()) {
    const recent = timestamps.filter(t => now - t < RATE_LIMIT_RETENTION_MS);
    if (recent.length === 0) {
      socketEventTimestamps.delete(key);
    } else if (recent.length !== timestamps.length) {
      socketEventTimestamps.set(key, recent);
    }
  }
}
setInterval(cleanStaleRateLimitEntries, 5 * 60 * 1000);

// Card definitions
const CARDS = ['Duke', 'Assassin', 'Captain', 'Ambassador', 'Contessa'];
const INQUISITOR_CARDS = ['Duke', 'Assassin', 'Captain', 'Inquisitor', 'Contessa'];

const ACTIONS = {
  income: { name: 'Income', coins: 1, blockable: false, challengeable: false },
  foreignAid: { name: 'Foreign Aid', coins: 2, blockable: true, blocker: ['Duke'], challengeable: false },
  tax: { name: 'Tax', coins: 3, blockable: false, challengeable: true, card: 'Duke' },
  assassinate: { name: 'Assassinate', cost: 3, blockable: true, blocker: ['Contessa'], challengeable: true, card: 'Assassin' },
  steal: { name: 'Steal', coins: 2, blockable: true, blocker: ['Captain', 'Ambassador', 'Inquisitor'], challengeable: true, card: 'Captain' },
  exchange: { name: 'Exchange', blockable: false, challengeable: true, card: 'Ambassador' },
  examine: { name: 'Examine', blockable: false, challengeable: true, card: 'Inquisitor' },
  coup: { name: 'Coup', cost: 7, blockable: false, challengeable: false }
};

// Utility functions
function generateRoomCode() {
  return Math.random().toString(36).substring(2, 8).toUpperCase();
}

// Fisher-Yates shuffle algorithm - guarantees truly random shuffle
function fisherYatesShuffle(array) {
  for (let i = array.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [array[i], array[j]] = [array[j], array[i]];
  }
  return array;
}

function shuffleDeck(useInquisitor = false, playerCount = 0) {
  const deck = [];
  const cardSet = useInquisitor ? INQUISITOR_CARDS : CARDS;
  
  // Determine how many of each card based on player count
  let cardsPerRole = 3; // Default: 2-6 players
  if (playerCount >= 9) {
    cardsPerRole = 5; // 9-10 players
  } else if (playerCount >= 7) {
    cardsPerRole = 4; // 7-8 players
  }
  
  cardSet.forEach(card => {
    for (let i = 0; i < cardsPerRole; i++) {
      deck.push(card);
    }
  });
  return fisherYatesShuffle(deck);
}

function createRoom(roomCode, options = {}) {
  return {
    code: roomCode,
    name: options.name || null,
    players: [],
    spectators: [],
    state: 'lobby',
    deck: [],
    currentPlayerIndex: 0,
    actionInProgress: null,
    gameLog: [],
    logSeq: 0, // id of the most recent log entry (see appendLog)
    turnOpen: false, // true while the current player is yet to act (see "Keeping a game moving")
    rematchInvites: new Set(), // one-time passes for people coming over from the previous game (see playAgain)
    pendingResponses: new Set(),
    useInquisitor: options.useInquisitor || false,
    allowSpectators: options.allowSpectators !== false, // Default to true
    chatMode: options.chatMode || 'separate', // Default to separate
    password: options.password || null, // Optional password protection
    ranked: options.ranked !== false, // Default to ranked (true)
    anonymousMode: options.anonymousMode || false, // Default to false
    allowLargeGames: options.allowLargeGames || false, // Default to false
    gameStartTime: null, // Track when game starts
    gameEndTime: null, // Track when game ends
    eliminationOrder: [] // Track order of elimination: [{playerId, playerName, coins, placement}]
  };
}

function addLogToRoom(room, message, type = 'info', character = null) {
  appendLog(room, {
    time: Date.now(),
    message,
    type, // 'info', 'action', 'challenge', 'block', 'success', 'fail'
    character // 'Duke', 'Assassin', 'Captain', 'Ambassador', 'Inquisitor', 'Contessa', or action names
  });
}

// Anonymous mode hides who is who while the game is being played; everything is
// revealed once it ends. "Hiding" has to mean more than showing a different name
// on screen: everything that identifies the real person (account name, account
// id, avatar, stats, guest/logged-in status) must stay out of what is sent to
// clients, otherwise anyone looking at the network traffic can read it off.
function isAnonymousPlay(room) {
  return room.anonymousMode === true && room.state === 'playing';
}
const ANONYMOUS_AVATAR = '🎭';

function getDisplayName(room, player) {
  // In anonymous mode during gameplay, use anonymous names
  if (room.anonymousMode && room.state === 'playing' && player.anonymousName) {
    return player.anonymousName;
  }
  return player.name;
}

// The host is the first player still in the room (the creator, or whoever is
// next in line if they've left). Only the host can start the game.
function getRoomHost(room) {
  return room.players.find(p => !p.hasLeft) || null;
}

// Game actions only mean anything while a game is actually running. Without
// this gate they could be used in the lobby (the first player in the list was
// treated as "the current player" before any game existed) or after the game
// had ended.
const NOT_IN_PROGRESS = { success: false, error: 'The game is not in progress' };
function gameIsRunning(room) {
  return room.state === 'playing';
}

function getPlayerBySocketId(room, socketId) {
  return room.players.find(p => p.socketId === socketId);
}

function getSpectatorBySocketId(room, socketId) {
  return room.spectators.find(s => s.socketId === socketId);
}

function getPlayerById(room, playerId) {
  return room.players.find(p => p.id === playerId);
}

function generateAnonymousName(usedNames) {
  try {
    const titles = ['Ambassador', 'Assassin', 'Captain', 'Contessa', 'Duke', 'Inquisitor'];
    const fs = require('fs');
    const path = require('path');
    
    // Read names from the public directory
    const namesPath = path.join(__dirname, 'public', 'randomnames.txt');
    const names = fs.readFileSync(namesPath, 'utf-8')
      .split('\n')
      .map(n => n.trim())
      .filter(n => n.length > 0);
    
    let attempts = 0;
    let anonymousName;
    
    do {
      const title = titles[Math.floor(Math.random() * titles.length)];
      const name = names[Math.floor(Math.random() * names.length)];
      anonymousName = `${title}${name}`;
      attempts++;
    } while (usedNames.has(anonymousName) && attempts < 100);
    
    usedNames.add(anonymousName);
    return anonymousName;
  } catch (error) {
    console.error('Error generating anonymous name:', error);
    return `Player${Math.floor(Math.random() * 1000)}`;
  }
}

function emitToRoom(roomCode, event, customData = null) {
  const room = rooms.get(roomCode);
  if (!room) return;
  
  // If custom data is provided, send it directly
  if (customData !== null) {
    room.players.forEach(player => {
      if (!player.hasLeft) {
        io.to(player.socketId).emit(event, customData);
      }
    });
    room.spectators.forEach(spectator => {
      if (!spectator.hasLeft) {
        io.to(spectator.socketId).emit(event, customData);
      }
    });
    return;
  }
  
  // Otherwise, send personalized game state to each player who hasn't left
  room.players.forEach(player => {
    if (!player.hasLeft) {
      io.to(player.socketId).emit(event, getPublicGameState(room, player.socketId, false));
    }
  });

  // Send spectator view to all spectators
  room.spectators.forEach(spectator => {
    if (!spectator.hasLeft) {
      io.to(spectator.socketId).emit(event, getPublicGameState(room, spectator.socketId, true));
    }
  });
}

// Helper function to clear action and associated timeout
function clearActionAndTimeout(room) {
  if (room.responseTimeout) {
    clearTimeout(room.responseTimeout);
    room.responseTimeout = null;
  }
  if (room.actionInProgress && room.actionInProgress.responseTimeout) {
    clearTimeout(room.actionInProgress.responseTimeout);
    room.actionInProgress.responseTimeout = null;
  }
  room.actionInProgress = null;
}

// ===========================================================================
// Keeping a game moving
// ===========================================================================
// A game is a chain of "somebody has to do something" steps, each with a clock. The chain used to
// break when a player LEFT (forfeited) halfway through one: the step waiting for them was never
// re-checked, nothing restarted its clock, and the game sat there forever. Everything below
// exists so that whenever the set of people who can act changes - someone responds, forfeits,
// is banned, or reconnects - the game is re-examined and either moves on or is told exactly
// what it is still waiting for.
//
//   room.turnOpen   true from the moment a turn begins until the current player's action is
//                   accepted. It's what tells "their turn hasn't started yet" apart from "their
//                   action is finished and we're just waiting for reveals to complete".
//   settleAction()  the single place that decides what an action waiting for responses does next
//   reconcileGame() "has anything stalled?" - safe to call at any time

function clearPlayerTimers(player) {
  ['revealTimeout', 'exchangeTimeout', 'showCardTimeout', 'examineTimeout'].forEach(key => {
    if (player[key]) {
      clearTimeout(player[key]);
      player[key] = null;
    }
  });
}

function stopResponseTimer(room) {
  if (room.responseTimeout) {
    clearTimeout(room.responseTimeout);
    room.responseTimeout = null;
  }
  if (room.actionInProgress && room.actionInProgress.responseTimeout) {
    clearTimeout(room.actionInProgress.responseTimeout);
    room.actionInProgress.responseTimeout = null;
  }
}

// Starts the clock for the people the current action is waiting on. The callback remembers WHICH
// action it belongs to: if that action has been finished or replaced by the time it fires, it does
// nothing. (Several code paths used to drop an action without stopping its clock, and the old
// clock then resolved the NEXT player's action early.)
function startResponseTimer(room) {
  const action = room.actionInProgress;
  if (!action) return;
  stopResponseTimer(room);

  const timer = setTimeout(() => {
    if (room.actionInProgress !== action || room.state !== 'playing') return;
    action.responseTimeout = null;
    room.responseTimeout = null;
    if (action.pendingChallengeResolution || action.pendingBlockChallengeResolution) return;

    if (action.phase === 'block') {
      finishUnchallengedBlock(room);
    } else if (action.phase === 'waiting') {
      if (action.action === 'foreignAid') {
        addLogToRoom(room, `No one blocked Foreign Aid`, 'info');
      }
      resolveAction(room);
    }
    emitToRoom(room.code, 'gameState');
  }, DECISION_TIMEOUT_MS);

  action.responseTimeout = timer;
  room.responseTimeout = timer;
}

function anyoneOwesSomething(room) {
  return room.players.some(p => p.mustRevealInfluence || p.mustChooseExchange || p.mustShowCardToExaminer || p.mustChooseExamine);
}

// If the current player's action is finished but nothing ever started the next turn, start it.
function advanceIfStalled(room) {
  if (room.state !== 'playing') return;
  if (room.turnOpen) return;                // their turn is simply still waiting for them to act
  if (room.actionInProgress) return;        // an action is still being decided
  if (anyoneOwesSomething(room)) return;    // whoever finishes their reveal/choice will advance the turn
  nextTurn(room);
}

// Who is the current action still waiting to have back? (alive, but disconnected)
function playersWeAreWaitingFor(room) {
  const action = room.actionInProgress;
  if (!action) return [];
  const away = p => !!p && p.alive && !p.hasLeft && p.disconnected;
  if (action.phase === 'block') {
    return room.players.filter(p => away(p) && p.id !== action.blockerId);
  }
  const target = action.targetId ? getPlayerById(room, action.targetId) : null;
  return away(target) ? [target] : [];
}

function pauseAction(room, waitingOn) {
  const action = room.actionInProgress;
  if (!action) return;
  stopResponseTimer(room);
  if (action.pausedForDisconnection) return;
  action.pausedForDisconnection = true;
  const names = waitingOn.map(p => getDisplayName(room, p)).join(', ');
  addLogToRoom(room, `Waiting for ${names} to reconnect to respond${action.phase === 'block' ? ' to block' : ' to this action'}...`, 'info');
}

// A block nobody challenged (or that everyone who could challenge has accepted) stands.
function finishUnchallengedBlock(room) {
  const action = room.actionInProgress;
  if (!action || action.phase !== 'block') return;
  const blocker = getPlayerById(room, action.blockerId);
  const originalActor = getPlayerById(room, action.playerId);

  if (blocker && blocker.gameStats) {
    const hasCard = blocker.influences.some(inf => !inf.revealed && inf.card === action.blockCard);
    if (hasCard) {
      blocker.gameStats.claimsDefended += 1;     // had the card
    } else {
      blocker.gameStats.bluffsSucceeded += 1;    // didn't - a successful bluff
    }
    if (action.action === 'steal') {
      blocker.gameStats.stealsBlocked += 1;
    } else if (action.action === 'assassinate') {
      blocker.gameStats.contessaSucceeded += 1;
    } else if (action.action === 'foreignAid') {
      blocker.gameStats.foreignaidblockSucceeded += 1;
    }
  }
  if (originalActor && originalActor.gameStats) {
    if (action.action === 'foreignAid') {
      originalActor.gameStats.foreignaidDenied += 1;
    } else if (action.action === 'assassinate') {
      originalActor.gameStats.assassinationsFailed += 1;
    }
  }

  if (action.action === 'foreignAid') {
    addLogToRoom(room, `No one challenges the block. Foreign Aid is blocked!`, 'success', action.blockCard);
  } else {
    addLogToRoom(room, `No one challenges the block. The action is blocked!`, 'success', action.blockCard);
  }
  clearActionAndTimeout(room);
  nextTurn(room);
}

// Ends the current action without it taking effect (its target, or the whole table, has left).
// `refund` returns an Assassinate's upfront 3 coins - used when the target walked out.
function cancelAction(room, message, refund) {
  const action = room.actionInProgress;
  if (!action) return;
  if (refund && action.action === 'assassinate') {
    const actor = getPlayerById(room, action.playerId);
    const cost = ACTIONS.assassinate.cost;
    if (actor && actor.alive) {
      actor.coins += cost;
      if (actor.gameStats) actor.gameStats.coinsSpent -= cost;
    }
  }
  clearActionAndTimeout(room);
  room.pendingResponses = new Set();
  addLogToRoom(room, message, 'info');
  advanceIfStalled(room);
}

// Decides what an action that is waiting for responses does next. Called whenever the picture
// might have changed: a response came in, somebody forfeited, somebody reconnected, a reveal
// finished. It is safe to call repeatedly. `initial` is set when the action (or a block) has
// just been announced.
function settleAction(room, { initial = false } = {}) {
  const action = room.actionInProgress;
  if (!action || room.state !== 'playing') return;
  if (action.phase !== 'waiting' && action.phase !== 'block') return;

  // The player whose action this is has gone: it's void.
  const actor = getPlayerById(room, action.playerId);
  if (!actor || !actor.alive) {
    clearActionAndTimeout(room);
    room.pendingResponses = new Set();
    advanceIfStalled(room);
    return;
  }

  // A block that is being challenged: if the blocker left, their block is void.
  if (action.pendingBlockChallengeResolution) {
    const blocker = getPlayerById(room, action.pendingBlockChallengeResolution.blockerId);
    if (blocker && blocker.alive) return; // still revealing - revealInfluence() continues from there
    delete action.pendingBlockChallengeResolution;
    addLogToRoom(room, `${blocker ? getDisplayName(room, blocker) : 'The blocker'} left the game, so the block is void`, 'info');
    stopResponseTimer(room);
    if (action.targetId) {
      cancelAction(room, `The action is cancelled`, true);
    } else {
      resolveAction(room);
    }
    return;
  }
  // The actor is mid-challenge: let it play out. (If the actor leaves, the check above ends it.)
  if (action.pendingChallengeResolution) return;

  // The target left (or was eliminated) - nothing left to act on.
  const target = action.targetId ? getPlayerById(room, action.targetId) : null;
  if (action.targetId && (!target || !target.alive)) {
    const who = target ? getDisplayName(room, target) : 'The target';
    cancelAction(room, `${who} is no longer in the game, so the action is cancelled`, !!(target && target.hasLeft));
    return;
  }

  // Stop waiting for anybody who can no longer answer.
  let removed = 0;
  for (const id of Array.from(room.pendingResponses)) {
    const p = getPlayerById(room, id);
    if (!p || !p.alive || p.hasLeft) {
      room.pendingResponses.delete(id);
      removed++;
    }
  }
  if (removed) action.totalResponders = Math.max(0, (action.totalResponders || 0) - removed);
  action.respondedCount = Math.max(0, (action.totalResponders || 0) - room.pendingResponses.size);

  // A block whose blocker has left (only possible for untargeted actions, i.e. Foreign Aid).
  if (action.phase === 'block') {
    const blocker = getPlayerById(room, action.blockerId);
    if (!blocker || !blocker.alive) {
      addLogToRoom(room, `${blocker ? getDisplayName(room, blocker) : 'The blocker'} left the game, so the block is void`, 'info');
      stopResponseTimer(room);
      resolveAction(room);
      return;
    }
  }

  // Someone is still choosing a card to lose; revealInfluence() calls us again when they're done.
  if (room.players.some(p => p.mustRevealInfluence)) return;
  delete action.needsTimeoutAfterReveal;

  // Disconnected people we're holding the action for.
  const waitingOn = playersWeAreWaitingFor(room);
  if (waitingOn.length > 0 && (initial || room.pendingResponses.size === 0)) {
    pauseAction(room, waitingOn);
    return;
  }
  if (action.pausedForDisconnection) {
    if (waitingOn.length > 0) return; // still paused
    action.pausedForDisconnection = false;
    addLogToRoom(room, `Everyone is back - the action resumes`, 'info');
  }

  // Everyone who could respond has.
  if (room.pendingResponses.size === 0) {
    if (action.phase === 'block') {
      finishUnchallengedBlock(room);
    } else {
      if (action.action === 'foreignAid') {
        addLogToRoom(room, `No one blocked Foreign Aid`, 'info');
      }
      resolveAction(room);
    }
    return;
  }

  // Otherwise: people are still deciding. Make sure their clock is running.
  if (!action.responseTimeout) startResponseTimer(room);
}

// Someone came back. Let them answer the action in front of them (they weren't on the list of
// responders while they were away) and un-pause it if they were the one it was waiting for.
function handlePlayerReconnected(room, player) {
  if (room.state !== 'playing') return;
  const action = room.actionInProgress;

  if (action && player.alive && !player.hasLeft && !action.pendingChallengeResolution && !action.pendingBlockChallengeResolution) {
    let canRespond = false;
    if (action.phase === 'block') {
      canRespond = player.id !== action.blockerId;
    } else if (action.phase === 'waiting') {
      canRespond = player.id !== action.playerId && (!action.postChallengeBlocking || player.id === action.targetId);
    }
    if (canRespond && !(action.responses && action.responses[player.id]) && !room.pendingResponses.has(player.id)) {
      room.pendingResponses.add(player.id);
      action.totalResponders = (action.totalResponders || 0) + 1;
    }
  }
  reconcileGame(room);
}

// When a player stops being able to take part in an Examine (they were eliminated or left), release
// whoever was waiting on them. Returns the examiner that was released, if any. The examiner can only
// finish after being shown a card, so without this an Examine whose target dies - including by
// losing a challenge on their last card - waits forever.
function releaseExamineLinks(room, player) {
  let releasedExaminer = null;
  player.mustShowCardToExaminer = false;
  player.examinedBy = null;
  if (player.showCardTimeout) { clearTimeout(player.showCardTimeout); player.showCardTimeout = null; }
  if (player.examineTimeout) { clearTimeout(player.examineTimeout); player.examineTimeout = null; }
  room.players.forEach(other => {
    if (other.id === player.id) return;
    if (other.mustChooseExamine && other.examineTargetId === player.id) {
      other.mustChooseExamine = false;
      other.examineTargetId = null;
      other.examinedCard = null;
      other.examinedCardIndex = null;
      if (other.examineTimeout) { clearTimeout(other.examineTimeout); other.examineTimeout = null; }
      releasedExaminer = other;
    }
    if (other.mustShowCardToExaminer && other.examinedBy === player.id) {
      other.mustShowCardToExaminer = false;
      other.examinedBy = null;
      if (other.showCardTimeout) { clearTimeout(other.showCardTimeout); other.showCardTimeout = null; }
    }
  });
  return releasedExaminer;
}

// "Has anything stalled?" Call after anything that changes who is in the game.
function reconcileGame(room) {
  if (room.state !== 'playing') return;
  if (room.actionInProgress) {
    settleAction(room);
  } else {
    advanceIfStalled(room);
  }
}

function getPublicGameState(room, socketId, isSpectator = false) {
  const player = getPlayerBySocketId(room, socketId);
  const spectator = getSpectatorBySocketId(room, socketId);
  
  // Clean up actionInProgress for sending to client (remove timeout reference)
  let cleanActionInProgress = null;
  if (room.actionInProgress) {
    const { responseTimeout, ...cleanAction } = room.actionInProgress;
    cleanActionInProgress = cleanAction;
  }
  
  return {
    roomCode: room.code,
    state: room.state,
    useInquisitor: room.useInquisitor,
    allowSpectators: room.allowSpectators,
    allowLargeGames: room.allowLargeGames,
    chatMode: room.chatMode,
    hasPassword: !!room.password, // Only expose if password exists, not the actual password
    hostId: getRoomHost(room)?.id || null, // Public id of the player allowed to start the game
    ranked: room.ranked,
    anonymousMode: room.anonymousMode,
    deckSize: room.deck.length,
    isSpectator: isSpectator,
    players: room.players.map(p => {
      const hideIdentity = isAnonymousPlay(room);
      const displayName = hideIdentity && p.anonymousName ? p.anonymousName : p.name;
      return {
        id: p.id,
        name: displayName,
        username: hideIdentity ? null : (p.username || null),
        isGuest: hideIdentity ? false : p.isGuest === true,
        userId: hideIdentity ? null : (p.userId || null),
        avatar: hideIdentity ? ANONYMOUS_AVATAR : (p.avatar || '👤'),
        stats: hideIdentity ? null : publicPlayerStats(p),
        coins: p.coins,
        influenceCount: p.influences.length,
        disconnected: p.disconnected || false,
        hasLeft: p.hasLeft || false,
        // Hidden cards: players only ever get their own. Spectators get everyone's
        // in UNRANKED games only (that's what powers click-to-peek there). In RANKED
        // games spectators are sent nothing but card backs - hiding them in the page
        // wasn't enough, because the data was still in every message the browser
        // received, readable in its developer tools or by a modified client (for
        // example a player watching their own game from a second device).
        influences: ((p.socketId === socketId && !isSpectator) || (isSpectator && !room.ranked))
          ? p.influences
          : p.influences.map(inf => inf.revealed ? inf : { revealed: false }),
        alive: p.alive,
        mustRevealInfluence: p.mustRevealInfluence || false,
        influencesToLose: p.influencesToLose || 0,
        revealIsLostChallenge: p.revealIsLostChallenge || false,
        mustChooseExchange: p.mustChooseExchange || false,
        mustChooseExamine: p.mustChooseExamine || false,
        mustShowCardToExaminer: p.mustShowCardToExaminer || false,
        examineTargetId: p.examineTargetId || null,
        examinedCard: (p.socketId === socketId && !isSpectator) ? (p.examinedCard || null) : null,
        exchangeCards: (p.socketId === socketId && !isSpectator) ? (p.exchangeCards || null) : null,
        isMe: p.socketId === socketId && !isSpectator
      };
    }),
    spectators: room.spectators.map(s => ({
      id: s.id,
      name: s.name,
      isMe: s.socketId === socketId && isSpectator
    })),
    currentPlayerIndex: room.currentPlayerIndex,
    currentPlayerId: room.players[room.currentPlayerIndex]?.id,
    actionInProgress: cleanActionInProgress,
    gameLog: room.gameLog.filter(log => {
      // Always show non-chat messages
      if (log.type !== 'chat') return true;
      
      // If chat is disabled, don't show chat messages
      if (room.chatMode === 'none') return false;
      
      // If unified chat, show all messages
      if (room.chatMode === 'unified') return true;
      
      // Separate chat mode: filter by sender/receiver type
      if (room.chatMode === 'separate') {
        // Spectators see all chat (player + spectator)
        if (isSpectator) return true;
        // Players only see player chat
        return log.isSpectator === false;
      }
      
      return true;
    }),
    myPlayerId: player?.id || null
  };
}

function startGame(room) {
  // Validate player count based on game mode
  const maxPlayers = room.allowLargeGames ? 10 : 6;
  if (room.players.length < 2 || room.players.length > maxPlayers) {
    return { success: false, error: `Need 2-${maxPlayers} players` };
  }

  // Ratings used for the Elo calculation are the ones at the START of the game, not whatever
  // they were when each player joined the lobby (which can be long ago, or before another game finished).
  room.players.forEach(p => {
    if (!p.userId) return;
    const fresh = db.prepare('SELECT * FROM user_stats WHERE user_id = ?').get(p.userId);
    if (fresh) p.stats = fresh;
  });

  // Randomize player order with proper Fisher-Yates shuffle
  fisherYatesShuffle(room.players);

  // Generate anonymous names if in anonymous mode
  if (room.anonymousMode) {
    const usedNames = new Set();
    room.players.forEach(player => {
      player.anonymousName = generateAnonymousName(usedNames);
    });
  }

  clearActionAndTimeout(room); // never carry a stale action/timer into a fresh game
  room.pendingResponses = new Set();
  // Everyone saw the lobby, where names AND public ids were visible. If the same
  // ids carried into the game, anyone could match id -> real name (lobby) ->
  // anonymous name (game). Give every player a fresh id as the anonymous game begins.
  if (room.anonymousMode) {
    room.players.forEach(player => {
      player.id = newPublicId();
    });
  }

  room.deck = shuffleDeck(room.useInquisitor, room.players.length);
  room.state = 'playing';
  room.currentPlayerIndex = 0;
  room.turnOpen = true;
  room.gameStartTime = new Date(); // Record game start time

  // Deal 2 cards to each player
  room.players.forEach((player, idx) => {
    player.influences = [
      { card: room.deck.pop(), revealed: false },
      { card: room.deck.pop(), revealed: false }
    ];
    
    // Special rule: In 2-player games, the first player starts with only 1 coin
    const startingCoins = (room.players.length === 2 && idx === 0) ? 1 : 2;
    player.coins = startingCoins;
    player.alive = true;
    
    // Initialize game stats tracking
    player.gameStats = {
      // Core stats
      coinsEarned: startingCoins, // Track actual starting coins
      coinsSpent: 0,
      coinsLost: 0,
      coinsStolen: 0,
      influencesLost: 0,
      actionsPerformed: 0,
      incomeTaken: 0,
      coupsEnacted: 0,
      playersEliminated: 0,
      
      // Challenge/Bluff stats
      successfulChallenges: 0,
      failedChallenges: 0,
      claimsDefended: 0,
      bluffsCaught: 0,
      bluffsSucceeded: 0,
      
      // Action-specific stats
      taxSucceeded: 0,
      taxFailed: 0,
      foreignaidAccepted: 0,
      foreignaidDenied: 0,
      foreignaidblockSucceeded: 0,
      foreignaidblockFailed: 0,
      stealsSucceeded: 0,
      stealsBlocked: 0,
      
      // Assassination stats
      assassinationsSucceeded: 0,
      assassinationsFailed: 0,
      contessaSucceeded: 0,
      contessaFailed: 0,
      
      // Exchange/Examine stats
      influenceExchanged: 0,
      influenceExamined: 0,
      influenceForced: 0,
      
      // Achievement-specific tracking
      playersAssassinated: new Set(), // Track which players were successfully assassinated
      cardsClaimed: new Set(), // Track which cards were claimed during game
      playersExamined: new Set(), // Track which players were successfully examined
      playersStolenFrom: new Set(), // Track which players were successfully stolen from
      startingCards: [...player.influences.map(inf => inf.card)] // Store starting cards for False Face achievement
    };
  });

  const cardType = room.useInquisitor ? 'Inquisitor' : 'Ambassador';
  if (room.players.length === 2) {
    addLogToRoom(room, `🎮 Game started! Each player has 2 influence cards. ${getDisplayName(room, room.players[0])} starts with 1 coin, ${getDisplayName(room, room.players[1])} starts with 2 coins.`, 'info');
  } else {
    addLogToRoom(room, `🎮 Game started! Each player has 2 influence cards and 2 coins.`, 'info');
  }
  addLogToRoom(room, `🎲 ${getDisplayName(room, room.players[0])} will go first!`, 'info');
  addLogToRoom(room, `--- ${getDisplayName(room, room.players[0])}'s turn ---`, 'info');
  return { success: true };
}

function performAction(room, socketId, action, targetId) {
  if (!gameIsRunning(room)) return NOT_IN_PROGRESS;

  const player = getPlayerBySocketId(room, socketId);
  if (!player) return { success: false, error: 'Player not found' };

  // Only real, own action names (ACTIONS['constructor'] etc. are "truthy" on a
  // plain object and would otherwise let a client burn its turn on a no-op).
  if (typeof action !== 'string' || !Object.prototype.hasOwnProperty.call(ACTIONS, action)) {
    return { success: false, error: 'Invalid action' };
  }
  if (targetId !== undefined && targetId !== null && typeof targetId !== 'string') {
    return { success: false, error: 'Invalid target' };
  }

  if (room.players[room.currentPlayerIndex].socketId !== socketId) {
    return { success: false, error: 'Not your turn' };
  }

  if (room.actionInProgress) {
    return { success: false, error: 'Action already in progress' };
  }

  // Check if anyone needs to reveal an influence
  const someoneRevealing = room.players.some(p => p.mustRevealInfluence);
  if (someoneRevealing) {
    return { success: false, error: 'Waiting for player to reveal influence' };
  }

  // Check if anyone is in the middle of an exchange
  const someoneExchanging = room.players.some(p => p.mustChooseExchange);
  if (someoneExchanging) {
    return { success: false, error: 'Waiting for exchange to complete' };
  }

  // Check if anyone is showing a card to an examiner
  const someoneShowingCard = room.players.some(p => p.mustShowCardToExaminer);
  if (someoneShowingCard) {
    return { success: false, error: 'Waiting for card to be shown' };
  }

  // Check if anyone is examining a card
  const someoneExamining = room.players.some(p => p.mustChooseExamine);
  if (someoneExamining) {
    return { success: false, error: 'Waiting for examination to complete' };
  }

  const actionData = ACTIONS[action];
  if (!actionData) {
    return { success: false, error: 'Invalid action' };
  }

  if (actionData.cost && player.coins < actionData.cost) {
    return { success: false, error: 'Not enough coins' };
  }

  // Mandatory coup at 10+ coins
  if (player.coins >= 10 && action !== 'coup') {
    return { success: false, error: 'Must coup with 10+ coins' };
  }

  // Examine belongs to the Inquisitor expansion. Without this it worked in a
  // normal Ambassador game too - a free look at an opponent's card for the
  // price of a bluff nobody could ever prove (there is no Inquisitor in the deck).
  if (action === 'examine' && !room.useInquisitor) {
    return { success: false, error: 'Examine is only available in Inquisitor games' };
  }

  // Only some actions take a target. For the rest, a target sent by the client is
  // thrown away: a "targeted" Foreign Aid (aimed at yourself, or at a dead
  // player) meant that only that one player was allowed to block it - i.e.
  // nobody could.
  const needsTarget = action === 'steal' || action === 'assassinate' || action === 'coup' || action === 'examine';
  if (!needsTarget) targetId = null;

  const targetPlayer = targetId ? getPlayerById(room, targetId) : null;
  if (needsTarget) {
    if (!targetPlayer) {
      return { success: false, error: 'Target required' };
    }
    if (targetPlayer.id === player.id) {
      return { success: false, error: 'You cannot target yourself' };
    }
    if (!targetPlayer.alive || targetPlayer.hasLeft) {
      return { success: false, error: 'That player has been eliminated' };
    }
  }

  // Which cards may block this action in this game. Each variant has only one
  // of Ambassador/Inquisitor in the deck, so the other can never be a real block.
  let blockers = actionData.blocker;
  if (actionData.blockable && Array.isArray(blockers)) {
    blockers = blockers.filter(card => room.useInquisitor ? card !== 'Ambassador' : card !== 'Inquisitor');
  }

  // Clear any existing timer from previous action
  if (room.responseTimeout) {
    clearTimeout(room.responseTimeout);
    room.responseTimeout = null;
  }
  if (room.actionInProgress && room.actionInProgress.responseTimeout) {
    clearTimeout(room.actionInProgress.responseTimeout);
    room.actionInProgress.responseTimeout = null;
  }

  // Deduct assassinate cost immediately (before blocking/challenging)
  // This is different from other actions - assassinate costs 3 coins upfront
  if (action === 'assassinate' && actionData.cost) {
    player.coins -= actionData.cost;
    if (player.gameStats) player.gameStats.coinsSpent += actionData.cost;
  }

  room.turnOpen = false; // from here until nextTurn(), this player's action is under way

  room.actionInProgress = {
    action,
    playerId: player.id,
    playerName: getDisplayName(room, player),
    targetId,
    targetName: targetPlayer ? getDisplayName(room, targetPlayer) : undefined,
    canChallenge: actionData.challengeable,
    canBlock: actionData.blockable,
    blocker: blockers,
    responses: {},
    phase: 'waiting',
    totalResponders: 0,
    respondedCount: 0
  };

  // Generate appropriate log message and track card claims
  if (action === 'foreignAid') {
    addLogToRoom(room, `${getDisplayName(room, player)} takes Foreign Aid`, 'action', 'ForeignAid');
  } else if (action === 'tax') {
    addLogToRoom(room, `${getDisplayName(room, player)} claims to be the Duke and uses Tax (+3 coins)`, 'action', 'Duke');
    if (player.gameStats) player.gameStats.cardsClaimed.add('Duke');
  } else if (action === 'assassinate') {
    addLogToRoom(room, `${getDisplayName(room, player)} claims to be the Assassin and attempts to assassinate ${getDisplayName(room, targetPlayer)}`, 'action', 'Assassin');
    if (player.gameStats) player.gameStats.cardsClaimed.add('Assassin');
  } else if (action === 'steal') {
    addLogToRoom(room, `${getDisplayName(room, player)} claims to be the Captain and attempts to steal from ${getDisplayName(room, targetPlayer)}`, 'action', 'Captain');
    if (player.gameStats) player.gameStats.cardsClaimed.add('Captain');
  } else if (action === 'exchange') {
    const card = room.useInquisitor ? 'Inquisitor' : 'Ambassador';
    addLogToRoom(room, `${getDisplayName(room, player)} claims to be the ${card} and uses Exchange`, 'action', card);
    if (player.gameStats) player.gameStats.cardsClaimed.add(card);
  } else if (action === 'examine') {
    addLogToRoom(room, `${getDisplayName(room, player)} claims to be the Inquisitor and examines ${getDisplayName(room, targetPlayer)}`, 'action', 'Inquisitor');
    if (player.gameStats) player.gameStats.cardsClaimed.add('Inquisitor');
  }

  if (actionData.challengeable || actionData.blockable) {
    // Everyone alive and connected (other than the actor) gets to respond. Anyone who is
    // disconnected can't; settleAction() holds the action if the TARGET is one of them, lets it
    // carry on when they're back, and cancels it if they forfeit.
    const eligibleResponders = room.players.filter(p => p.alive && p.id !== player.id && !p.disconnected);

    if (actionData.blockable && targetId) {
      // Anyone can still challenge, but only the target may block
      room.actionInProgress.blockableByTarget = true;
      room.actionInProgress.targetCanBlock = targetId;
    }

    room.pendingResponses = new Set(eligibleResponders.map(p => p.id));
    room.actionInProgress.totalResponders = eligibleResponders.length;
    room.actionInProgress.respondedCount = 0;

    settleAction(room, { initial: true });
  } else {
    // No responses needed, resolve immediately
    resolveAction(room);
  }

  return { success: true };
}

function respondToAction(room, socketId, response) {
  if (!gameIsRunning(room)) return NOT_IN_PROGRESS;

  if (!isPlainObject(response) || !['pass', 'challenge', 'block'].includes(response.type)) {
    return { success: false, error: 'Invalid response' };
  }
  if (response.type === 'block' && (typeof response.blockCard !== 'string' || response.blockCard.length > 20)) {
    return { success: false, error: 'Invalid response' };
  }

  const player = getPlayerBySocketId(room, socketId);
  if (!player || !room.actionInProgress) {
    return { success: false, error: 'Invalid response' };
  }

  // Verify this player is in the pending responses set
  if (!room.pendingResponses.has(player.id)) {
    return { success: false, error: 'Not eligible to respond' };
  }

  // Check if player has already responded
  if (room.actionInProgress.responses[player.id]) {
    return { success: false, error: 'Already responded' };
  }

  // During the initial action phase, can't respond to your own action
  // During the block phase, anyone except the blocker can respond
  if (room.actionInProgress.phase === 'waiting' && room.actionInProgress.playerId === player.id) {
    return { success: false, error: 'Cannot respond to your own action' };
  }

  if (room.actionInProgress.phase === 'block' && room.actionInProgress.blockerId === player.id) {
    return { success: false, error: 'Cannot respond to your own block' };
  }

  const current = room.actionInProgress;

  // A challenge is already being settled (someone is revealing a card). Anything
  // that arrives now - a second challenge, or an "Allow" that was already on its
  // way from another player - must not touch the action: an "Allow" used to be
  // able to resolve the action underneath the challenge, so the actor got paid
  // before the challenge was decided. Quietly ignored, not an error, because this
  // happens to honest players who click at the same moment.
  if (current.pendingChallengeResolution || current.pendingBlockChallengeResolution) {
    return { success: true, ignored: true };
  }

  if (current.phase === 'waiting') {
    if (response.type === 'challenge' && !current.canChallenge) {
      return { success: false, error: 'This action cannot be challenged' };
    }
    if (response.type === 'block') {
      if (!current.canBlock) {
        return { success: false, error: 'This action cannot be blocked' };
      }
      // Check if trying to block a targeted action when not the target
      if (current.blockableByTarget && player.id !== current.targetCanBlock) {
        return { success: false, error: 'Only the target can block this action' };
      }
      // The card must be one that really can block this action in this game.
      // Before, any string was accepted, so a player could "block" by claiming
      // any card they actually held - and win the challenge honestly.
      if (!Array.isArray(current.blocker) || !current.blocker.includes(response.blockCard)) {
        return { success: false, error: 'That card cannot block this action' };
      }
    }
  } else if (current.phase === 'block') {
    // Once a block is up, the only thing left to do through this call is accept
    // it. Challenging a block has its own event (challengeBlock); blocking a block
    // isn't a thing.
    if (response.type !== 'pass') {
      return { success: false, error: 'A block is already in place' };
    }
  }

  room.actionInProgress.responses[player.id] = response;
  room.pendingResponses.delete(player.id);
  
  // Update responded count
  if (room.actionInProgress) {
    room.actionInProgress.respondedCount = room.actionInProgress.totalResponders - room.pendingResponses.size;
  }

  if (response.type === 'challenge') {
    handleChallenge(room, player.id);
  } else if (response.type === 'block') {
    handleBlock(room, player.id, response.blockCard);
  } else if (response.type === 'pass') {
    settleAction(room);
  }

  return { success: true };
}

function handleChallenge(room, challengerId) {
  const action = room.actionInProgress;
  const challenger = getPlayerById(room, challengerId);
  const actor = getPlayerById(room, action.playerId);
  const actionData = ACTIONS[action.action];

  // Clear any existing timer since challenge resolves the action
  stopResponseTimer(room);

  addLogToRoom(room, `${getDisplayName(room, challenger)} challenges ${getDisplayName(room, actor)}!`, 'challenge');
  addLogToRoom(room, `${getDisplayName(room, actor)} must reveal a card`, 'info');

  // Disable further challenges - only one challenge allowed
  room.actionInProgress.canChallenge = false;

  // Store challenge context - will be resolved when actor reveals a card
  room.actionInProgress.pendingChallengeResolution = {
    challengerId: challengerId,
    claimedCard: actionData.card,
    actorId: action.playerId
  };

  // Make actor reveal an influence card
  actor.mustRevealInfluence = true;
  actor.influencesToLose = 1;
  
  // Clear any existing timeout
  if (actor.revealTimeout) {
    clearTimeout(actor.revealTimeout);
    actor.revealTimeout = null;
  }
  
  // Set timeout for revealing (15 seconds)
  actor.revealTimeout = setTimeout(() => {
    if (actor.mustRevealInfluence) {
      // Auto-reveal leftmost unrevealed card
      const leftmostIndex = actor.influences.findIndex(inf => !inf.revealed);
      if (leftmostIndex !== -1) {
        addLogToRoom(room, `${getDisplayName(room, actor)} took too long - automatically revealing leftmost card`, 'info');
        const result = revealInfluence(room, actor.id, leftmostIndex);
        if (result.success) {
          emitToRoom(room.code, 'gameState');
        }
      }
    }
  }, DECISION_TIMEOUT_MS);
  
  emitToRoom(room.code, 'gameState');
}

function handleBlock(room, blockerId, blockCard) {
  const action = room.actionInProgress;
  const blocker = getPlayerById(room, blockerId);

  // Track card claims for achievements
  if (blocker && blocker.gameStats) {
    blocker.gameStats.cardsClaimed.add(blockCard);
  }

  if (action.action === 'foreignAid') {
    addLogToRoom(room, `${getDisplayName(room, blocker)} claims to be the ${blockCard} and blocks Foreign Aid`, 'block', blockCard);
  } else {
    addLogToRoom(room, `${getDisplayName(room, blocker)} claims to be the ${blockCard} and blocks!`, 'block', blockCard);
  }

  // The clock for the original action no longer applies; a new one starts for the block.
  stopResponseTimer(room);

  // Now the block can be challenged by ANY player
  action.phase = 'block';
  action.responses = {}; // fresh slate: players who already said "Allow" to the action itself must still be able to answer the block
  action.blockerId = blockerId;
  action.blockCard = blockCard;
  action.pausedForDisconnection = false;

  // All players except the blocker can challenge
  const eligibleChallengers = room.players.filter(p => p.alive && p.id !== blockerId && !p.disconnected);
  room.pendingResponses = new Set(eligibleChallengers.map(p => p.id));
  action.totalResponders = eligibleChallengers.length;
  action.respondedCount = 0;

  // Nobody to challenge -> the block stands; someone away -> hold; otherwise start the clock
  settleAction(room, { initial: true });
}

function challengeBlock(room, socketId) {
  const action = room.actionInProgress;
  const challenger = getPlayerBySocketId(room, socketId);

  // Spectators, eliminated players, and "nothing to challenge right now" all
  // used to fall through to a null dereference here.
  if (!gameIsRunning(room)) return NOT_IN_PROGRESS;
  if (!action || action.phase !== 'block' || !challenger || !challenger.alive) {
    return { success: false, error: 'Invalid block challenge' };
  }

  const blocker = getPlayerById(room, action.blockerId);
  
  if (!blocker || !action.blockCard) {
    return { success: false, error: 'Invalid block challenge' };
  }

  if (challenger.id === action.blockerId) {
    return { success: false, error: 'Cannot challenge your own block' };
  }

  // Only players who are actually being asked (alive, connected, not the blocker)
  // may challenge, and only once - a second challenge arriving while the first is
  // being settled used to overwrite it.
  if (action.pendingBlockChallengeResolution || action.pendingChallengeResolution) {
    return { success: true, ignored: true }; // simultaneous clicks - not an error for the player
  }
  if (!room.pendingResponses.has(challenger.id)) {
    return { success: false, error: 'Not eligible to respond' };
  }
  room.pendingResponses.delete(challenger.id);
  
  // Clear any existing timer since challenge resolves the block
  stopResponseTimer(room);
  
  addLogToRoom(room, `${getDisplayName(room, challenger)} challenges the block!`, 'challenge');
  addLogToRoom(room, `${getDisplayName(room, blocker)} must reveal a card`, 'info');
  
  // Store challenge context - will be resolved when blocker reveals a card
  room.actionInProgress.pendingBlockChallengeResolution = {
    challengerId: challenger.id,
    claimedCard: action.blockCard,
    blockerId: blocker.id
  };
  
  // Make blocker reveal an influence card
  blocker.mustRevealInfluence = true;
  blocker.influencesToLose = 1;
  
  // Clear any existing timeout
  if (blocker.revealTimeout) {
    clearTimeout(blocker.revealTimeout);
    blocker.revealTimeout = null;
  }
  
  // Set timeout for revealing (15 seconds)
  blocker.revealTimeout = setTimeout(() => {
    if (blocker.mustRevealInfluence) {
      // Auto-reveal leftmost unrevealed card
      const leftmostIndex = blocker.influences.findIndex(inf => !inf.revealed);
      if (leftmostIndex !== -1) {
        addLogToRoom(room, `${getDisplayName(room, blocker)} took too long - automatically revealing leftmost card`, 'info');
        const result = revealInfluence(room, blocker.id, leftmostIndex);
        if (result.success) {
          emitToRoom(room.code, 'gameState');
        }
      }
    }
  }, DECISION_TIMEOUT_MS);
  
  emitToRoom(room.code, 'gameState');
  return { success: true };
}

function resolveAction(room) {
  const action = room.actionInProgress;
  if (!action) {
    return;
  }

  const actionData = ACTIONS[action.action];
  const actor = getPlayerById(room, action.playerId);
  const target = action.targetId ? getPlayerById(room, action.targetId) : null;

  // Track successful bluffs for challengeable actions that weren't challenged
  if (actionData.challengeable && actionData.card) {
    const hasCard = actor.influences.some(inf => !inf.revealed && inf.card === actionData.card);
    if (!hasCard && actor.gameStats) {
      // They didn't have the card but weren't challenged - successful bluff!
      actor.gameStats.bluffsSucceeded += 1;
    } else if (hasCard && actor.gameStats) {
      // They had the card and weren't challenged - successful claim defense
      actor.gameStats.claimsDefended += 1;
    }
  }

  // Apply costs (skip assassinate as it was already deducted upfront)
  if (actionData.cost && action.action !== 'assassinate') {
    actor.coins -= actionData.cost;
    if (actor.gameStats) actor.gameStats.coinsSpent += actionData.cost;
  }

  // Apply effects
  switch (action.action) {
    case 'income':
      actor.coins += 1;
      if (actor.gameStats) actor.gameStats.coinsEarned += 1;
      if (actor.gameStats) actor.gameStats.incomeTaken += 1;
      if (actor.gameStats) actor.gameStats.actionsPerformed += 1;
      addLogToRoom(room, `${getDisplayName(room, actor)} takes Income and receives 1 coin`, 'success', 'Income');
      break;
    case 'foreignAid':
      actor.coins += 2;
      if (actor.gameStats) actor.gameStats.coinsEarned += 2;
      if (actor.gameStats) actor.gameStats.foreignaidAccepted += 1;
      if (actor.gameStats) actor.gameStats.actionsPerformed += 1;
      addLogToRoom(room, `${getDisplayName(room, actor)} receives 2 coins from Foreign Aid`, 'success', 'ForeignAid');
      break;
    case 'tax':
      actor.coins += 3;
      if (actor.gameStats) actor.gameStats.coinsEarned += 3;
      if (actor.gameStats) actor.gameStats.taxSucceeded += 1;
      if (actor.gameStats) actor.gameStats.actionsPerformed += 1;
      addLogToRoom(room, `${getDisplayName(room, actor)} receives 3 coins from Tax`, 'success', 'Duke');
      break;
    case 'steal':
      if (target) {
        const stolen = Math.min(2, target.coins);
        target.coins -= stolen;
        actor.coins += stolen;
        if (actor.gameStats) {
          actor.gameStats.coinsEarned += stolen;
          actor.gameStats.coinsStolen += stolen;
          actor.gameStats.stealsSucceeded += 1;
          actor.gameStats.playersStolenFrom.add(target.userId || target.id);
          actor.gameStats.actionsPerformed += 1;
        }
        if (target.gameStats) target.gameStats.coinsLost += stolen;
        addLogToRoom(room, `${getDisplayName(room, actor)} steals ${stolen} coin${stolen !== 1 ? 's' : ''} from ${getDisplayName(room, target)}`, 'success', 'Captain');
      }
      break;
    case 'assassinate':
      if (target) {
        if (actor.gameStats) {
          actor.gameStats.assassinationsSucceeded += 1;
          actor.gameStats.playersAssassinated.add(target.userId || target.id);
          actor.gameStats.actionsPerformed += 1;
        }
        addLogToRoom(room, `${getDisplayName(room, target)} must lose an influence`, 'info');
        loseInfluence(room, target.id, 1, action.playerId);
      }
      break;
    case 'exchange':
      // Draw cards from deck based on game mode
      if (actor.gameStats) actor.gameStats.actionsPerformed += 1;
      if (room.useInquisitor) {
        // Inquisitor mode: draw 1 card, choose 1 to keep
        if (room.deck.length >= 1) {
          const drawnCards = [room.deck.pop()];
          actor.exchangeCards = drawnCards;
          actor.mustChooseExchange = true;
          
          // Set timeout for exchange (15 seconds)
          if (actor.exchangeTimeout) {
            clearTimeout(actor.exchangeTimeout);
          }
          
          actor.exchangeTimeout = setTimeout(() => {
            if (actor.mustChooseExchange) {
              // Auto-cancel exchange - keep original cards
              addLogToRoom(room, `${getDisplayName(room, actor)} took too long - exchange cancelled`, 'info');
              // Return drawn cards to deck
              room.deck.push(...actor.exchangeCards);
              fisherYatesShuffle(room.deck);
              actor.exchangeCards = null;
              actor.mustChooseExchange = false;
              nextTurn(room);
              emitToRoom(room.code, 'gameState');
            }
          }, DECISION_TIMEOUT_MS);
          
          addLogToRoom(room, `${getDisplayName(room, actor)} draws 1 card to exchange`, 'info', 'Inquisitor');
          clearActionAndTimeout(room);
          emitToRoom(room.code, 'gameState');
          return;
        }
      } else {
        // Ambassador mode: draw 2 cards, choose 2 to keep
        if (room.deck.length >= 2) {
          const drawnCards = [room.deck.pop(), room.deck.pop()];
          actor.exchangeCards = drawnCards;
          actor.mustChooseExchange = true;
          
          // Set timeout for exchange (15 seconds)
          if (actor.exchangeTimeout) {
            clearTimeout(actor.exchangeTimeout);
          }
          
          actor.exchangeTimeout = setTimeout(() => {
            if (actor.mustChooseExchange) {
              // Auto-cancel exchange - keep original cards
              addLogToRoom(room, `${getDisplayName(room, actor)} took too long - exchange cancelled`, 'info');
              // Return drawn cards to deck
              room.deck.push(...actor.exchangeCards);
              fisherYatesShuffle(room.deck);
              actor.exchangeCards = null;
              actor.mustChooseExchange = false;
              nextTurn(room);
              emitToRoom(room.code, 'gameState');
            }
          }, DECISION_TIMEOUT_MS);
          
          addLogToRoom(room, `${getDisplayName(room, actor)} draws 2 cards to exchange`, 'info', 'Ambassador');
          clearActionAndTimeout(room);
          emitToRoom(room.code, 'gameState');
          return;
        }
      }
      addLogToRoom(room, `${getDisplayName(room, actor)} exchanges cards (not enough cards in deck)`, 'info');
      break;
    case 'examine':
      // Inquisitor power: look at another player's card and optionally force exchange
      if (actor.gameStats) actor.gameStats.actionsPerformed += 1;
      if (target) {
        const unrevealedCards = target.influences.filter(inf => !inf.revealed);
        if (unrevealedCards.length > 0) {
          actor.examineTargetId = target.id;
          actor.mustChooseExamine = true;
          target.mustShowCardToExaminer = true;
          target.examinedBy = actor.id;
          
          // Set timeout for target to show card (15 seconds)
          if (target.showCardTimeout) {
            clearTimeout(target.showCardTimeout);
          }
          
          target.showCardTimeout = setTimeout(() => {
            if (target.mustShowCardToExaminer) {
              // Auto-show leftmost unrevealed card
              const leftmostIndex = target.influences.findIndex(inf => !inf.revealed);
              if (leftmostIndex !== -1) {
                addLogToRoom(room, `${getDisplayName(room, target)} took too long - automatically showing leftmost card`, 'info');
                showCardToExaminer(room, target.id, leftmostIndex);
                emitToRoom(room.code, 'gameState');
              }
            }
          }, DECISION_TIMEOUT_MS);
          
          addLogToRoom(room, `${getDisplayName(room, target)} must show a card to ${getDisplayName(room, actor)}`, 'info', 'Inquisitor');
          clearActionAndTimeout(room);
          emitToRoom(room.code, 'gameState');
          return;
        } else {
          addLogToRoom(room, `${getDisplayName(room, target)} has no cards to examine`, 'info');
        }
      }
      break;
    case 'coup':
      if (target) {
        if (actor.gameStats) actor.gameStats.actionsPerformed += 1;
        if (actor.gameStats) actor.gameStats.coupsEnacted += 1;
        addLogToRoom(room, `${getDisplayName(room, actor)} launches a Coup against ${getDisplayName(room, target)} who must lose an influence`, 'info', 'Coup');
        loseInfluence(room, target.id, 1, actor.id);
      }
      break;
  }

  clearActionAndTimeout(room);
  
  // Check if anyone needs to reveal an influence before advancing turn
  const someoneRevealing = room.players.some(p => p.mustRevealInfluence);
  if (!someoneRevealing) {
    nextTurn(room);
  } else {
    // Emit state to ensure clients know someone is revealing
    emitToRoom(room.code, 'gameState');
  }
}

function loseInfluence(room, playerId, count = 1, causedByPlayerId = null, isLostChallenge = false) {
  const player = getPlayerById(room, playerId);
  if (!player) {
    console.log(`loseInfluence: Player ${playerId} not found`);
    return;
  }

  const unrevealed = player.influences.filter(inf => !inf.revealed);
  if (unrevealed.length > 0) {
    // Set how many influences need to be lost
    player.influencesToLose = (player.influencesToLose || 0) + count;
    player.mustRevealInfluence = true;
    player.influenceLossCausedBy = causedByPlayerId; // Track who caused this
    player.revealIsLostChallenge = isLostChallenge; // Track if this is from losing a challenge
    
    // Clear any existing timeout
    if (player.revealTimeout) {
      clearTimeout(player.revealTimeout);
      player.revealTimeout = null;
    }
    
    // Set timeout for revealing (15 seconds)
    player.revealTimeout = setTimeout(() => {
      if (player.mustRevealInfluence) {
        // Auto-reveal leftmost unrevealed card
        const leftmostIndex = player.influences.findIndex(inf => !inf.revealed);
        if (leftmostIndex !== -1) {
          addLogToRoom(room, `${getDisplayName(room, player)} took too long - automatically revealing leftmost card`, 'info');
          const result = revealInfluence(room, playerId, leftmostIndex);
          if (result.success) {
            emitToRoom(room.code, 'gameState');
          }
        }
      }
    }, DECISION_TIMEOUT_MS);
    
    emitToRoom(room.code, 'gameState');
  }
}

function completeExchange(room, playerId, keepIndices) {
  if (!gameIsRunning(room)) return NOT_IN_PROGRESS;
  const player = getPlayerById(room, playerId);
  if (!player || !player.mustChooseExchange) {
    return { success: false, error: 'Not in exchange mode' };
  }

  // Separate revealed (dead) and unrevealed (alive) influences
  const revealedInfluences = player.influences.filter(inf => inf.revealed);
  const unrevealedInfluences = player.influences.filter(inf => !inf.revealed);
  
  // Total cards to choose from: unrevealed influences + drawn cards
  const exchangeableCards = [
    ...unrevealedInfluences,
    ...player.exchangeCards.map(card => ({ card, revealed: false }))
  ];
  
  // Player must keep the same number of unrevealed cards they started with
  const cardsToKeep = unrevealedInfluences.length;

  if (!Array.isArray(keepIndices) || keepIndices.length !== cardsToKeep) {
    return { success: false, error: `Must choose exactly ${cardsToKeep} cards to keep` };
  }

  // Indices must be whole numbers and can't repeat - otherwise [2, 2] would
  // keep the same drawn card twice (duplicating it), and something like 0.5
  // would put an undefined "card" into the player's hand.
  if (!keepIndices.every(idx => Number.isInteger(idx)) || new Set(keepIndices).size !== keepIndices.length) {
    return { success: false, error: 'Invalid card indices' };
  }

  // Validate indices
  if (keepIndices.some(idx => idx < 0 || idx >= exchangeableCards.length)) {
    return { success: false, error: 'Invalid card indices' };
  }

  // Keep the selected cards
  const keptCards = keepIndices.map(idx => exchangeableCards[idx]);
  
  // Return the rest to deck (just the card names)
  const returnedCards = exchangeableCards
    .filter((_, idx) => !keepIndices.includes(idx))
    .map(cardObj => cardObj.card);
  room.deck.push(...returnedCards);
  fisherYatesShuffle(room.deck);

  // Update player's influences: revealed influences + chosen cards
  player.influences = [...revealedInfluences, ...keptCards];
  player.exchangeCards = null;
  player.mustChooseExchange = false;
  
  // Clear exchange timeout
  if (player.exchangeTimeout) {
    clearTimeout(player.exchangeTimeout);
    player.exchangeTimeout = null;
  }

  // Track stat
  if (player.gameStats) {
    player.gameStats.influenceExchanged += 1;
  }

  const card = room.useInquisitor ? 'Inquisitor' : 'Ambassador';
  addLogToRoom(room, `${getDisplayName(room, player)} completes the exchange`, 'success', card);
  nextTurn(room);

  return { success: true };
}

function showCardToExaminer(room, playerId, cardIndex) {
  if (!gameIsRunning(room)) return NOT_IN_PROGRESS;
  const player = getPlayerById(room, playerId);
  if (!player || !player.mustShowCardToExaminer) {
    return { success: false, error: 'Not required to show card' };
  }

  if (!Number.isInteger(cardIndex) || cardIndex < 0 || cardIndex >= player.influences.length) {
    return { success: false, error: 'Invalid card index' };
  }

  const influence = player.influences[cardIndex];
  if (influence.revealed) {
    return { success: false, error: 'Cannot show revealed card' };
  }

  // Store the shown card on the examiner
  const examiner = getPlayerById(room, player.examinedBy);
  if (!examiner || !examiner.mustChooseExamine || examiner.examineTargetId !== player.id) {
    return { success: false, error: 'Nobody is examining you' };
  }
  if (examiner) {
    examiner.examinedCard = influence.card;
    examiner.examinedCardIndex = cardIndex;
    
    // Set timeout for examiner to decide (15 seconds)
    if (examiner.examineTimeout) {
      clearTimeout(examiner.examineTimeout);
    }
    
    examiner.examineTimeout = setTimeout(() => {
      if (examiner.mustChooseExamine) {
        // Auto-decline force exchange - return card
        addLogToRoom(room, `${getDisplayName(room, examiner)} took too long - card returned without exchange`, 'info');
        completeExamine(room, examiner.id, false);
        emitToRoom(room.code, 'gameState');
      }
    }, DECISION_TIMEOUT_MS);
  }

  player.mustShowCardToExaminer = false;
  player.examinedBy = null;
  
  // Clear target's show card timeout
  if (player.showCardTimeout) {
    clearTimeout(player.showCardTimeout);
    player.showCardTimeout = null;
  }

  addLogToRoom(room, `${getDisplayName(room, player)} shows a card to ${getDisplayName(room, examiner)}`, 'info', 'Inquisitor');

  return { success: true };
}

function completeExamine(room, playerId, forceExchange) {
  if (!gameIsRunning(room)) return NOT_IN_PROGRESS;
  const player = getPlayerById(room, playerId);
  if (!player || !player.mustChooseExamine) {
    return { success: false, error: 'Not in examine mode' };
  }

  // The target has to have shown a card first. Without this the examiner could
  // "finish" at once: the turn then never advanced (the examiner got another
  // action), and when the card was shown a moment later the examiner saw it for free.
  if (!player.examinedCard) {
    return { success: false, error: 'Wait for the player to show you a card' };
  }

  const target = getPlayerById(room, player.examineTargetId);
  if (!target) {
    return { success: false, error: 'Target not found' };
  }

  // Track examine stat
  if (player.gameStats) {
    player.gameStats.influenceExamined += 1;
    player.gameStats.playersExamined.add(target.userId || target.id);
  }

  if (forceExchange && room.deck.length > 0 && player.examinedCardIndex !== undefined) {
    // Force target to exchange the specific card that was shown
    const cardIndex = player.examinedCardIndex;
    if (cardIndex !== -1 && !target.influences[cardIndex].revealed) {
      const oldCard = target.influences[cardIndex].card;
      target.influences[cardIndex].card = room.deck.pop();
      room.deck.push(oldCard);
      fisherYatesShuffle(room.deck);
      
      // Track forced exchange stat
      if (player.gameStats) {
        player.gameStats.influenceForced += 1;
      }
      
      addLogToRoom(room, `${getDisplayName(room, player)} forces ${getDisplayName(room, target)} to exchange their card`, 'info', 'Inquisitor');
    }
  } else {
    addLogToRoom(room, `${getDisplayName(room, player)} allows ${getDisplayName(room, target)} to keep their card`, 'info', 'Inquisitor');
  }

  player.examineTargetId = null;
  player.mustChooseExamine = false;
  player.examinedCard = null;
  player.examinedCardIndex = null;
  
  // Clear examine timeout
  if (player.examineTimeout) {
    clearTimeout(player.examineTimeout);
    player.examineTimeout = null;
  }
  
  nextTurn(room);

  return { success: true };
}

function revealInfluence(room, playerId, cardIndex) {
  if (!gameIsRunning(room)) return NOT_IN_PROGRESS;
  const player = getPlayerById(room, playerId);
  
  if (!player || !player.mustRevealInfluence) {
    return { success: false, error: 'Not required to reveal influence' };
  }

  // Validate first. This used to clear the auto-reveal timer *before*
  // checking the index, so a player could send a bad index, cancel their own
  // timer, and stall the whole game forever.
  if (!Number.isInteger(cardIndex) || cardIndex < 0 || cardIndex >= player.influences.length) {
    return { success: false, error: 'Invalid card index' };
  }

  const influence = player.influences[cardIndex];
  if (influence.revealed) {
    return { success: false, error: 'Card already revealed' };
  }

  // Clear reveal timeout since player is revealing manually
  if (player.revealTimeout) {
    clearTimeout(player.revealTimeout);
    player.revealTimeout = null;
  }

  influence.revealed = true;
  player.influencesToLose = (player.influencesToLose || 1) - 1;
  
  // Track stat
  if (player.gameStats) player.gameStats.influencesLost += 1;
  
  addLogToRoom(room, `${getDisplayName(room, player)} reveals and loses their ${influence.card}`, 'info', influence.card);

  // Check if this reveal is resolving a challenge
  if (room.actionInProgress && room.actionInProgress.pendingChallengeResolution) {
    const challenge = room.actionInProgress.pendingChallengeResolution;
    
    if (challenge.actorId === playerId) {
      const challenger = getPlayerById(room, challenge.challengerId);
      const revealedCard = influence.card;
      const claimedCard = challenge.claimedCard;
      const action = room.actionInProgress;
      const actionData = ACTIONS[action.action];
      
      // For exchange, accept both Ambassador and Inquisitor as valid
      const isValidCard = action.action === 'exchange' 
        ? (revealedCard === 'Ambassador' || revealedCard === 'Inquisitor')
        : (revealedCard === claimedCard);
      
      if (isValidCard) {
        // Challenge failed - revealed card matches claim
        const cardToShow = action.action === 'exchange' ? revealedCard : claimedCard;
        addLogToRoom(room, `${getDisplayName(room, player)} shows the ${cardToShow}! The challenge fails.`, 'fail', cardToShow);
        addLogToRoom(room, `${getDisplayName(room, challenger)} loses an influence`, 'info');
        
        // Track stats
        if (challenger.gameStats) challenger.gameStats.failedChallenges += 1;
        if (player.gameStats) player.gameStats.claimsDefended += 1;
        
        // Un-reveal the card and return it to deck, draw new one
        influence.revealed = false;
        player.influencesToLose = 0; // Clear influence loss
        player.mustRevealInfluence = false; // Clear reveal requirement
        player.revealIsLostChallenge = false; // Clear lost challenge flag
        if (player.gameStats) player.gameStats.influencesLost -= 1; // Undo stat
        
        // Clear reveal timeout
        if (player.revealTimeout) {
          clearTimeout(player.revealTimeout);
          player.revealTimeout = null;
        }
        
        if (room.deck.length > 0) {
          influence.card = room.deck.pop();
          room.deck.unshift(revealedCard); // Return the actual revealed card
          fisherYatesShuffle(room.deck);
          addLogToRoom(room, `${getDisplayName(room, player)} returns the card and draws a new one`, 'info');
        }
        
        // Challenger loses influence
        loseInfluence(room, challenge.challengerId, 1, player.id, true); // true = isLostChallenge
        
        // Clear challenge context
        delete room.actionInProgress.pendingChallengeResolution;
        
        // Check if action is blockable - if so, give target opportunity to block
        if (actionData.blockable && action.targetId) {
          const target = getPlayerById(room, action.targetId);
          if (target && target.alive && !target.disconnected) {
            // Reset action to waiting phase for blocking
            room.actionInProgress.phase = 'waiting';
            room.actionInProgress.blockableByTarget = true;
            room.actionInProgress.targetCanBlock = action.targetId;
            room.actionInProgress.canChallenge = false; // Claim already proven
            room.actionInProgress.postChallengeBlocking = true; // Flag for post-challenge blocking phase
            room.actionInProgress.responses = {};
            room.pendingResponses = new Set([action.targetId]);
            room.actionInProgress.totalResponders = 1;
            room.actionInProgress.respondedCount = 0;
            room.actionInProgress.needsTimeoutAfterReveal = true; // Flag to set timeout after challenger reveals
            // Timeout will be set after challenger reveals their card
          } else {
            resolveAction(room);
          }
        } else {
          // Not blockable, resolve immediately
          if (action.action === 'tax') {
            addLogToRoom(room, `${getDisplayName(room, player)} successfully uses Tax and takes 3 coins`, 'success', 'Duke');
          } else if (action.action === 'exchange') {
            const card = room.useInquisitor ? 'Inquisitor' : 'Ambassador';
            addLogToRoom(room, `${getDisplayName(room, player)} successfully exchanges cards`, 'success', card);
          } else if (action.action === 'examine') {
            addLogToRoom(room, `${getDisplayName(room, player)} successfully examines ${getDisplayName(room, getPlayerById(room, action.targetId))}`, 'success', 'Inquisitor');
          }
          resolveAction(room);
        }
        
        return { success: true };
      } else {
        // Challenge succeeded - revealed card doesn't match claim
        addLogToRoom(room, `${getDisplayName(room, player)} doesn't have the ${claimedCard}! The challenge succeeds.`, 'success', claimedCard);
        addLogToRoom(room, `The action fails`, 'info');
        
        // Track stats
        if (challenger.gameStats) challenger.gameStats.successfulChallenges += 1;
        if (player.gameStats) {
          player.gameStats.bluffsCaught += 1;
          if (action.action === 'tax') {
            player.gameStats.taxFailed += 1;
          } else if (action.action === 'assassinate') {
            player.gameStats.assassinationsFailed += 1;
          }
        }
        
        // Refund assassination cost if the assassin claim was challenged
        if (action.action === 'assassinate' && actionData.cost) {
          player.coins += actionData.cost;
          if (player.gameStats) player.gameStats.coinsSpent -= actionData.cost;
          addLogToRoom(room, `${getDisplayName(room, player)}'s 3 coins are refunded`, 'info');
        }
        
        // Clear challenge and action
        delete room.actionInProgress.pendingChallengeResolution;
        clearActionAndTimeout(room);
        
        // Card already revealed, continue to check if eliminated
        // Don't return - let normal elimination flow continue
      }
    }
  }

  // Check if this reveal is resolving a block challenge
  if (room.actionInProgress && room.actionInProgress.pendingBlockChallengeResolution) {
    const challenge = room.actionInProgress.pendingBlockChallengeResolution;
    
    if (challenge.blockerId === playerId) {
      const challenger = getPlayerById(room, challenge.challengerId);
      const revealedCard = influence.card;
      const claimedCard = challenge.claimedCard;
      const action = room.actionInProgress;
      
      if (revealedCard === claimedCard) {
        // Challenge failed - revealed card matches block claim
        addLogToRoom(room, `${getDisplayName(room, player)} shows the ${claimedCard}! The block challenge fails.`, 'fail', claimedCard);
        addLogToRoom(room, `${getDisplayName(room, challenger)} loses an influence`, 'info');
        
        // Track stats
        if (challenger.gameStats) challenger.gameStats.failedChallenges += 1;
        if (player.gameStats) {
          player.gameStats.claimsDefended += 1;
          
          // Track block-specific stats
          if (action.action === 'steal') {
            player.gameStats.stealsBlocked += 1;
          } else if (action.action === 'assassinate') {
            player.gameStats.contessaSucceeded += 1;
          } else if (action.action === 'foreignAid') {
            player.gameStats.foreignaidblockSucceeded += 1;
          }
        }
        
        // Track stats for original actor whose action was blocked
        const originalActor = getPlayerById(room, action.playerId);
        if (originalActor && originalActor.gameStats) {
          if (action.action === 'foreignAid') {
            originalActor.gameStats.foreignaidDenied += 1;
          } else if (action.action === 'assassinate') {
            originalActor.gameStats.assassinationsFailed += 1;
          }
        }
        
        // Un-reveal the card and return it to deck, draw new one
        influence.revealed = false;
        player.influencesToLose = 0;
        player.mustRevealInfluence = false;
        player.revealIsLostChallenge = false;
        if (player.gameStats) player.gameStats.influencesLost -= 1;
        
        // Clear reveal timeout
        if (player.revealTimeout) {
          clearTimeout(player.revealTimeout);
          player.revealTimeout = null;
        }
        
        if (room.deck.length > 0) {
          influence.card = room.deck.pop();
          room.deck.unshift(revealedCard);
          fisherYatesShuffle(room.deck);
          addLogToRoom(room, `${getDisplayName(room, player)} returns the card and draws a new one`, 'info');
        }
        
        // Challenger loses influence
        loseInfluence(room, challenge.challengerId, 1, player.id, true);
        
        // Clear block challenge context
        delete room.actionInProgress.pendingBlockChallengeResolution;
        
        // Block stands
        if (action.action === 'foreignAid') {
          addLogToRoom(room, `The block stands. Foreign Aid is blocked!`, 'success', claimedCard);
        } else {
          addLogToRoom(room, `The block stands. The action is blocked!`, 'success', claimedCard);
        }
        clearActionAndTimeout(room);
        nextTurn(room);
        
        return { success: true };
      } else {
        // Challenge succeeded - blocker was bluffing
        addLogToRoom(room, `${getDisplayName(room, player)} doesn't have the ${claimedCard}! The block challenge succeeds.`, 'success', claimedCard);
        addLogToRoom(room, `The action proceeds`, 'info');
        
        // Track stats
        if (challenger.gameStats) challenger.gameStats.successfulChallenges += 1;
        if (player.gameStats) {
          player.gameStats.bluffsCaught += 1;
          
          // Track specific block failures
          if (action.action === 'assassinate' && claimedCard === 'Contessa') {
            player.gameStats.contessaFailed += 1;
          } else if (action.action === 'foreignAid' && claimedCard === 'Duke') {
            player.gameStats.foreignaidblockFailed += 1;
          }
        }
        
        // Clear block challenge context
        delete room.actionInProgress.pendingBlockChallengeResolution;
        
        // Log the successful action before resolving
        if (action.action === 'foreignAid') {
          addLogToRoom(room, `Foreign Aid proceeds`, 'success', 'ForeignAid');
        } else if (action.action === 'assassinate') {
          addLogToRoom(room, `The assassination proceeds`, 'success', 'Assassin');
        } else if (action.action === 'steal') {
          addLogToRoom(room, `The steal proceeds`, 'success', 'Captain');
        }
        
        resolveAction(room);
        
        // Card already revealed, continue to check if eliminated
        // Don't return - let normal elimination flow continue
      }
    }
  }

  const stillAlive = player.influences.some(inf => !inf.revealed);
  if (!stillAlive) {
    player.alive = false;
    player.mustRevealInfluence = false;
    player.influencesToLose = 0;
    player.revealIsLostChallenge = false; // Clear lost challenge flag
    
    // Clear reveal timeout
    if (player.revealTimeout) {
      clearTimeout(player.revealTimeout);
      player.revealTimeout = null;
    }
    
    // Track elimination order (lower placement = eliminated earlier)
    const alivePlayers = room.players.filter(p => p.alive && p.id !== player.id).length;
    const placement = alivePlayers + 1; // +1 because this player just died
    const eliminationEntry = {
      playerId: player.id,
      playerName: player.name,
      userId: player.userId,
      username: player.username,
      coinsEarned: player.gameStats?.coinsEarned || 0,
      eliminations: player.gameStats?.playersEliminated || 0,
      placement: placement
    };
    room.eliminationOrder.push(eliminationEntry);
    
    // Track who eliminated this player
    if (player.influenceLossCausedBy) {
      const eliminator = getPlayerById(room, player.influenceLossCausedBy);
      if (eliminator && eliminator.gameStats) {
        eliminator.gameStats.playersEliminated += 1;
      }
    }
    
    const releasedExaminer = releaseExamineLinks(room, player);
    if (releasedExaminer) {
      addLogToRoom(room, `${getDisplayName(room, releasedExaminer)}'s examine ends - the player is out.`, 'info');
    }
    addLogToRoom(room, `${getDisplayName(room, player)} is eliminated from the game!`, 'info');
    checkWinCondition(room);
    
    // After elimination, check if anyone else needs to reveal
    // If not, advance the turn (unless game ended)
    if (room.state !== 'ended') {
      const othersWaiting = room.players.some(p => p.mustRevealInfluence);
      if (!othersWaiting) {
        if (room.actionInProgress && (room.actionInProgress.phase === 'waiting' || room.actionInProgress.phase === 'block')) {
          // e.g. the challenger died losing a challenge: the proven action still has to play out
          settleAction(room);
        } else {
          clearActionAndTimeout(room);
          nextTurn(room);
        }
      }
    }
    
    return { success: true };
  }

  // Check if more influences need to be lost
  if (player.influencesToLose > 0) {
    // Keep mustRevealInfluence = true
    return { success: true };
  }

  // All influences revealed
  player.mustRevealInfluence = false;
  player.revealIsLostChallenge = false; // Clear lost challenge flag
  
  // Clear reveal timeout
  if (player.revealTimeout) {
    clearTimeout(player.revealTimeout);
    player.revealTimeout = null;
  }

  // Check if there are other players waiting to reveal
  const othersWaiting = room.players.some(p => p.mustRevealInfluence);
  if (!othersWaiting) {
    // All reveals complete, check if action is still waiting for responses (blocking phase)
    if (room.actionInProgress && (room.actionInProgress.phase === 'waiting' || room.actionInProgress.phase === 'block')) {
      // The action is still waiting on responses (e.g. the target's chance to block after a failed
      // challenge). Pick it back up: start its clock, or settle it if nobody is left to answer.
      settleAction(room);
      emitToRoom(room.code, 'gameState');
      return { success: true };
    }

    // No action waiting, continue game
    if (room.actionInProgress && (room.actionInProgress.phase === 'waiting' || room.actionInProgress.phase === 'block')) {
          // e.g. the challenger died losing a challenge: the proven action still has to play out
          settleAction(room);
        } else {
          clearActionAndTimeout(room);
          nextTurn(room);
        }
  }

  return { success: true };
}

function checkWinCondition(room) {
  const alivePlayers = room.players.filter(p => p.alive);
  if (alivePlayers.length === 1) {
    const winner = alivePlayers[0];
    room.gameEndTime = new Date();
    room.winnerId = winner.id;
    room.winnerUserId = winner.userId; // Track user ID for stats
    
    // Add winner to elimination order (placement 1)
    room.eliminationOrder.push({
      playerId: winner.id,
      playerName: winner.name,
      userId: winner.userId,
      username: winner.username,
      coinsEarned: winner.gameStats?.coinsEarned || 0,
      eliminations: winner.gameStats?.playersEliminated || 0,
      placement: 1
    });
    
    // Sort by placement (ascending - 1st, 2nd, 3rd, etc.)
    room.eliminationOrder.sort((a, b) => a.placement - b.placement);
    
    addLogToRoom(room, `${getDisplayName(room, winner)} wins the game!`, 'success');
    room.state = 'ended';
    // Nothing should keep running once the game is over (a late timer used to fire into the finished game)
    clearActionAndTimeout(room);
    room.players.forEach(clearPlayerTimers);
    
    // Save game results to database
    saveGameResults(room);
    
    emitToRoom(room.code, 'gameEnded', { 
      winner: winner.name,
      winnerId: winner.id,
      winnerUserId: winner.userId,
      gameStats: room.eliminationOrder
    });
  }
}

/**
 * Calculate Elo rating changes using standard chess formula
 * For multiplayer games, we compare each player against all others
 */
function calculateEloChanges(players, winnerId) {
  const K_FACTOR = 32; // Standard chess K-factor
  const eloChanges = {};
  
  // Get all authenticated players with current Elo
  const authPlayers = players.filter(p => p.userId && p.stats);
  
  if (authPlayers.length < 2) {
    // Not enough authenticated players to calculate Elo
    return eloChanges;
  }
  
  authPlayers.forEach(player => {
    let totalExpected = 0;
    let totalActual = 0;
    let opponentCount = 0;
    
    // Compare against each other authenticated player
    authPlayers.forEach(opponent => {
      if (player.userId === opponent.userId) return;
      
      const playerElo = player.stats.elo_rating || 1200;
      const opponentElo = opponent.stats.elo_rating || 1200;
      
      // Calculate expected score against this opponent
      const expected = 1 / (1 + Math.pow(10, (opponentElo - playerElo) / 400));
      totalExpected += expected;
      
      // Calculate actual score
      // Win = 1, Loss = 0, but in multiplayer we use placement
      if (player.id === winnerId) {
        totalActual += 1; // Winner gets full point against everyone
      } else if (opponent.id === winnerId) {
        totalActual += 0; // Loser against winner gets 0
      } else {
        // Both lost - use influence count as tiebreaker
        const playerInfluences = player.influences.filter(i => !i.revealed).length;
        const opponentInfluences = opponent.influences.filter(i => !i.revealed).length;
        if (playerInfluences > opponentInfluences) {
          totalActual += 0.75; // Placed better
        } else if (playerInfluences < opponentInfluences) {
          totalActual += 0.25; // Placed worse
        } else {
          totalActual += 0.5; // Tied
        }
      }
      
      opponentCount++;
    });
    
    if (opponentCount > 0) {
      // Average the expected and actual scores
      const avgExpected = totalExpected / opponentCount;
      const avgActual = totalActual / opponentCount;
      
      // Calculate Elo change
      const eloChange = Math.round(K_FACTOR * (avgActual - avgExpected));
      const currentElo = player.stats.elo_rating || 1200;
      const newElo = Math.max(100, currentElo + eloChange); // Minimum Elo of 100
      
      eloChanges[player.userId] = {
        oldElo: currentElo,
        newElo: newElo,
        change: eloChange
      };
    }
  });
  
  return eloChanges;
}

/**
 * Save game results to database
 */
function saveGameResults(room) {
  try {
    if (!room.gameStartTime || !room.gameEndTime) {
      return;
    }
    
    // Skip stats for unranked games
    if (room.ranked === false) {
      return;
    }
    
    const duration = Math.floor((room.gameEndTime - room.gameStartTime) / 1000); // seconds
    const winner = room.players.find(p => p.id === room.winnerId);
    
    // Calculate Elo changes
    const eloChanges = calculateEloChanges(room.players, room.winnerId);
    
    // Update stats for each authenticated player
    room.players.forEach(player => {
      if (!player.userId || !player.gameStats) return;
      
      const isWinner = player.id === room.winnerId;
      const eloChange = eloChanges[player.userId];
      
      // Update user_stats
      const updateStats = db.prepare(`
        UPDATE user_stats
        SET games_played = games_played + 1,
            games_won = games_won + ?,
            elo_rating = MAX(100, elo_rating + ?),
            
            influences_lost = influences_lost + ?,
            income_taken = income_taken + ?,
            coups_enacted = coups_enacted + ?,
            players_eliminated = players_eliminated + ?,
            successful_challenges = successful_challenges + ?,
            failed_challenges = failed_challenges + ?,
            claims_defended = claims_defended + ?,
            bluffs_caught = bluffs_caught + ?,
            bluffs_succeeded = bluffs_succeeded + ?,
            
            coins_earned = coins_earned + ?,
            coins_spent = coins_spent + ?,
            coins_lost = coins_lost + ?,
            coins_stolen = coins_stolen + ?,
            
            tax_succeeded = tax_succeeded + ?,
            tax_failed = tax_failed + ?,
            foreignaid_accepted = foreignaid_accepted + ?,
            foreignaid_denied = foreignaid_denied + ?,
            foreignaidblock_succeeded = foreignaidblock_succeeded + ?,
            foreignaidblock_failed = foreignaidblock_failed + ?,
            steals_succeeded = steals_succeeded + ?,
            steals_blocked = steals_blocked + ?,
            
            assassinations_succeeded = assassinations_succeeded + ?,
            assassinations_failed = assassinations_failed + ?,
            contessa_succeeded = contessa_succeeded + ?,
            contessa_failed = contessa_failed + ?,
            
            influence_exchanged = influence_exchanged + ?,
            influence_examined = influence_examined + ?,
            influence_forced = influence_forced + ?
        WHERE user_id = ?
      `);
      
      updateStats.run(
        isWinner ? 1 : 0,
        eloChange ? eloChange.change : 0, // the change is added to the rating as it is NOW (the old snapshot overwrote results from games played at the same time)
        
        player.gameStats.influencesLost,
        player.gameStats.incomeTaken,
        player.gameStats.coupsEnacted,
        player.gameStats.playersEliminated,
        player.gameStats.successfulChallenges,
        player.gameStats.failedChallenges,
        player.gameStats.claimsDefended,
        player.gameStats.bluffsCaught,
        player.gameStats.bluffsSucceeded,
        
        player.gameStats.coinsEarned,
        player.gameStats.coinsSpent,
        player.gameStats.coinsLost,
        player.gameStats.coinsStolen,
        
        player.gameStats.taxSucceeded,
        player.gameStats.taxFailed,
        player.gameStats.foreignaidAccepted,
        player.gameStats.foreignaidDenied,
        player.gameStats.foreignaidblockSucceeded,
        player.gameStats.foreignaidblockFailed,
        player.gameStats.stealsSucceeded,
        player.gameStats.stealsBlocked,
        
        player.gameStats.assassinationsSucceeded,
        player.gameStats.assassinationsFailed,
        player.gameStats.contessaSucceeded,
        player.gameStats.contessaFailed,
        
        player.gameStats.influenceExchanged,
        player.gameStats.influenceExamined,
        player.gameStats.influenceForced,
        
        player.userId
      );
      
      db.saveDatabase();
      
      // Check game-specific achievements for winners
      if (isWinner) {
        checkGameSpecificAchievements(room, player);
      }
    });
    
    // Prepare player data for game history
    const playerData = room.players.map(p => ({
      id: p.id,
      userId: p.userId || null,
      username: p.username || null,
      name: p.name,
      isGuest: p.isGuest,
      finalCoins: p.coins,
      influencesRemaining: p.influences.filter(i => !i.revealed).length,
      gameStats: p.gameStats,
      eloChange: eloChanges[p.userId]?.change || null
    }));
    
    // Save to game_history
    const insertHistory = db.prepare(`
      INSERT INTO game_history 
      (room_code, winner_user_id, player_data, game_settings, started_at, ended_at, duration_seconds)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    
    const gameSettings = {
      useInquisitor: room.useInquisitor,
      allowSpectators: room.allowSpectators,
      chatMode: room.chatMode,
      playerCount: room.players.length
    };
    
    insertHistory.run(
      room.code,
      winner?.userId || null,
      JSON.stringify(playerData),
      JSON.stringify(gameSettings),
      room.gameStartTime.toISOString(),
      room.gameEndTime.toISOString(),
      duration
    );
    
    db.saveDatabase();
    
  } catch (error) {
    console.error('Error saving game results:', error);
  }
}

/**
 * Check and award game-specific challenge achievements
 */
function checkGameSpecificAchievements(room, winner) {
  if (!winner.userId || !winner.gameStats) return;
  
  const playerCount = room.players.length;
  const stats = winner.gameStats;
  
  // Convert Sets to arrays for counting
  const playersAssassinated = Array.from(stats.playersAssassinated || []);
  const playersStolenFrom = Array.from(stats.playersStolenFrom || []);
  const playersExamined = Array.from(stats.playersExamined || []);
  const cardsClaimed = Array.from(stats.cardsClaimed || []);
  
  const newAchievements = [];
  
  // 1. Bougie - Spend 25+ coins in a single game
  if (stats.coinsSpent >= 25) {
    newAchievements.push('bougie');
  }
  
  // 2. License to Kill - Assassinate every opponent in 4+ player game
  if (playerCount >= 4 && playersAssassinated.length >= playerCount - 1) {
    newAchievements.push('license_to_kill');
  }
  
  // 3. False Face - Win without ever claiming either starting card
  if (stats.startingCards && stats.startingCards.length === 2) {
    const claimedStartingCard = cardsClaimed.some(card => stats.startingCards.includes(card));
    if (!claimedStartingCard) {
      newAchievements.push('false_face');
    }
  }
  
  // 4. Shrouded in Mystery - Win without claiming ANY card
  // This means only using Income, Foreign Aid, and Coup (no character actions/blocks)
  if (cardsClaimed.length === 0) {
    newAchievements.push('shrouded_in_mystery');
  }
  
  // 5. Polyglot - Win while claiming each card at least once
  // Need at least 5 different cards (Duke, Assassin, Captain, Contessa, and Ambassador OR Inquisitor)
  const requiredCards = ['Duke', 'Assassin', 'Captain', 'Contessa'];
  const hasAllRequired = requiredCards.every(card => cardsClaimed.includes(card));
  const hasAmbassadorOrInquisitor = cardsClaimed.includes('Ambassador') || cardsClaimed.includes('Inquisitor');
  if (hasAllRequired && hasAmbassadorOrInquisitor) {
    newAchievements.push('polyglot');
  }
  
  // 6. Xenophobic - Block 4+ Foreign Aid and win
  if (stats.foreignaidblockSucceeded >= 4) {
    newAchievements.push('xenophobic');
  }
  
  // 7. Beholder - Examine every opponent in 4+ player game
  if (playerCount >= 4 && playersExamined.length >= playerCount - 1) {
    newAchievements.push('beholder');
  }
  
  // 8. Jesse James - Steal from every player in 4+ player game
  if (playerCount >= 4 && playersStolenFrom.length >= playerCount - 1) {
    newAchievements.push('jesse_james');
  }
  
  // 9. Many-Faced God - Exchange 4+ times in 4+ player game
  if (playerCount >= 4 && stats.influenceExchanged >= 4) {
    newAchievements.push('many_faced_god');
  }
  
  // 10. Undying - Block 3+ assassinations in 4+ player game
  if (playerCount >= 4 && stats.contessaSucceeded >= 3) {
    newAchievements.push('undying');
  }
  
  // Save new achievements to achievement_unlocks table
  if (newAchievements.length > 0) {
    newAchievements.forEach(achievementId => {
      try {
        // Check if achievement already exists
        const existing = db.prepare('SELECT * FROM achievement_unlocks WHERE user_id = ? AND achievement_id = ?')
          .get(winner.userId, achievementId);
        
        if (!existing) {
          db.prepare('INSERT INTO achievement_unlocks (user_id, achievement_id) VALUES (?, ?)')
            .run(winner.userId, achievementId);
          console.log(`Achievement unlocked for user ${winner.userId}: ${achievementId}`);
        }
      } catch (error) {
        console.error(`Error saving achievement ${achievementId}:`, error);
      }
    });
    
    db.saveDatabase();
  }
}

// Applies the same "forfeit" treatment used when a player leaves voluntarily
// or fails to reconnect after a disconnect: reveals their remaining cards,
// records their elimination placement, checks for a win, and advances the
// turn if it was theirs. Shared by leaveRoom, the disconnect grace-period
// timeout, and forced removals (IP bans, account bans/timeouts) so all of
// them behave identically instead of each re-implementing (and potentially
// drifting out of sync with) the same rules.
//
// Does NOT remove the player from room.players - callers keep the entry
// around (marked hasLeft) so their revealed cards stay visible to everyone
// still in the game, matching how a voluntary leave has always worked. Only
// meaningful while room.state === 'playing'; callers are expected to check
// that themselves (a player who leaves/gets removed before the game starts
// should just be dropped from the array instead - see removePlayerFromRoom
// and removeSpectatorFromRoom below).
function forfeitPlayerFromGame(room, playerIndex, logMessage) {
  const player = room.players[playerIndex];
  if (!player || player.hasLeft) return;

  // Cancel any pending "reconnect within 30s or forfeit" timer for this
  // player - we're forfeiting them right now, so that timer must not also
  // fire later and re-run this same forfeit a second time (which would
  // double-count their elimination, and, if this ends the game, double-
  // write final stats/game history to the database).
  const timerKey = `${room.code}-${player.id}`;
  if (disconnectionTimers.has(timerKey)) {
    clearTimeout(disconnectionTimers.get(timerKey));
    disconnectionTimers.delete(timerKey);
  }

  player.hasLeft = true;

  // Reveal all remaining influences
  const revealedCards = [];
  player.influences.forEach(inf => {
    if (!inf.revealed) {
      inf.revealed = true;
      revealedCards.push(inf.card);
    }
  });

  // Track elimination placement before marking as not alive
  if (player.alive) {
    const alivePlayers = room.players.filter(p => p.alive && p.id !== player.id).length;
    const placement = alivePlayers + 1;
    room.eliminationOrder.push({
      playerId: player.id,
      playerName: player.name,
      userId: player.userId,
      username: player.username,
      coinsEarned: player.gameStats?.coinsEarned || 0,
      eliminations: player.gameStats?.playersEliminated || 0,
      placement
    });
  }

  player.alive = false;
  player.disconnected = true; // stays visible with revealed cards, not silently removed
  player.mustRevealInfluence = false;
  player.mustChooseExchange = false;
  player.mustChooseExamine = false;
  player.mustShowCardToExaminer = false;
  player.influencesToLose = 0;

  // Their own auto-reveal / auto-exchange / auto-show timers have nothing left to do.
  clearPlayerTimers(player);

  // Cards they had drawn for an Exchange go back in the deck rather than vanishing.
  if (player.exchangeCards) {
    room.deck.push(...player.exchangeCards);
    player.exchangeCards = null;
    fisherYatesShuffle(room.deck);
  }

  // If this player was part of an examine, release the other half (see releaseExamineLinks).
  const releasedExaminer = releaseExamineLinks(room, player);

  addLogToRoom(room, logMessage, 'info');
  if (revealedCards.length > 0) {
    addLogToRoom(room, `${getDisplayName(room, player)}'s cards are revealed: ${revealedCards.join(' and ')}`, 'info');
  }

  // Check win condition
  checkWinCondition(room);
  if (room.state !== 'playing') return;

  // It was their turn: whatever they had under way (and any challenge on it) is void.
  if (room.currentPlayerIndex === playerIndex) {
    clearActionAndTimeout(room);
    room.pendingResponses = new Set();
    nextTurn(room);
    return;
  }

  // The examiner's action can't finish now that the target is gone - move the game on.
  if (releasedExaminer) {
    addLogToRoom(room, `${getDisplayName(room, releasedExaminer)}'s examine ends - the player left.`, 'info');
    nextTurn(room);
    return;
  }

  // Someone else left. Anything that was waiting on them (a response, a challenge, a block, the
  // reveal that would have ended the turn) has to be re-examined, or it waits forever.
  reconcileGame(room);
}

// Removes a player from a room for good, whichever treatment is appropriate
// for the room's current state: forfeiting them out of an active game (see
// forfeitPlayerFromGame above) or simply dropping them from the array if the
// game hasn't started yet (no cards/turns to worry about). Shared by
// leaveRoom, the disconnect grace-period timeout, and forced removals so all
// of them apply the exact same rule for "is this an active game or not".
function removePlayerFromRoom(room, playerIndex, logMessage) {
  const player = room.players[playerIndex];
  if (!player || player.hasLeft) return;

  if (room.state === 'playing') {
    forfeitPlayerFromGame(room, playerIndex, logMessage);
  } else {
    player.hasLeft = true;
    player.disconnected = false;
    room.players.splice(playerIndex, 1);
  }
}

// Spectators don't have cards or turns, so leaving is always a straight
// removal regardless of room state - shared purely so every caller marks
// hasLeft consistently before splicing.
function removeSpectatorFromRoom(room, spectatorIndex) {
  const spectator = room.spectators[spectatorIndex];
  if (!spectator || spectator.hasLeft) return;

  spectator.hasLeft = true;
  room.spectators.splice(spectatorIndex, 1);
}

// Deletes a room once nobody active is left in it (mirrors the cleanup
// check duplicated across leaveRoom, the disconnect timeout, and forced
// removals). Returns true if the room was deleted.
function cleanupRoomIfEmpty(room) {
  const activePlayers = room.players.filter(p => !p.hasLeft);
  const activeSpectators = room.spectators.filter(s => !s.hasLeft);
  if (activePlayers.length === 0 && activeSpectators.length === 0) {
    clearActionAndTimeout(room);
    room.players.forEach(p => {
      clearPlayerTimers(p);
      const key = `${room.code}-${p.id}`;
      if (disconnectionTimers.has(key)) {
        clearTimeout(disconnectionTimers.get(key));
        disconnectionTimers.delete(key);
      }
    });
    rooms.delete(room.code);
    return true;
  }
  return false;
}

function nextTurn(room) {
  // A timer (or a late reveal) can arrive after the game has ended or the table has emptied
  if (room.state !== 'playing') return;

  // Check if anyone is still choosing cards for exchange
  const someoneExchanging = room.players.some(p => p.mustChooseExchange);
  if (someoneExchanging) {
    return;
  }

  // Check if anyone needs to reveal an influence
  const someoneRevealing = room.players.some(p => p.mustRevealInfluence);
  if (someoneRevealing) {
    return;
  }

  // Check if anyone needs to show a card to an examiner
  const someoneShowingCard = room.players.some(p => p.mustShowCardToExaminer);
  if (someoneShowingCard) {
    return;
  }

  let next = (room.currentPlayerIndex + 1) % room.players.length;
  let attempts = 0;
  
  while (!room.players[next].alive && attempts < room.players.length) {
    next = (next + 1) % room.players.length;
    attempts++;
  }
  
  room.currentPlayerIndex = next;
  room.turnOpen = true;
  addLogToRoom(room, `--- ${getDisplayName(room, room.players[next])}'s turn ---`, 'info');
}

function switchToPlayer(room, socketId, name, authenticatedUser = null) {
  const spectator = getSpectatorBySocketId(room, socketId);
  if (!spectator) {
    return { success: false, error: 'Spectator not found' };
  }

  const maxPlayers = room.allowLargeGames ? 10 : 6;
  if (room.players.length >= maxPlayers) {
    return { success: false, error: `Game is full (${maxPlayers} players max)` };
  }

  if (room.state !== 'lobby') {
    return { success: false, error: 'Cannot join as player during active game' };
  }

  // Remove from spectators
  room.spectators = room.spectators.filter(s => s.socketId !== socketId);

  // Fetch stats if authenticated
  let stats = null;
  if (authenticatedUser && authenticatedUser.stats) {
    stats = authenticatedUser.stats;
  }

  const safeName = sanitizeDisplayName(name, 40, spectator.name);

  // Add to players
  const player = {
    id: newPublicId(),
    reconnectToken: newReconnectToken(),
    socketId: socketId,
    name: authenticatedUser ? authenticatedUser.username : safeName,
    userId: authenticatedUser ? authenticatedUser.id : null,
    username: authenticatedUser ? authenticatedUser.username : null,
    isGuest: !authenticatedUser,
    avatar: authenticatedUser ? (authenticatedUser.avatar || '👤') : '👤',
    stats: stats,
    coins: 2,
    influences: [],
    alive: true,
    disconnected: false,
    ip: spectator.ip || null
  };

  room.players.push(player);

  return { success: true, reconnectToken: player.reconnectToken };
}

function switchToSpectator(room, socketId) {
  const player = getPlayerBySocketId(room, socketId);
  if (!player) {
    return { success: false, error: 'Player not found' };
  }

  if (!room.allowSpectators) {
    return { success: false, error: 'Spectators not allowed in this room' };
  }

  if (room.spectators.length >= LIMITS.maxSpectatorsPerRoom) {
    return { success: false, error: 'This game has too many spectators' };
  }

  if (room.state !== 'lobby') {
    return { success: false, error: 'Cannot switch to spectator during active game' };
  }

  // Remove from players
  room.players = room.players.filter(p => p.socketId !== socketId);

  // Add to spectators
  const spectator = {
    id: newPublicId(),
    socketId: socketId,
    name: player.name,
    userId: player.userId || null,
    ip: player.ip || null
  };

  room.spectators.push(spectator);

  return { success: true };
}

// ==========================================
// PROFILE & LEADERBOARD API ROUTES
// ==========================================

// --- Profile privacy ---------------------------------------------------------
// The four privacy switches in Settings used to be honoured only by the profile
// PAGE: the API still returned everything, so anyone could read a "private"
// profile straight from the API. They are now enforced here. Always public:
// username, join date, avatar, bio, games played, Elo and rank. The owner of a
// profile always sees all of their own data.
function getPrivacySettings(user) {
  try {
    const p = JSON.parse(user.privacy_settings || '{}');
    return {
      showIndividualStats: p.showIndividualStats === true,
      showWinRate: p.showWinRate === true,
      showAchievements: p.showAchievements === true,
      showMatchHistory: p.showMatchHistory === true,
      // The one switch that defaults to ON: players appear on the leaderboards
      // unless they opted out (accounts that never touched it count as "on").
      showOnLeaderboards: p.showOnLeaderboards !== false
    };
  } catch {
    return { showIndividualStats: false, showWinRate: false, showAchievements: false, showMatchHistory: false, showOnLeaderboards: true };
  }
}

// SQL: "this user has not opted out of the leaderboards". Used wherever players are
// listed or ranked. Missing/unreadable settings count as "on".
const LEADERBOARD_VISIBLE_SQL = "(u.privacy_settings IS NULL OR NOT json_valid(u.privacy_settings) OR COALESCE(json_extract(u.privacy_settings, '$.showOnLeaderboards'), 1) != 0)";
const LEADERBOARD_VISIBLE_IDS_SQL = `(SELECT u.id FROM users u WHERE ${LEADERBOARD_VISIBLE_SQL})`;

// Who is asking? The logged-in user's id if they sent a valid token, otherwise null.
function getViewerId(req) {
  const header = req.headers.authorization;
  const token = (typeof header === 'string' && header.startsWith('Bearer ')) ? header.slice(7) : null;
  if (!token) return null;
  const verification = auth.verifyToken(token);
  return verification.success ? verification.user.id : null;
}

// Usernames win over numeric ids: a user can be called "012", which is also a
// valid number - that used to open some other account's profile instead.
function findUserByIdentifier(identifier) {
  let user = db.prepare('SELECT * FROM users WHERE username = ?').get(identifier);
  if (!user && /^\d{1,12}$/.test(identifier)) {
    user = db.prepare('SELECT * FROM users WHERE id = ?').get(parseInt(identifier, 10));
  }
  return user;
}

// Stats other people in a game/lobby may see about a player: only what is
// always public. (The whole stats row used to be sent to everyone in the room,
// and to anyone who previewed the room, whatever the player's privacy settings.)
function publicPlayerStats(player) {
  if (!player.stats) return null;
  return { elo_rating: player.stats.elo_rating, games_played: player.stats.games_played };
}

// Helper: Calculate playstyle archetype
function calculatePlaystyle(stats) {
  const archetypes = [];
  const gamesPlayed = stats.games_played || 1;
  
  // Aggressive Archetypes
  
  // The Hit Man (assassinate specialist - very high assassination rate)
  if (stats.assassinations_succeeded > gamesPlayed * 1.2) {
    archetypes.push({
      name: 'The Hit Man',
      icon: '🎯',
      description: 'Professional eliminator, strikes with deadly precision',
      score: (stats.assassinations_succeeded / gamesPlayed) * 10
    });
  }
  
  // The Warlord (high eliminations overall)
  if (stats.players_eliminated > gamesPlayed * 2.5) {
    archetypes.push({
      name: 'The Warlord',
      icon: '⚔️',
      description: 'Leaves a trail of fallen opponents',
      score: (stats.players_eliminated / gamesPlayed) * 8
    });
  }
  
  // The Brute (coup specialist)
  if (stats.coups_enacted > gamesPlayed * 1.0) {
    archetypes.push({
      name: 'The Brute',
      icon: '💪',
      description: 'Solves problems with overwhelming force',
      score: (stats.coups_enacted / gamesPlayed) * 9
    });
  }
  
  // The Phantom (stealthy assassin - high assassinations, low coups)
  if (stats.assassinations_succeeded > stats.coups_enacted * 2 && stats.assassinations_succeeded > gamesPlayed * 0.7) {
    archetypes.push({
      name: 'The Phantom',
      icon: '👻',
      description: 'Strikes from the shadows, avoids direct confrontation',
      score: (stats.assassinations_succeeded / (stats.coups_enacted + 1)) * 7
    });
  }
  
  // Deception Archetypes
  
  // The Master of Lies (extremely high bluff rate)
  if (stats.bluffs_succeeded > gamesPlayed * 3) {
    archetypes.push({
      name: 'The Master of Lies',
      icon: '🃏',
      description: 'Weaves intricate webs of deception',
      score: (stats.bluffs_succeeded / gamesPlayed) * 11
    });
  }
  
  // The Deceiver (high bluffs)
  if (stats.bluffs_succeeded > gamesPlayed * 1.5) {
    archetypes.push({
      name: 'The Deceiver',
      icon: '🎭',
      description: 'Master of misdirection and false claims',
      score: (stats.bluffs_succeeded / gamesPlayed) * 8
    });
  }
  
  // The Gambler (bluffs often but gets caught sometimes)
  const totalBluffAttempts = stats.bluffs_succeeded + stats.bluffs_caught;
  if (totalBluffAttempts > gamesPlayed * 2 && stats.bluffs_caught > gamesPlayed * 0.5) {
    archetypes.push({
      name: 'The Gambler',
      icon: '🎲',
      description: 'Takes big risks, wins big or loses big',
      score: (totalBluffAttempts / gamesPlayed) * 6
    });
  }
  
  // Honesty Archetypes
  
  // The Truth Teller (rarely bluffs, high claims defended)
  const honestyRatio = stats.claims_defended / (stats.bluffs_succeeded + 1);
  if (honestyRatio > 2 && stats.claims_defended > gamesPlayed) {
    archetypes.push({
      name: 'The Truth Teller',
      icon: '⚖️',
      description: 'Rarely bluffs, earns trust through honesty',
      score: honestyRatio * 7
    });
  }
  
  // The Saint (extremely honest, very low bluff rate)
  if (stats.bluffs_succeeded < gamesPlayed * 0.3 && stats.claims_defended > gamesPlayed * 1.5) {
    archetypes.push({
      name: 'The Saint',
      icon: '😇',
      description: 'Plays with unwavering integrity',
      score: (stats.claims_defended / (stats.bluffs_succeeded + 1)) * 10
    });
  }
  
  // Challenge Archetypes
  
  // The Detective (high challenge accuracy)
  const challengeAccuracy = (stats.successful_challenges + stats.failed_challenges) > 0
    ? stats.successful_challenges / (stats.successful_challenges + stats.failed_challenges)
    : 0;
  if (challengeAccuracy > 0.7 && stats.successful_challenges > gamesPlayed * 0.8) {
    archetypes.push({
      name: 'The Detective',
      icon: '🔍',
      description: 'Spots lies with uncanny accuracy',
      score: challengeAccuracy * stats.successful_challenges
    });
  }
  
  // The Skeptic (challenges often)
  if ((stats.successful_challenges + stats.failed_challenges) > gamesPlayed * 1.5) {
    archetypes.push({
      name: 'The Skeptic',
      icon: '🤔',
      description: 'Questions everything and everyone',
      score: ((stats.successful_challenges + stats.failed_challenges) / gamesPlayed) * 6
    });
  }
  
  // Economic Archetypes
  
  // The Tax Collector (duke specialist)
  if (stats.tax_succeeded > gamesPlayed * 2.5) {
    archetypes.push({
      name: 'The Tax Collector',
      icon: '👑',
      description: 'Controls the economy through taxation',
      score: (stats.tax_succeeded / gamesPlayed) * 9
    });
  }
  
  // The Economist (high coins earned overall)
  if (stats.coins_earned > gamesPlayed * 20) {
    archetypes.push({
      name: 'The Economist',
      icon: '💼',
      description: 'Builds wealth through strategic accumulation',
      score: (stats.coins_earned / gamesPlayed) / 3
    });
  }
  
  // The Thief (captain specialist)
  if (stats.coins_stolen > gamesPlayed * 6) {
    archetypes.push({
      name: 'The Thief',
      icon: '🦹',
      description: 'Takes what belongs to others',
      score: (stats.coins_stolen / gamesPlayed) * 8
    });
  }
  
  // The Miser (takes income often)
  if (stats.income_taken > gamesPlayed * 5 && stats.coups_enacted + stats.assassinations_succeeded < gamesPlayed * 0.5) {
    archetypes.push({
      name: 'The Miser',
      icon: '🪙',
      description: 'Hoards coins carefully, avoids spending',
      score: (stats.income_taken / gamesPlayed) * 7
    });
  }
  
  // Defensive Archetypes
  
  // The Guardian (blocks often)
  const totalBlocks = stats.steals_blocked + stats.contessa_succeeded + stats.foreignaidblock_succeeded;
  if (totalBlocks > gamesPlayed * 1.5) {
    archetypes.push({
      name: 'The Guardian',
      icon: '🛡️',
      description: 'Protects themselves and disrupts opponents',
      score: (totalBlocks / gamesPlayed) * 8
    });
  }
  
  // The Diplomat (foreign aid specialist)
  if (stats.foreignaid_accepted > gamesPlayed * 2 && stats.foreignaidblock_succeeded > gamesPlayed * 0.5) {
    archetypes.push({
      name: 'The Diplomat',
      icon: '🤝',
      description: 'Navigates politics and blocks aid strategically',
      score: ((stats.foreignaid_accepted + stats.foreignaidblock_succeeded) / gamesPlayed) * 6
    });
  }
  
  // The Survivor (low death rate, decent win rate)
  const survivalRatio = gamesPlayed / (stats.influences_lost + 1);
  if (survivalRatio > 0.8 && stats.games_won > gamesPlayed * 0.2) {
    archetypes.push({
      name: 'The Survivor',
      icon: '🧗',
      description: 'Outlasts opponents through careful play',
      score: survivalRatio * 8
    });
  }
  
  // Performance Archetypes
  
  // The Champion (high win rate)
  const winRate = stats.games_won / gamesPlayed;
  if (winRate > 0.5 && stats.games_played >= 10) {
    archetypes.push({
      name: 'The Champion',
      icon: '🏆',
      description: 'Dominates the competition consistently',
      score: winRate * 15
    });
  }
  
  // The Finisher (high eliminations per win)
  const finishingPower = stats.games_won > 0 ? stats.players_eliminated / stats.games_won : 0;
  if (finishingPower > 2.5) {
    archetypes.push({
      name: 'The Finisher',
      icon: '⚡',
      description: 'Closes out games with lethal precision',
      score: finishingPower * 7
    });
  }
  
  // The Underdog (wins despite losses)
  if (winRate > 0.2 && winRate < 0.4 && stats.games_played >= 15) {
    archetypes.push({
      name: 'The Underdog',
      icon: '🐕',
      description: 'Pulls off unlikely victories',
      score: stats.games_won * 2
    });
  }
  
  // Balanced Archetypes
  
  // The Strategist (balanced stats across the board)
  const balanceScore = (
    (stats.tax_succeeded > gamesPlayed * 0.5 ? 1 : 0) +
    (stats.assassinations_succeeded > gamesPlayed * 0.3 ? 1 : 0) +
    (stats.bluffs_succeeded > gamesPlayed * 0.5 ? 1 : 0) +
    (stats.successful_challenges > gamesPlayed * 0.3 ? 1 : 0) +
    (totalBlocks > gamesPlayed * 0.5 ? 1 : 0)
  );
  if (balanceScore >= 4 && stats.games_played >= 10) {
    archetypes.push({
      name: 'The Strategist',
      icon: '♟️',
      description: 'Adapts tactics to any situation',
      score: balanceScore * 4
    });
  }
  
  // The Wildcard (unpredictable stats)
  const varianceScore = Math.abs(stats.coups_enacted - stats.assassinations_succeeded) +
                        Math.abs(stats.bluffs_succeeded - stats.claims_defended);
  if (varianceScore > gamesPlayed * 2 && stats.games_played >= 8) {
    archetypes.push({
      name: 'The Wildcard',
      icon: '🌪️',
      description: 'Unpredictable and impossible to read',
      score: (varianceScore / gamesPlayed) * 5
    });
  }
  
  // Conservative Archetype
  
  // The Pacifist (avoids violence)
  const violenceScore = stats.coups_enacted + stats.assassinations_succeeded;
  if (violenceScore < gamesPlayed * 0.5 && stats.games_played >= 5) {
    archetypes.push({
      name: 'The Pacifist',
      icon: '☮️',
      description: 'Wins through patience, not aggression',
      score: gamesPlayed / (violenceScore + 1) * 6
    });
  }
  
  // Sort by score and return top archetype
  archetypes.sort((a, b) => b.score - a.score);
  
  // Return top archetype or default
  return archetypes[0] || {
    name: 'The Novice',
    icon: '🌱',
    description: 'Still learning the ways of the coup',
    score: 0
  };
}

// Helper: Calculate achievements
function calculateAchievements(stats, userId) {
  const achievements = [];
  
  // === DUKE ACHIEVEMENTS (Tax) ===
  achievements.push({
    id: 'dukes_decree',
    name: "Duke's Decree",
    icon: '💎',
    description: 'Collected tax 25 times',
    unlocked: stats.tax_succeeded >= 25,
    progress: stats.tax_succeeded,
    target: 25
  });
  
  achievements.push({
    id: 'dukes_domain',
    name: "Duke's Domain",
    icon: '💎',
    description: 'Collected tax 100 times',
    unlocked: stats.tax_succeeded >= 100,
    progress: stats.tax_succeeded,
    target: 100
  });
  
  achievements.push({
    id: 'dukes_dominion',
    name: "Duke's Dominion",
    icon: '💎',
    description: 'Collected tax 250 times',
    unlocked: stats.tax_succeeded >= 250,
    progress: stats.tax_succeeded,
    target: 250
  });
  
  achievements.push({
    id: 'dukes_domination',
    name: "Duke's Domination",
    icon: '💎',
    description: 'Collected tax 1000 times',
    unlocked: stats.tax_succeeded >= 1000,
    progress: stats.tax_succeeded,
    target: 1000
  });
  
  // === ASSASSIN ACHIEVEMENTS ===
  achievements.push({
    id: 'dishonored',
    name: 'Dishonored',
    icon: '⚔️',
    description: 'Successfully assassinated 25 players',
    unlocked: stats.assassinations_succeeded >= 25,
    progress: stats.assassinations_succeeded,
    target: 25
  });
  
  achievements.push({
    id: 'hitman',
    name: 'Hitman',
    icon: '⚔️',
    description: 'Successfully assassinated 100 players',
    unlocked: stats.assassinations_succeeded >= 100,
    progress: stats.assassinations_succeeded,
    target: 100
  });
  
  achievements.push({
    id: 'mark_of_the_ninja',
    name: 'Mark of the Ninja',
    icon: '⚔️',
    description: 'Successfully assassinated 250 players',
    unlocked: stats.assassinations_succeeded >= 250,
    progress: stats.assassinations_succeeded,
    target: 250
  });
  
  achievements.push({
    id: 'assassins_creed',
    name: "Assassin's Creed",
    icon: '⚔️',
    description: 'Successfully assassinated 1000 players',
    unlocked: stats.assassinations_succeeded >= 1000,
    progress: stats.assassinations_succeeded,
    target: 1000
  });
  
  // === CAPTAIN ACHIEVEMENTS (Coins Stolen) ===
  achievements.push({
    id: 'stickup_artist',
    name: 'Stickup Artist',
    icon: '💰',
    description: 'Stolen 50 coins',
    unlocked: stats.coins_stolen >= 50,
    progress: stats.coins_stolen,
    target: 50
  });
  
  achievements.push({
    id: 'bank_raider',
    name: 'Bank Raider',
    icon: '💰',
    description: 'Stolen 200 coins',
    unlocked: stats.coins_stolen >= 200,
    progress: stats.coins_stolen,
    target: 200
  });
  
  achievements.push({
    id: 'crime_lord',
    name: 'Crime Lord',
    icon: '💰',
    description: 'Stolen 500 coins',
    unlocked: stats.coins_stolen >= 500,
    progress: stats.coins_stolen,
    target: 500
  });
  
  achievements.push({
    id: 'robber_baron',
    name: 'Robber Baron',
    icon: '💰',
    description: 'Stolen 2000 coins',
    unlocked: stats.coins_stolen >= 2000,
    progress: stats.coins_stolen,
    target: 2000
  });
  
  // === AMBASSADOR/INQUISITOR ACHIEVEMENTS (Exchanges) ===
  achievements.push({
    id: 'backroom_dealer',
    name: 'Backroom Dealer',
    icon: '🔄',
    description: 'Successfully exchanged 25 times',
    unlocked: stats.influence_exchanged >= 25,
    progress: stats.influence_exchanged,
    target: 25
  });
  
  achievements.push({
    id: 'court_negotiator',
    name: 'Court Negotiator',
    icon: '🔄',
    description: 'Successfully exchanged 100 times',
    unlocked: stats.influence_exchanged >= 100,
    progress: stats.influence_exchanged,
    target: 100
  });
  
  achievements.push({
    id: 'power_broker',
    name: 'Power Broker',
    icon: '🔄',
    description: 'Successfully exchanged 250 times',
    unlocked: stats.influence_exchanged >= 250,
    progress: stats.influence_exchanged,
    target: 250
  });
  
  achievements.push({
    id: 'architect_of_influence',
    name: 'Architect of Influence',
    icon: '🔄',
    description: 'Successfully exchanged 1000 times',
    unlocked: stats.influence_exchanged >= 1000,
    progress: stats.influence_exchanged,
    target: 1000
  });
  
  // === INQUISITOR ACHIEVEMENTS (Examinations) ===
  achievements.push({
    id: 'confession_extracted',
    name: 'Confession Extracted',
    icon: '🔍',
    description: 'Successfully investigated 25 cards',
    unlocked: stats.influence_examined >= 25,
    progress: stats.influence_examined,
    target: 25
  });
  
  achievements.push({
    id: 'doctrine_enforced',
    name: 'Doctrine Enforced',
    icon: '🔍',
    description: 'Successfully investigated 100 cards',
    unlocked: stats.influence_examined >= 100,
    progress: stats.influence_examined,
    target: 100
  });
  
  achievements.push({
    id: 'eyes_of_the_state',
    name: 'Eyes of the State',
    icon: '🔍',
    description: 'Successfully investigated 250 cards',
    unlocked: stats.influence_examined >= 250,
    progress: stats.influence_examined,
    target: 250
  });
  
  achievements.push({
    id: 'by_divine_scrutiny',
    name: 'By Divine Scrutiny',
    icon: '🔍',
    description: 'Successfully investigated 1000 cards',
    unlocked: stats.influence_examined >= 1000,
    progress: stats.influence_examined,
    target: 1000
  });
  
  // === CONTESSA ACHIEVEMENTS (Assassination Blocks) ===
  achievements.push({
    id: 'death_deferred',
    name: 'Death Deferred',
    icon: '🛡️',
    description: 'Successfully blocked 25 assassination attempts',
    unlocked: stats.contessa_succeeded >= 25,
    progress: stats.contessa_succeeded,
    target: 25
  });
  
  achievements.push({
    id: 'a_ladys_reprieve',
    name: "A Lady's Reprieve",
    icon: '🛡️',
    description: 'Successfully blocked 100 assassination attempts',
    unlocked: stats.contessa_succeeded >= 100,
    progress: stats.contessa_succeeded,
    target: 100
  });
  
  achievements.push({
    id: 'royal_immunity',
    name: 'Royal Immunity',
    icon: '🛡️',
    description: 'Successfully blocked 250 assassination attempts',
    unlocked: stats.contessa_succeeded >= 250,
    progress: stats.contessa_succeeded,
    target: 250
  });
  
  achievements.push({
    id: 'untouched_nobility',
    name: 'Untouched Nobility',
    icon: '🛡️',
    description: 'Successfully blocked 1000 assassination attempts',
    unlocked: stats.contessa_succeeded >= 1000,
    progress: stats.contessa_succeeded,
    target: 1000
  });
  
  // === INCOME ACHIEVEMENTS ===
  achievements.push({
    id: 'dont_spend_it_all_in_one_place',
    name: "Don't Spend It All In One Place",
    icon: '🪙',
    description: 'Collected income 25 times',
    unlocked: stats.income_taken >= 25,
    progress: stats.income_taken,
    target: 25
  });
  
  achievements.push({
    id: 'hard_earned_wages',
    name: 'Hard Earned Wages',
    icon: '🪙',
    description: 'Collected income 100 times',
    unlocked: stats.income_taken >= 100,
    progress: stats.income_taken,
    target: 100
  });
  
  achievements.push({
    id: 'working_overtime',
    name: 'Working Overtime',
    icon: '🪙',
    description: 'Collected income 250 times',
    unlocked: stats.income_taken >= 250,
    progress: stats.income_taken,
    target: 250
  });
  
  achievements.push({
    id: 'working_9_to_5',
    name: 'Working 9 to 5',
    icon: '🪙',
    description: 'Collected income 500 times',
    unlocked: stats.income_taken >= 500,
    progress: stats.income_taken,
    target: 500
  });
  
  achievements.push({
    id: 'honest_living',
    name: 'Honest Living',
    icon: '🪙',
    description: 'Collected income 1000 times',
    unlocked: stats.income_taken >= 1000,
    progress: stats.income_taken,
    target: 1000
  });
  
  // === COUP ACHIEVEMENTS ===
  achievements.push({
    id: 'by_the_books',
    name: 'By the Books',
    icon: '👊',
    description: 'Performed a coup 25 times',
    unlocked: stats.coups_enacted >= 25,
    progress: stats.coups_enacted,
    target: 25
  });
  
  achievements.push({
    id: 'hostile_takeover',
    name: 'Hostile Takeover',
    icon: '👊',
    description: 'Performed a coup 100 times',
    unlocked: stats.coups_enacted >= 100,
    progress: stats.coups_enacted,
    target: 100
  });
  
  achievements.push({
    id: 'storming_the_bastille',
    name: 'Storming the Bastille',
    icon: '👊',
    description: 'Performed a coup 250 times',
    unlocked: stats.coups_enacted >= 250,
    progress: stats.coups_enacted,
    target: 250
  });
  
  achievements.push({
    id: 'coup_detat',
    name: "Coup d'État",
    icon: '👊',
    description: 'Performed a coup 500 times',
    unlocked: stats.coups_enacted >= 500,
    progress: stats.coups_enacted,
    target: 500
  });
  
  achievements.push({
    id: 'coup_de_grace',
    name: 'Coup de Grâce',
    icon: '👊',
    description: 'Performed a coup 1000 times',
    unlocked: stats.coups_enacted >= 1000,
    progress: stats.coups_enacted,
    target: 1000
  });
  
  // === OTHER EXISTING ACHIEVEMENTS ===
  
  // === BLUFFING ACHIEVEMENTS ===
  achievements.push({
    id: 'spinning_the_yarn',
    name: 'Spinning the Yarn',
    icon: '🃏',
    description: 'Successfully bluffed 25 times',
    unlocked: stats.bluffs_succeeded >= 25,
    progress: stats.bluffs_succeeded,
    target: 25
  });
  
  achievements.push({
    id: 'master_bluffer',
    name: 'Master Bluffer',
    icon: '🃏',
    description: 'Successfully bluffed 100 times',
    unlocked: stats.bluffs_succeeded >= 100,
    progress: stats.bluffs_succeeded,
    target: 100
  });
  
  achievements.push({
    id: 'dastardly_deceiver',
    name: 'Dastardly Deceiver',
    icon: '🃏',
    description: 'Successfully bluffed 250 times',
    unlocked: stats.bluffs_succeeded >= 250,
    progress: stats.bluffs_succeeded,
    target: 250
  });
  
  achievements.push({
    id: 'flagrant_falsifier',
    name: 'Flagrant Falsifier',
    icon: '🃏',
    description: 'Successfully bluffed 1000 times',
    unlocked: stats.bluffs_succeeded >= 1000,
    progress: stats.bluffs_succeeded,
    target: 1000
  });
  
  // === WINS ACHIEVEMENTS ===
  achievements.push({
    id: 'the_peoples_champion',
    name: "The People's Champion",
    icon: '👑',
    description: 'Win 10 games',
    unlocked: stats.games_won >= 10,
    progress: stats.games_won,
    target: 10
  });
  
  achievements.push({
    id: 'knight_of_the_realm',
    name: 'Knight of the Realm',
    icon: '👑',
    description: 'Win 25 games',
    unlocked: stats.games_won >= 25,
    progress: stats.games_won,
    target: 25
  });
  
  achievements.push({
    id: 'dont_discount_this_viscount',
    name: "Don't Discount this Viscount",
    icon: '👑',
    description: 'Win 50 games',
    unlocked: stats.games_won >= 50,
    progress: stats.games_won,
    target: 50
  });
  
  achievements.push({
    id: 'my_name_is_earl',
    name: 'My Name is Earl',
    icon: '👑',
    description: 'Win 100 games',
    unlocked: stats.games_won >= 100,
    progress: stats.games_won,
    target: 100
  });
  
  achievements.push({
    id: 'mckee_de_lafayette',
    name: 'McKee de Lafayette',
    icon: '👑',
    description: 'Win 250 games',
    unlocked: stats.games_won >= 250,
    progress: stats.games_won,
    target: 250
  });
  
  achievements.push({
    id: 'prince_of_the_universe',
    name: 'Prince of the Universe',
    icon: '👑',
    description: 'Win 500 games',
    unlocked: stats.games_won >= 500,
    progress: stats.games_won,
    target: 500
  });
  
  achievements.push({
    id: 'god_save_the_queen',
    name: 'God Save the Queen',
    icon: '👑',
    description: 'Win 1000 games',
    unlocked: stats.games_won >= 1000,
    progress: stats.games_won,
    target: 1000
  });
  
  achievements.push({
    id: 'emperor_of_mankind',
    name: 'Emperor of Mankind',
    icon: '👑',
    description: 'Win 2500 games',
    unlocked: stats.games_won >= 2500,
    progress: stats.games_won,
    target: 2500
  });
  
  achievements.push({
    id: 'we_said_it_couldnt_be_done',
    name: "We Said It Couldn't Be Done",
    icon: '👑',
    description: 'Win 5000 games',
    unlocked: stats.games_won >= 5000,
    progress: stats.games_won,
    target: 5000
  });
  
  // === COINS EARNED ACHIEVEMENTS ===
  achievements.push({
    id: 'scrapin_by',
    name: "Scrapin' By",
    icon: '💵',
    description: 'Earned 25 coins',
    unlocked: stats.coins_earned >= 25,
    progress: stats.coins_earned,
    target: 25
  });
  
  achievements.push({
    id: 'buying_for_1_selling_for_2',
    name: 'Buying for 1, Selling for 2',
    icon: '💵',
    description: 'Earned 50 coins',
    unlocked: stats.coins_earned >= 50,
    progress: stats.coins_earned,
    target: 50
  });
  
  achievements.push({
    id: 'i_got_99_problems',
    name: 'I Got 99 Problems',
    icon: '💵',
    description: 'Earned 99 coins',
    unlocked: stats.coins_earned >= 99,
    progress: stats.coins_earned,
    target: 99
  });
  
  achievements.push({
    id: 'franklins',
    name: "Franklin's",
    icon: '💵',
    description: 'Earned 100 coins',
    unlocked: stats.coins_earned >= 100,
    progress: stats.coins_earned,
    target: 100
  });
  
  achievements.push({
    id: 'fat_stacks',
    name: 'Fat Stacks',
    icon: '💵',
    description: 'Earned 250 coins',
    unlocked: stats.coins_earned >= 250,
    progress: stats.coins_earned,
    target: 250
  });
  
  achievements.push({
    id: 'im_rich_bitch',
    name: "I'm Rich, Bitch!",
    icon: '💵',
    description: 'Earned 500 coins',
    unlocked: stats.coins_earned >= 500,
    progress: stats.coins_earned,
    target: 500
  });
  
  achievements.push({
    id: 'unstoppable_treasurer',
    name: 'Unstoppable Treasurer',
    icon: '💵',
    description: 'Earned 1000 coins',
    unlocked: stats.coins_earned >= 1000,
    progress: stats.coins_earned,
    target: 1000
  });
  
  achievements.push({
    id: 'economic_powerhouse',
    name: 'Economic Powerhouse',
    icon: '💵',
    description: 'Earned 2500 coins',
    unlocked: stats.coins_earned >= 2500,
    progress: stats.coins_earned,
    target: 2500
  });
  
  // === ELO ACHIEVEMENTS ===
  achievements.push({
    id: 'rising_star',
    name: 'Rising Star',
    icon: '⭐',
    description: 'Reached 1250 Elo',
    unlocked: stats.elo_rating >= 1250,
    progress: stats.elo_rating,
    target: 1250
  });
  
  achievements.push({
    id: 'lucky_you',
    name: 'Lucky You',
    icon: '⭐',
    description: 'Reached 1313 Elo',
    unlocked: stats.elo_rating >= 1313,
    progress: stats.elo_rating,
    target: 1313
  });
  
  achievements.push({
    id: 'l33t_haxx0rz',
    name: 'L33t Haxx0rz',
    icon: '⭐',
    description: 'Reached 1337 Elo',
    unlocked: stats.elo_rating >= 1337,
    progress: stats.elo_rating,
    target: 1337
  });
  
  achievements.push({
    id: 'discovered_the_americas',
    name: 'Discovered the Americas',
    icon: '⭐',
    description: 'Reached 1492 Elo',
    unlocked: stats.elo_rating >= 1492,
    progress: stats.elo_rating,
    target: 1492
  });
  
  achievements.push({
    id: 'in_full_bloom',
    name: 'In Full Bloom',
    icon: '⭐',
    description: 'Reached 1500 Elo',
    unlocked: stats.elo_rating >= 1500,
    progress: stats.elo_rating,
    target: 1500
  });
  
  achievements.push({
    id: 'high_society',
    name: 'High Society',
    icon: '⭐',
    description: 'Reached 1750 Elo',
    unlocked: stats.elo_rating >= 1750,
    progress: stats.elo_rating,
    target: 1750
  });
  
  achievements.push({
    id: 'top_of_the_game',
    name: 'Top of the Game',
    icon: '⭐',
    description: 'Reached 2000 Elo',
    unlocked: stats.elo_rating >= 2000,
    progress: stats.elo_rating,
    target: 2000
  });
  
  achievements.push({
    id: 'grandmaster',
    name: 'Grandmaster',
    icon: '⭐',
    description: 'Reached 2500 Elo',
    unlocked: stats.elo_rating >= 2500,
    progress: stats.elo_rating,
    target: 2500
  });
  
  // === SPECIAL ACHIEVEMENTS ===
  
  // Sharpshooter
  const totalChallenges = stats.successful_challenges + stats.failed_challenges;
  const challengeAccuracy = totalChallenges > 0 
    ? stats.successful_challenges / totalChallenges
    : 0;
  const sharpshooterUnlocked = challengeAccuracy >= 0.75 && stats.successful_challenges >= 20;
  achievements.push({
    id: 'sharpshooter',
    name: 'Sharpshooter',
    icon: '🎯',
    description: '75%+ challenge accuracy (20+ challenges)',
    unlocked: sharpshooterUnlocked,
    progress: stats.successful_challenges,
    target: 20,
    accuracy: Math.round(challengeAccuracy * 100)
  });
  
  // The Untouchable
  const avgInfluencesLost = stats.games_played > 0 ? stats.influences_lost / stats.games_played : 0;
  const untouchableUnlocked = stats.games_won >= 5 && avgInfluencesLost < 1.5;
  achievements.push({
    id: 'untouchable',
    name: 'The Untouchable',
    icon: '✨',
    description: 'Win 5+ games while losing <1.5 influences per game',
    unlocked: untouchableUnlocked,
    progress: stats.games_won,
    target: 5,
    avgInfluences: avgInfluencesLost.toFixed(2)
  });
  
  // NEW CHALLENGE ACHIEVEMENTS
  // Query unlocked challenge achievements from achievement_unlocks table
  const unlockedAchievements = new Set();
  try {
    const achievementRecords = db.prepare('SELECT achievement_id FROM achievement_unlocks WHERE user_id = ?').all(userId);
    achievementRecords.forEach(record => unlockedAchievements.add(record.achievement_id));
  } catch (error) {
    console.error('Error querying user achievements:', error);
  }
  
  // Bougie - Spend 25+ coins in a single game
  achievements.push({
    id: 'bougie',
    name: 'Bougie',
    icon: '💎',
    description: 'Spend 25+ coins in a single game',
    unlocked: unlockedAchievements.has('bougie'),
    progress: unlockedAchievements.has('bougie') ? 25 : 0,
    target: 25
  });
  
  // License to Kill - Assassinate every opponent in 4+ player game and win
  achievements.push({
    id: 'license_to_kill',
    name: 'License to Kill',
    icon: '🔪',
    description: 'In a 4+ player game, successfully assassinate every opponent and win',
    unlocked: unlockedAchievements.has('license_to_kill'),
    progress: unlockedAchievements.has('license_to_kill') ? 1 : 0,
    target: 1
  });
  
  // False Face - Win without ever claiming either of your starting cards
  achievements.push({
    id: 'false_face',
    name: 'False Face',
    icon: '🎭',
    description: 'Win without ever claiming either of your real cards',
    unlocked: unlockedAchievements.has('false_face'),
    progress: unlockedAchievements.has('false_face') ? 1 : 0,
    target: 1
  });
  
  // Shrouded in Mystery - Win without ever claiming ANY card
  achievements.push({
    id: 'shrouded_in_mystery',
    name: 'Shrouded in Mystery',
    icon: '🌫️',
    description: 'Win without ever claiming any card (Income/Foreign Aid/Coup only)',
    unlocked: unlockedAchievements.has('shrouded_in_mystery'),
    progress: unlockedAchievements.has('shrouded_in_mystery') ? 1 : 0,
    target: 1
  });
  
  // Polyglot - Win while claiming each card at least once
  achievements.push({
    id: 'polyglot',
    name: 'Polyglot',
    icon: '🗣️',
    description: 'Win while claiming each card at least once',
    unlocked: unlockedAchievements.has('polyglot'),
    progress: unlockedAchievements.has('polyglot') ? 1 : 0,
    target: 1
  });
  
  // Xenophobic - Block 4+ Foreign Aid and win
  achievements.push({
    id: 'xenophobic',
    name: 'Xenophobic',
    icon: '🚫',
    description: 'Block 4+ Foreign Aid requests in a single game and win',
    unlocked: unlockedAchievements.has('xenophobic'),
    progress: unlockedAchievements.has('xenophobic') ? 4 : 0,
    target: 4
  });
  
  // Beholder - Examine every opponent in 4+ player game and win
  achievements.push({
    id: 'beholder',
    name: 'Beholder',
    icon: '👁️',
    description: 'In a 4+ player game, successfully investigate every opponent and win',
    unlocked: unlockedAchievements.has('beholder'),
    progress: unlockedAchievements.has('beholder') ? 1 : 0,
    target: 1
  });
  
  // Jesse James - Steal from every opponent in 4+ player game and win
  achievements.push({
    id: 'jesse_james',
    name: 'Jesse James',
    icon: '🤠',
    description: 'In a 4+ player game, steal successfully from every player and win',
    unlocked: unlockedAchievements.has('jesse_james'),
    progress: unlockedAchievements.has('jesse_james') ? 1 : 0,
    target: 1
  });
  
  // Many-Faced God - Exchange 4+ times and win in 4+ player game
  achievements.push({
    id: 'many_faced_god',
    name: 'Many-Faced God',
    icon: '🎪',
    description: 'In a 4+ player game, exchange successfully 4+ times and win',
    unlocked: unlockedAchievements.has('many_faced_god'),
    progress: unlockedAchievements.has('many_faced_god') ? 4 : 0,
    target: 4
  });
  
  // Undying - Block 3+ assassination attempts and win in 4+ player game
  achievements.push({
    id: 'undying',
    name: 'Undying',
    icon: '🛡️',
    description: 'In a 4+ player game, block assassination 3+ times and win',
    unlocked: unlockedAchievements.has('undying'),
    progress: unlockedAchievements.has('undying') ? 3 : 0,
    target: 3
  });
  
  return achievements;
}

// GET /api/profile/:identifier - Get user profile
app.get('/api/profile/:identifier', (req, res) => {
  const { identifier } = req.params;
  
  try {
    const user = findUserByIdentifier(identifier);
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }
    
    // Get stats
    const stats = db.prepare('SELECT * FROM user_stats WHERE user_id = ?').get(user.id);
    
    if (!stats) {
      return res.status(404).json({ error: 'User stats not found' });
    }
    
    // Calculate derived metrics
    const winRate = stats.games_played > 0 ? (stats.games_won / stats.games_played * 100).toFixed(1) : 0;
    const kdRatio = stats.influences_lost > 0 ? (stats.players_eliminated / stats.influences_lost).toFixed(2) : stats.players_eliminated;
    const challengeAccuracy = (stats.successful_challenges + stats.failed_challenges) > 0
      ? (stats.successful_challenges / (stats.successful_challenges + stats.failed_challenges) * 100).toFixed(1)
      : 0;
    const bluffSuccessRate = (stats.bluffs_succeeded + stats.bluffs_caught) > 0
      ? (stats.bluffs_succeeded / (stats.bluffs_succeeded + stats.bluffs_caught) * 100).toFixed(1)
      : 0;
    
    // Get rank
    // (Only players who are listed on the leaderboards count - see LEADERBOARD_VISIBLE_SQL)
    const rankData = db.prepare(`
      SELECT COUNT(*) + 1 as rank 
      FROM user_stats 
      WHERE user_id IN ${LEADERBOARD_VISIBLE_IDS_SQL} AND elo_rating > ? AND games_played >= 5
    `).get(stats.elo_rating);
    
    // Get total ranked players
    const totalPlayers = db.prepare(`SELECT COUNT(*) as count FROM user_stats WHERE user_id IN ${LEADERBOARD_VISIBLE_IDS_SQL} AND games_played >= 5`).get();
    
    // Calculate playstyle
    const playstyle = calculatePlaystyle(stats);
    
    // Calculate achievements
    const achievements = calculateAchievements(stats, user.id);
    
    // Get existing unlock dates and record new ones
    try {
      const existingUnlocks = db.prepare(
        'SELECT achievement_id, unlocked_at FROM achievement_unlocks WHERE user_id = ?'
      ).all(user.id);
      const unlockDates = {};
      existingUnlocks.forEach(row => { unlockDates[row.achievement_id] = row.unlocked_at; });
      
      const insertUnlock = db.prepare(
        'INSERT OR IGNORE INTO achievement_unlocks (user_id, achievement_id) VALUES (?, ?)'
      );
      let anyNew = false;
      achievements.forEach(achievement => {
        if (achievement.unlocked) {
          if (!unlockDates[achievement.id]) {
            insertUnlock.run(user.id, achievement.id);
            unlockDates[achievement.id] = new Date().toISOString();
            anyNew = true;
          }
          achievement.unlockedAt = unlockDates[achievement.id];
        }
      });
      if (anyNew) db.saveDatabase();
    } catch (e) {
      console.error('Achievement unlock tracking error (table may need migration):', e.message);
    }
    
    // What is this viewer allowed to see?
    const isOwner = getViewerId(req) === user.id;
    const privacy = getPrivacySettings(user);

    const fullStats = {
      ...stats,
      win_rate: parseFloat(winRate),
      kd_ratio: parseFloat(kdRatio),
      challenge_accuracy: parseFloat(challengeAccuracy),
      bluff_success_rate: parseFloat(bluffSuccessRate)
    };
    const WIN_RATE_FIELDS = ['games_won', 'players_eliminated', 'influences_lost', 'win_rate', 'kd_ratio'];
    let visibleStats;
    if (isOwner) {
      visibleStats = fullStats;
    } else {
      visibleStats = { games_played: stats.games_played, elo_rating: stats.elo_rating };
      if (privacy.showWinRate) {
        WIN_RATE_FIELDS.forEach(field => { visibleStats[field] = fullStats[field]; });
      }
      if (privacy.showIndividualStats) {
        Object.keys(fullStats).forEach(field => {
          if (field === 'user_id' || WIN_RATE_FIELDS.includes(field)) return; // win/loss data follows its own switch
          visibleStats[field] = fullStats[field];
        });
      }
    }
    
    res.json({
      isOwner,
      user: {
        id: user.id,
        username: user.username,
        createdAt: user.created_at,
        bio: user.bio || '',
        avatar: user.avatar || '👤'
      },
      stats: visibleStats,
      // A player who opted out of the leaderboards doesn't get a published rank either
      rank: !privacy.showOnLeaderboards ? {
        current: null,
        total: totalPlayers.count,
        percentile: null
      } : {
        current: rankData.rank,
        total: totalPlayers.count,
        percentile: totalPlayers.count > 0 ? ((1 - (rankData.rank / totalPlayers.count)) * 100).toFixed(1) : 0
      },
      playstyle,
      achievements: (isOwner || privacy.showAchievements) ? achievements : [],
      privacy
    });
    
  } catch (error) {
    console.error('Error fetching profile:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /api/profile/:identifier/matches - Get match history
app.get('/api/profile/:identifier/matches', (req, res) => {
  const { identifier } = req.params;
  const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 50);
  
  try {
    const user = findUserByIdentifier(identifier);
    
    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    // Match history is private unless its owner switched it on (or it's their own)
    const isOwner = getViewerId(req) === user.id;
    if (!isOwner && !getPrivacySettings(user).showMatchHistory) {
      return res.json({ matches: [], private: true });
    }
    
    // Get match history. The comma matters: without it, user 1 also matched
    // games belonging to users 10-19 ("userId":1 is a prefix of "userId":10).
    const rows = db.prepare(`
      SELECT * FROM game_history 
      WHERE player_data LIKE ? 
      ORDER BY ended_at DESC 
      LIMIT ?
    `).all(`%"userId":${user.id},%`, limit);
    
    // Parse and format matches
    const formattedMatches = rows.map(match => {
      const playerData = JSON.parse(match.player_data);
      const myData = playerData.find(p => p.userId === user.id);
      if (!myData) return null; // belt and braces: never show a game this user wasn't in
      
      // Determine placement
      const sortedPlayers = playerData.sort((a, b) => {
        if (a.influencesRemaining !== b.influencesRemaining) {
          return b.influencesRemaining - a.influencesRemaining;
        }
        return b.finalCoins - a.finalCoins;
      });
      const placement = sortedPlayers.findIndex(p => p.userId === user.id) + 1;
      
      return {
        gameId: match.id,
        roomCode: match.room_code,
        endedAt: match.ended_at,
        placement,
        totalPlayers: playerData.length,
        // (the column is winner_user_id - this used to read a column that doesn't exist, so nobody was ever the winner)
        isWinner: match.winner_user_id === user.id,
        finalCoins: myData?.finalCoins || 0,
        influencesRemaining: myData?.influencesRemaining || 0,
        eloChange: myData?.eloChange || null,
        players: playerData.map(p => ({
          username: p.username || p.name,
          isMe: p.userId === user.id,
          isWinner: p.userId != null && p.userId === match.winner_user_id,
          finalCoins: p.finalCoins,
          influencesRemaining: p.influencesRemaining
        })),
        stats: myData?.gameStats || {}
      };
    }).filter(Boolean);
    
    res.json({ matches: formattedMatches });
    
  } catch (error) {
    console.error('Error fetching match history:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /api/leaderboards/:type - Get leaderboard
app.get('/api/leaderboards/:type', (req, res) => {
  const { type } = req.params;
  const limit = parseInt(req.query.limit) || 100;
  const minGames = parseInt(req.query.minGames) || 5;
  const timeFilter = req.query.time || 'all'; // all, month, week
  
  try {
    let query;
    let orderBy;
    
    switch (type) {
      case 'elo':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.elo_rating DESC, s.games_won DESC
          LIMIT ?
        `;
        break;
        
      case 'winrate':
        query = `
          SELECT u.id, u.username, s.*,
                 (CAST(s.games_won AS FLOAT) / s.games_played * 100) as win_rate
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY win_rate DESC, s.games_won DESC
          LIMIT ?
        `;
        break;
        
      case 'kd':
        query = `
          SELECT u.id, u.username, s.*,
                 (CAST(s.players_eliminated AS FLOAT) / NULLIF(s.influences_lost, 0)) as kd_ratio
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ? AND s.influences_lost > 0
          ORDER BY kd_ratio DESC, s.players_eliminated DESC
          LIMIT ?
        `;
        break;
        
      case 'wins':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.games_won DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'games':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          ORDER BY s.games_played DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'bluffer':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.bluffs_succeeded DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'tax':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.tax_succeeded DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'assassin':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.assassinations_succeeded DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'finisher':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.players_eliminated DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'economist':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.coins_earned DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'thief':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.steals_succeeded DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'defender':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.contessa_succeeded DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'seer':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.influence_examined DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      case 'doppelganger':
        query = `
          SELECT u.id, u.username, s.* 
          FROM user_stats s
          JOIN users u ON s.user_id = u.id AND ${LEADERBOARD_VISIBLE_SQL}
          WHERE s.games_played >= ?
          ORDER BY s.influence_exchanged DESC, s.elo_rating DESC
          LIMIT ?
        `;
        break;
        
      default:
        return res.status(400).json({ error: 'Invalid leaderboard type' });
    }
    
    const results = type === 'games'
      ? db.prepare(query).all(limit)
      : db.prepare(query).all(minGames, limit);
    
    // Calculate derived metrics for each player
    const leaderboard = results.map((player, index) => {
      const winRate = player.games_played > 0 ? (player.games_won / player.games_played * 100).toFixed(1) : 0;
      const kdRatio = player.influences_lost > 0 ? (player.players_eliminated / player.influences_lost).toFixed(2) : player.players_eliminated;
      
      return {
        rank: index + 1,
        userId: player.id,
        username: player.username,
        primaryStat: type === 'elo' ? player.elo_rating :
                     type === 'winrate' ? parseFloat(winRate) :
                     type === 'kd' ? parseFloat(kdRatio) :
                     type === 'wins' ? player.games_won :
                     type === 'games' ? player.games_played :
                     type === 'bluffer' ? player.bluffs_succeeded :
                     type === 'tax' ? player.tax_succeeded :
                     type === 'assassin' ? player.assassinations_succeeded :
                     type === 'finisher' ? player.players_eliminated :
                     type === 'economist' ? player.coins_earned :
                     type === 'thief' ? player.steals_succeeded :
                     type === 'defender' ? player.contessa_succeeded :
                     type === 'seer' ? player.influence_examined :
                     type === 'doppelganger' ? player.influence_exchanged : 0,
        secondaryStats: {
          gamesPlayed: player.games_played,
          gamesWon: player.games_won,
          winRate: parseFloat(winRate),
          elo: player.elo_rating
        }
      };
    });
    
    res.json({ 
      type,
      leaderboard,
      minGames,
      timeFilter
    });
    
  } catch (error) {
    console.error('Error fetching leaderboard:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /api/leaderboards/me/:type - Get my rank in leaderboard
app.get('/api/leaderboards/me/:type', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    return res.status(401).json({ error: 'Not authenticated' });
  }
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const { type } = req.params;
    const minGames = parseInt(req.query.minGames) || 5;
    
    // Get user's stats (JWT uses 'id' not 'userId')
    const userStats = db.prepare('SELECT * FROM user_stats WHERE user_id = ?').get(decoded.id);
    if (!userStats) {
      return res.status(404).json({ error: 'Stats not found' });
    }

    // Ranks are among the players who are actually listed. Someone who opted out
    // of the leaderboards has no rank to show.
    const meRow = db.prepare('SELECT privacy_settings FROM users WHERE id = ?').get(decoded.id);
    const hiddenFromBoards = meRow ? !getPrivacySettings(meRow).showOnLeaderboards : false;
    
    // Calculate rank based on type
    let rankQuery;
    let userValue;
    
    switch (type) {
      case 'elo':
        rankQuery = `
          SELECT COUNT(*) + 1 as rank 
          FROM user_stats 
          WHERE user_id IN ${LEADERBOARD_VISIBLE_IDS_SQL} AND elo_rating > ? AND games_played >= ?
        `;
        userValue = userStats.elo_rating;
        break;
        
      case 'winrate':
        const userWinRate = userStats.games_played > 0 ? (userStats.games_won / userStats.games_played) : 0;
        rankQuery = `
          SELECT COUNT(*) + 1 as rank 
          FROM user_stats 
          WHERE user_id IN ${LEADERBOARD_VISIBLE_IDS_SQL} AND (CAST(games_won AS FLOAT) / games_played) > ? AND games_played >= ?
        `;
        userValue = userWinRate;
        break;
        
      case 'kd':
        const userKD = userStats.influences_lost > 0 ? (userStats.players_eliminated / userStats.influences_lost) : userStats.players_eliminated;
        rankQuery = `
          SELECT COUNT(*) + 1 as rank 
          FROM user_stats 
          WHERE user_id IN ${LEADERBOARD_VISIBLE_IDS_SQL} AND (CAST(players_eliminated AS FLOAT) / NULLIF(influences_lost, 0)) > ? AND games_played >= ?
        `;
        userValue = userKD;
        break;
        
      case 'wins':
        rankQuery = `
          SELECT COUNT(*) + 1 as rank 
          FROM user_stats 
          WHERE user_id IN ${LEADERBOARD_VISIBLE_IDS_SQL} AND games_won > ? AND games_played >= ?
        `;
        userValue = userStats.games_won;
        break;
        
      case 'games':
        rankQuery = `
          SELECT COUNT(*) + 1 as rank 
          FROM user_stats 
          WHERE user_id IN ${LEADERBOARD_VISIBLE_IDS_SQL} AND games_played > ?
        `;
        userValue = userStats.games_played;
        break;
        
      default:
        return res.status(400).json({ error: 'Invalid leaderboard type' });
    }
    
    // Execute rank query with appropriate parameters
    const rankData = type === 'games' 
      ? db.prepare(rankQuery).get(userValue)
      : db.prepare(rankQuery).get(userValue, minGames);
    
    const totalPlayers = type === 'games'
      ? db.prepare(`SELECT COUNT(*) as count FROM user_stats WHERE user_id IN ${LEADERBOARD_VISIBLE_IDS_SQL}`).get()
      : db.prepare(`SELECT COUNT(*) as count FROM user_stats WHERE user_id IN ${LEADERBOARD_VISIBLE_IDS_SQL} AND games_played >= ?`).get(minGames);
    
    res.json({
      rank: hiddenFromBoards ? null : rankData.rank,
      hidden: hiddenFromBoards,
      totalPlayers: totalPlayers.count,
      value: userValue
    });
    
  } catch (error) {
    console.error('Error fetching my rank:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Last stop for errors from the routes above (e.g. a request body that is too big
// or not valid JSON): a short JSON answer, never a stack trace.
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err && err.type === 'entity.too.large') return res.status(413).json({ success: false, error: 'Request too large' });
  if (err && err.type === 'entity.parse.failed') return res.status(400).json({ success: false, error: 'Invalid request' });
  console.error('Unhandled request error:', err);
  res.status(500).json({ success: false, error: 'Internal server error' });
});

// Lobby system tracking
const lobbySockets = new Map(); // socketId -> { username, socketId, isAuthenticated, userId, inGame }
const lobbyChatHistory = []; // Store last 30 minutes of chat messages
const CHAT_HISTORY_DURATION = 30 * 60 * 1000; // 30 minutes in milliseconds

// Clean up old chat messages
function cleanOldChatMessages() {
  const now = Date.now();
  const cutoff = now - CHAT_HISTORY_DURATION;
  
  // Remove messages older than 30 minutes
  while (lobbyChatHistory.length > 0 && lobbyChatHistory[0].timestamp < cutoff) {
    lobbyChatHistory.shift();
  }
}

// Clean old messages every 5 minutes
setInterval(cleanOldChatMessages, 5 * 60 * 1000);

// Function to disconnect all sockets from a specific IP
function disconnectIP(ip) {
  if (!ip || ip === 'unknown') return;

  const errorPayload = { message: 'Your IP address has been banned.' };

  // Disconnect from lobby
  lobbySockets.forEach((userData, socketId) => {
    if (sameIp(userData.ip, ip)) {
      const socket = io.sockets.sockets.get(socketId);
      if (socket) {
        socket.emit('error', errorPayload);
        socket.disconnect(true);
      }
      lobbySockets.delete(socketId);
    }
  });

  // Disconnect from game rooms - forfeiting an active player the same way a
  // voluntary leave would (cards revealed, elimination recorded, turn
  // advanced), rather than silently vanishing from the game. `rooms` is a
  // Map, not a plain object - Object.values(rooms) always returns [] and
  // silently skipped this entire block, so an IP-banned player already
  // inside a game was never actually disconnected by this function before
  // (only the lobby-listing socket above was). Array.from(rooms.values())
  // is the correct way to iterate a Map's values, matching how it's done
  // elsewhere (e.g. broadcastRoomList). Each inner loop re-searches after
  // every removal (rather than a single filter pass) so more than one
  // connection sharing this IP in the same room - a household/NAT address,
  // for instance - all get caught, not just the first.
  Array.from(rooms.values()).forEach(room => {
    let changed = false;

    let playerIndex;
    while ((playerIndex = room.players.findIndex(p => sameIp(p.ip, ip) && !p.hasLeft)) !== -1) {
      const player = room.players[playerIndex];
      const socket = io.sockets.sockets.get(player.socketId);
      removePlayerFromRoom(room, playerIndex, `${getDisplayName(room, player)}'s IP address was banned and they forfeit!`);
      if (socket) {
        socket.emit('error', errorPayload);
        socket.disconnect(true);
      }
      changed = true;
    }

    let spectatorIndex;
    while ((spectatorIndex = room.spectators.findIndex(s => sameIp(s.ip, ip) && !s.hasLeft)) !== -1) {
      const spectator = room.spectators[spectatorIndex];
      const socket = io.sockets.sockets.get(spectator.socketId);
      removeSpectatorFromRoom(room, spectatorIndex);
      if (socket) {
        socket.emit('error', errorPayload);
        socket.disconnect(true);
      }
      changed = true;
    }

    if (changed && !cleanupRoomIfEmpty(room)) {
      emitToRoom(room.code, 'gameState');
    }
  });

  // Any other open connection from that address (one that hasn't joined the lobby
  // or a game yet) goes too - otherwise it could carry on creating rooms.
  for (const openSocket of io.sockets.sockets.values()) {
    if (sameIp(openSocket.data.ip, ip)) {
      openSocket.emit('error', errorPayload);
      openSocket.disconnect(true);
    }
  }

  broadcastOnlineUsers();
  broadcastRoomList();
}

// Same idea as disconnectIP(), but for an account-level ban/timeout rather
// than an IP ban - matches by userId instead. Without this, a user who was
// already connected when an admin banned/timed them out would keep playing
// uninterrupted until they happened to disconnect on their own; the
// connection-time check in io.on('connection') only stops *new* connections.
function disconnectUser(userId, message) {
  if (!userId) return;

  const errorPayload = { message };

  lobbySockets.forEach((userData, socketId) => {
    if (userData.userId === userId) {
      const socket = io.sockets.sockets.get(socketId);
      if (socket) {
        socket.emit('error', errorPayload);
        socket.disconnect(true);
      }
      lobbySockets.delete(socketId);
    }
  });

  Array.from(rooms.values()).forEach(room => {
    let changed = false;

    let playerIndex;
    while ((playerIndex = room.players.findIndex(p => p.userId === userId && !p.hasLeft)) !== -1) {
      const player = room.players[playerIndex];
      const socket = io.sockets.sockets.get(player.socketId);
      removePlayerFromRoom(room, playerIndex, `${getDisplayName(room, player)} was removed by an administrator and forfeits!`);
      if (socket) {
        socket.emit('error', errorPayload);
        socket.disconnect(true);
      }
      changed = true;
    }

    let spectatorIndex;
    while ((spectatorIndex = room.spectators.findIndex(s => s.userId === userId && !s.hasLeft)) !== -1) {
      const spectator = room.spectators[spectatorIndex];
      const socket = io.sockets.sockets.get(spectator.socketId);
      removeSpectatorFromRoom(room, spectatorIndex);
      if (socket) {
        socket.emit('error', errorPayload);
        socket.disconnect(true);
      }
      changed = true;
    }

    if (changed && !cleanupRoomIfEmpty(room)) {
      emitToRoom(room.code, 'gameState');
    }
  });

  // Same for any open connection of this account that hasn't joined anything yet
  for (const openSocket of io.sockets.sockets.values()) {
    if (openSocket.data.userId === userId) {
      openSocket.emit('error', errorPayload);
      openSocket.disconnect(true);
    }
  }

  broadcastOnlineUsers();
  broadcastRoomList();
}
const pendingLobbyRemovals = new Map(); // username -> timeout
const LOBBY_REMOVAL_DELAY = 3000; // 3 seconds grace period for page navigation

// The room list and the online-users list are sent to every lobby connection, and
// they get requested constantly (every join, leave, page load...). Requests that
// arrive within a moment of each other are merged into one send, so a burst of
// activity - or someone hammering "join lobby" - costs one broadcast, not hundreds.
const BROADCAST_DELAY_MS = 150;
let roomListBroadcastTimer = null;
let onlineUsersBroadcastTimer = null;
function broadcastRoomList() {
  if (roomListBroadcastTimer) return;
  roomListBroadcastTimer = setTimeout(() => { roomListBroadcastTimer = null; sendRoomListNow(); }, BROADCAST_DELAY_MS);
}
function broadcastOnlineUsers() {
  if (onlineUsersBroadcastTimer) return;
  onlineUsersBroadcastTimer = setTimeout(() => { onlineUsersBroadcastTimer = null; sendOnlineUsersNow(); }, BROADCAST_DELAY_MS);
}

function sendRoomListNow() {
  // Everything here is public except `isMine`, which is worked out separately
  // for each recipient below. (This used to broadcast every player's user ID
  // and every disconnected guest's reconnect credential to the whole lobby so
  // the client could work out "is this my game?" for itself.)
  const entries = Array.from(rooms.entries())
    .map(([code, room]) => {
      // Count only players who haven't left
      const activePlayers = room.players.filter(p => !p.hasLeft);
      const activeSpectators = room.spectators.filter(s => !s.hasLeft);
      
      return {
        room,
        hasActive: activePlayers.length > 0 || activeSpectators.length > 0,
        info: {
          code: code,
          name: room.name,
          state: room.state,
          playerCount: activePlayers.length,
          spectatorCount: activeSpectators.length,
          useInquisitor: room.useInquisitor,
          allowSpectators: room.allowSpectators,
          chatMode: room.chatMode,
          hasPassword: !!room.password,
          ranked: room.ranked,
          anonymousMode: room.anonymousMode,
          allowLargeGames: room.allowLargeGames,
          maxPlayers: room.allowLargeGames ? 10 : 6
        }
      };
    })
    .filter(entry => entry.hasActive); // Only show rooms with active players/spectators
  
  lobbySockets.forEach((userData, socketId) => {
    const roomList = entries.map(entry => ({ ...entry.info, isMine: ownsSeatInRoom(entry.room, userData) }));
    io.to(socketId).emit('roomListUpdate', { rooms: roomList });
  });
}

function sendOnlineUsersNow() {
  // Get all users
  const allUsers = Array.from(lobbySockets.values()).map(user => ({
    username: user.username,
    isAuthenticated: user.isAuthenticated || false,
    inGame: user.inGame || false,
    userId: user.userId
  }));
  
  // Deduplicate users
  const seenAuthUsers = new Set();
  const seenGuestUsers = new Set();
  const uniqueUsers = [];
  
  allUsers.forEach(user => {
    if (user.isAuthenticated && user.userId) {
      // For authenticated users, dedupe by userId
      if (!seenAuthUsers.has(user.userId)) {
        seenAuthUsers.add(user.userId);
        
        // Fetch user role, avatar, and elo from database
        let role = 'user';
        let avatar = '👤';
        let elo = null;
        try {
          const userRecord = db.prepare('SELECT role, avatar FROM users WHERE id = ?').get(user.userId);
          if (userRecord) {
            if (userRecord.role) role = userRecord.role;
            if (userRecord.avatar) avatar = userRecord.avatar;
          }
          
          // Fetch Elo rating from user_stats
          const statsRecord = db.prepare('SELECT elo_rating FROM user_stats WHERE user_id = ?').get(user.userId);
          if (statsRecord && statsRecord.elo_rating) {
            elo = statsRecord.elo_rating;
          }
        } catch (e) {
          // Ignore database errors
        }
        
        uniqueUsers.push({
          username: user.username,
          isAuthenticated: user.isAuthenticated,
          inGame: user.inGame,
          role: role,
          avatar: avatar,
          elo: elo
        });
      }
    } else {
      // For guests, dedupe by username
      const guestKey = `guest_${user.username}`;
      if (!seenGuestUsers.has(guestKey)) {
        seenGuestUsers.add(guestKey);
        uniqueUsers.push({
          username: user.username,
          isAuthenticated: user.isAuthenticated,
          inGame: user.inGame
        });
      }
    }
  });
  
  // Broadcast to all lobby users
  lobbySockets.forEach((userData, socketId) => {
    io.to(socketId).emit('onlineUsersUpdate', { users: uniqueUsers });
  });
}

// Socket.IO event handlers
io.on('connection', (socket) => {
  // Register every event through this instead of socket.on() - see safeSocketHandler().
  const onSafe = (eventName, handler) => socket.on(eventName, safeSocketHandler(eventName, handler));

  
  // Get client IP - same resolveClientIp() logic used for HTTP requests, so
  // a ban or rate limit means the same thing whether it was triggered via a
  // REST call or a socket event.
  const clientIP = resolveClientIp(socket.handshake.headers, socket.handshake.address);
  
  // Check if IP is banned
  if (isIPBanned(clientIP)) {
    socket.emit('error', { message: 'Access denied. Your IP address has been banned.' });
    socket.disconnect(true);
    return;
  }
  
  // Connection limits per IP. High on purpose (see LIMITS): a whole class or
  // household can share one address. This only stops a flood from one place.
  if (clientIP && clientIP !== 'unknown') {
    const tooManyOpen = (connectionsPerIp.get(clientIP) || 0) >= LIMITS.maxConnectionsPerIp;
    const tooFast = isSocketRateLimited(`ip:${clientIP}:connect`, LIMITS.connectionsPerMinutePerIp, 60000);
    if (tooManyOpen || tooFast) {
      socket.emit('error', { message: 'Too many connections from your network. Please try again in a moment.' });
      socket.disconnect(true);
      return;
    }
    connectionsPerIp.set(clientIP, (connectionsPerIp.get(clientIP) || 0) + 1);
    socket.once('disconnect', () => {
      const remaining = (connectionsPerIp.get(clientIP) || 1) - 1;
      if (remaining <= 0) connectionsPerIp.delete(clientIP); else connectionsPerIp.set(clientIP, remaining);
    });
  }

  // Remember where this connection comes from, so a ban can find it even if it
  // hasn't joined the lobby or a game yet.
  socket.data.ip = clientIP;

  // Store user info from auth token (if provided)
  let authenticatedUser = null;
  const token = socket.handshake.auth?.token;
  
  if (token) {
    const verification = auth.verifyToken(token);
    if (verification.success) {
      authenticatedUser = verification.user;

      // Ban/timeout status was previously only enforced via /api/verify,
      // which the client calls voluntarily - a banned user with a still-
      // valid token could simply skip that call (or ignore its result) and
      // keep connecting straight over the socket. Enforce it here too, at
      // the one place every socket connection actually has to pass through.
      const banStatus = checkBanStatus(authenticatedUser.id);
      if (banStatus.banned) {
        socket.emit('error', { message: 'Account permanently banned.', banned: true });
        socket.disconnect(true);
        return;
      }
      if (banStatus.timedOut) {
        socket.emit('error', {
          message: `Account timed out until ${new Date(banStatus.expiresAt).toLocaleString()}`,
          timedOut: true,
          expiresAt: banStatus.expiresAt
        });
        socket.disconnect(true);
        return;
      }
    }
  }

  socket.data.userId = authenticatedUser ? authenticatedUser.id : null;

  onSafe('createRoom', (data, callback) => {
    if (isSocketRateLimited(`${socket.id}:createRoom`, 5, 60000)
        || (authenticatedUser && isSocketRateLimited(`u:${authenticatedUser.id}:createRoom`, 5, 60000))
        || isSocketRateLimited(`ip:${clientIP}:createRoom`, LIMITS.roomsCreatedPerMinPerIp, 60000)) {
      callback({ success: false, error: 'You are creating rooms too quickly. Please wait a moment.' });
      return;
    }
    if (rooms.size >= LIMITS.maxRooms) {
      callback({ success: false, error: 'The server has too many games open right now. Please try again shortly.' });
      return;
    }

    // Password is optional, but if one is supplied it has to be a sensible
    // string - never silently fall back to a public room.
    let roomPassword = null;
    if (data.password !== undefined && data.password !== null && data.password !== '') {
      if (typeof data.password !== 'string' || data.password.length < 4 || data.password.length > 20) {
        callback({ success: false, error: 'Password must be 4-20 characters' });
        return;
      }
      roomPassword = data.password;
    }

    const roomCode = generateRoomCode();
    
    // Determine player name first (needed for default room name)
    const playerName = authenticatedUser ? authenticatedUser.username : sanitizeDisplayName(data.playerName, 40, 'Player');
    
    // Generate default room name if none provided
    const roomName = sanitizeDisplayName(data.gameName, 40, `${playerName}'s Room`);
    
    const room = createRoom(roomCode, { 
      name: roomName,
      useInquisitor: data.useInquisitor === true,
      allowSpectators: data.allowSpectators !== false,
      chatMode: CHAT_MODES.includes(data.chatMode) ? data.chatMode : 'separate',
      password: roomPassword,
      ranked: data.ranked !== false,
      anonymousMode: data.anonymousMode === true,
      allowLargeGames: data.allowLargeGames === true
    });
    
    // Fetch stats if authenticated
    let stats = null;
    if (authenticatedUser && authenticatedUser.stats) {
      stats = authenticatedUser.stats;
    }
    
    const player = {
      id: newPublicId(),
      reconnectToken: newReconnectToken(),
      socketId: socket.id,
      name: playerName,
      userId: authenticatedUser ? authenticatedUser.id : null,
      username: authenticatedUser ? authenticatedUser.username : null,
      isGuest: !authenticatedUser,
      avatar: authenticatedUser ? (authenticatedUser.avatar || '👤') : '👤',
      stats: stats,
      coins: 2,
      influences: [],
      alive: true,
      disconnected: false,
      ip: clientIP
    };

    room.players.push(player);
    rooms.set(roomCode, room);
    socket.join(roomCode);
    
    // Mark user as in game in lobby
    const lobbyUser = lobbySockets.get(socket.id);
    if (lobbyUser) {
      lobbyUser.inGame = true;
      broadcastOnlineUsers();
    }
    
    // Broadcast room list update
    broadcastRoomList();
    
    callback({ success: true, roomCode, reconnectToken: player.reconnectToken });
    emitToRoom(roomCode, 'gameState');
  });

  onSafe('previewRoom', (data, callback) => {
    const { roomCode } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    // A preview shows who is in the room, so it needs the password too (this
    // used to hand the player list of a password-protected room to anyone with
    // its code). Someone already inside doesn't have to retype it. Wrong guesses
    // share the same throttle as joining, so previewing can't be used to guess
    // passwords any faster than joining could.
    const alreadyInside = !!getPlayerBySocketId(room, socket.id) || !!getSpectatorBySocketId(room, socket.id);
    if (room.password && !alreadyInside) {
      const check = checkRoomPassword(room, roomCode, clientIP, data.password);
      if (!check.ok) {
        callback({ success: false, passwordRequired: !!check.passwordRequired, error: check.error });
        return;
      }
    }

    // Send room info without joining
    callback({ 
      success: true,
      roomData: {
        code: room.code,
        state: room.state,
        useInquisitor: room.useInquisitor,
        allowSpectators: room.allowSpectators,
        allowLargeGames: room.allowLargeGames,
        chatMode: room.chatMode,
        anonymousMode: room.anonymousMode,
        players: room.players.map(p => {
          // Anyone with the room code can preview it - including while an anonymous game is running.
          const hideIdentity = isAnonymousPlay(room);
          return {
            id: p.id,
            name: getDisplayName(room, p),
            username: hideIdentity ? null : (p.username || null),
            isGuest: hideIdentity ? false : p.isGuest === true,
            userId: hideIdentity ? null : (p.userId || null),
            avatar: hideIdentity ? ANONYMOUS_AVATAR : (p.avatar || '👤'),
            stats: hideIdentity ? null : publicPlayerStats(p),
            isMe: false
          };
        }),
        spectators: room.spectators.map(s => ({
          id: s.id,
          name: s.name,
          isMe: false
        }))
      }
    });
  });

  onSafe('playAgain', (data, callback) => {
    const { currentRoomCode } = data;
    
    const oldRoom = rooms.get(currentRoomCode);
    if (!oldRoom) {
      callback({ success: false, error: 'Original room not found' });
      return;
    }

    // Only someone who was in that game, and only once it is over. This used to
    // work for any connection that knew the old room code, at any time - handing
    // the rematch room's code to outsiders and even pulling players out of a game
    // that was still being played.
    const requester = getPlayerBySocketId(oldRoom, socket.id) || getSpectatorBySocketId(oldRoom, socket.id);
    if (!requester || requester.hasLeft) {
      callback({ success: false, error: 'You are not in that game' });
      return;
    }
    if (oldRoom.state !== 'ended') {
      callback({ success: false, error: 'The game has not ended yet' });
      return;
    }
    
    // Check if a rematch room already exists for this game
    let rematchRoomCode = oldRoom.rematchRoomCode;
    let rematchRoom = rematchRoomCode ? rooms.get(rematchRoomCode) : null;
    
    // If rematch room doesn't exist or has been deleted, create a new one
    if (!rematchRoom) {
      rematchRoomCode = generateRoomCode();
      
      // Determine room name
      const oldRoomName = oldRoom.name || 'Game';
      
      // Create rematch room with same settings (no password)
      rematchRoom = createRoom(rematchRoomCode, {
        name: `${oldRoomName} - Rematch`,
        // Settings come from the server's own copy of the old room, not from
        // whatever the client claims they were.
        useInquisitor: oldRoom.useInquisitor,
        allowSpectators: oldRoom.allowSpectators,
        chatMode: oldRoom.chatMode,
        // The rematch keeps the password. People from the game just played get a
        // one-time pass (below) so they don't have to type it again; everyone else
        // needs the password like for any other protected room.
        password: oldRoom.password,
        ranked: oldRoom.ranked,
        anonymousMode: oldRoom.anonymousMode,
        allowLargeGames: oldRoom.allowLargeGames
      });
      
      rooms.set(rematchRoomCode, rematchRoom);
      
      // Link the old room to the new rematch room
      oldRoom.rematchRoomCode = rematchRoomCode;
      
      // Broadcast the new room to all lobby users
      broadcastRoomList();
    }
    
    // A one-time pass for THIS person, delivered only to them in the reply below.
    // (The password itself is never sent to anyone.)
    let rematchToken = null;
    if (rematchRoom.password) {
      rematchToken = newReconnectToken();
      rematchRoom.rematchInvites.add(rematchToken);
    }

    // Remove player from old room
    const playerIndex = oldRoom.players.findIndex(p => p.socketId === socket.id);
    const spectatorIndex = oldRoom.spectators.findIndex(s => s.socketId === socket.id);
    
    if (playerIndex !== -1) {
      oldRoom.players[playerIndex].hasLeft = true;
      oldRoom.players[playerIndex].disconnected = false; // Clear disconnected flag
      oldRoom.players.splice(playerIndex, 1);
    } else if (spectatorIndex !== -1) {
      oldRoom.spectators[spectatorIndex].hasLeft = true;
      oldRoom.spectators.splice(spectatorIndex, 1);
    }
    
    // Clean up old room if empty
    const activePlayers = oldRoom.players.filter(p => !p.hasLeft);
    const activeSpectators = oldRoom.spectators.filter(s => !s.hasLeft);
    if (activePlayers.length === 0 && activeSpectators.length === 0) {
      rooms.delete(currentRoomCode);
    } else {
      emitToRoom(currentRoomCode, 'gameState');
    }
    
    // Mark user as not in game in lobby
    const lobbyUser = lobbySockets.get(socket.id);
    if (lobbyUser) {
      lobbyUser.inGame = false;
      broadcastOnlineUsers();
    }
    
    callback({
      success: true,
      newRoomCode: rematchRoomCode,
      rematchToken
    });
  });

  onSafe('joinRoom', (data, callback) => {
    const { roomCode, playerName, asSpectator, password } = data;
    const claimedToken = cleanTokenInput(data.reconnectToken);
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    // Values that get stored on the room and broadcast to every other
    // client - sanitize once up front, then use the safe version below.
    const safePlayerName = sanitizeDisplayName(playerName, 40, null);

    // People coming over from the previous game bring a one-time pass instead of
    // the password (see playAgain). It's used up only once they're actually in.
    const inviteToken = cleanTokenInput(data.rematchToken);
    const hasValidInvite = !!inviteToken && Array.from(room.rematchInvites).some(t => tokensMatch(t, inviteToken));
    const consumeInvite = () => {
      if (!hasValidInvite) return;
      room.rematchInvites.forEach(t => { if (tokensMatch(t, inviteToken)) room.rematchInvites.delete(t); });
    };

    // Check password if room is password protected
    if (room.password && !hasValidInvite) {
      const check = checkRoomPassword(room, roomCode, clientIP, password);
      if (!check.ok) {
        callback({ success: false, passwordRequired: !!check.passwordRequired, error: check.error });
        return;
      }
    }

    // A guest who presents the secret token of a seat that's still connected
    // is a second tab/window of the same person - don't create a duplicate.
    // (Logged-in users are handled by the account check just below.)
    if (claimedToken) {
      const existingPlayer = room.players.find(p => !p.hasLeft && tokensMatch(p.reconnectToken, claimedToken));
      if (existingPlayer && existingPlayer.socketId !== socket.id) {
        const isAuthReconnect = authenticatedUser && existingPlayer.userId === authenticatedUser.id;
        if (!isAuthReconnect && !existingPlayer.disconnected) {
          callback({ success: false, error: 'You are already connected in another tab/window' });
          return;
        }
      }
    }
    
    // Check if authenticated user is trying to reconnect to their existing player slot
    // This needs to happen BEFORE checking game state, so they reconnect instead of spectating
    if (authenticatedUser) {
      const existingPlayerByUserId = room.players.find(p => p.userId === authenticatedUser.id && !p.hasLeft);
      if (existingPlayerByUserId) {
        // This is a reconnection from a different device - trigger attemptReconnect
        callback({ success: false, shouldReconnect: true, roomCode: roomCode });
        return;
      }
    }
    
    // Also check for guest players presenting the token of a disconnected seat
    if (claimedToken) {
      const existingPlayerByToken = room.players.find(p => !p.hasLeft && p.disconnected && tokensMatch(p.reconnectToken, claimedToken));
      if (existingPlayerByToken) {
        // This is a guest player reconnecting - trigger attemptReconnect
        callback({ success: false, shouldReconnect: true, roomCode: roomCode });
        return;
      }
    }

    if (room.state !== 'lobby') {
      // During active game, force spectator mode
      if (!room.allowSpectators) {
        callback({ success: false, error: 'Game in progress and spectators not allowed' });
        return;
      }
      if (room.spectators.length >= LIMITS.maxSpectatorsPerRoom) {
        callback({ success: false, error: 'This game has too many spectators' });
        return;
      }

      const spectator = {
        id: newPublicId(),
        socketId: socket.id,
        name: authenticatedUser ? authenticatedUser.username : (safePlayerName || `Spectator ${room.spectators.length + 1}`),
        userId: authenticatedUser ? authenticatedUser.id : null,
        ip: clientIP
      };

      room.spectators.push(spectator);
      socket.join(roomCode);
      
      consumeInvite();
      callback({ success: true, joinedAs: 'spectator' });
      emitToRoom(roomCode, 'gameState');
      return;
    }

    // In lobby - check if joining as spectator or player
    const maxPlayers = room.allowLargeGames ? 10 : 6;
    if (asSpectator || room.players.length >= maxPlayers) {
      if (!room.allowSpectators) {
        callback({ success: false, error: 'Spectators not allowed in this room' });
        return;
      }
      if (room.spectators.length >= LIMITS.maxSpectatorsPerRoom) {
        callback({ success: false, error: 'This game has too many spectators' });
        return;
      }

      const spectator = {
        id: newPublicId(),
        socketId: socket.id,
        name: authenticatedUser ? authenticatedUser.username : (safePlayerName || `Spectator ${room.spectators.length + 1}`),
        userId: authenticatedUser ? authenticatedUser.id : null,
        ip: clientIP
      };

      room.spectators.push(spectator);
      socket.join(roomCode);
      
      consumeInvite();
      callback({ success: true, joinedAs: 'spectator' });
      emitToRoom(roomCode, 'gameState');
      return;
    }

    // Join as player
    // Fetch stats if authenticated
    let stats = null;
    if (authenticatedUser && authenticatedUser.stats) {
      stats = authenticatedUser.stats;
    }
    
    const player = {
      id: newPublicId(),
      reconnectToken: newReconnectToken(),
      socketId: socket.id,
      name: authenticatedUser ? authenticatedUser.username : (safePlayerName || `Player ${room.players.length + 1}`),
      userId: authenticatedUser ? authenticatedUser.id : null,
      username: authenticatedUser ? authenticatedUser.username : null,
      isGuest: !authenticatedUser,
      avatar: authenticatedUser ? (authenticatedUser.avatar || '👤') : '👤',
      stats: stats,
      coins: 2,
      influences: [],
      alive: true,
      disconnected: false,
      ip: clientIP
    };

    room.players.push(player);
    socket.join(roomCode);
    
    // Mark user as in game in lobby
    const lobbyUser = lobbySockets.get(socket.id);
    if (lobbyUser) {
      lobbyUser.inGame = true;
      broadcastOnlineUsers();
    }
    
    // Broadcast room list update
    broadcastRoomList();
    
    consumeInvite();
    callback({ success: true, joinedAs: 'player', reconnectToken: player.reconnectToken });
    emitToRoom(roomCode, 'gameState');
  });

  onSafe('attemptReconnect', (data, callback) => {
    const { roomCode } = data;
    const claimedToken = cleanTokenInput(data.reconnectToken);
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    // Who gets to take over a seat? Only (a) the logged-in account that owns it,
    // or (b) whoever holds the seat's secret reconnect token. Public player IDs
    // - which every client in the room can see - prove nothing.
    let player = null;
    if (authenticatedUser) {
      player = room.players.find(p => p.userId === authenticatedUser.id);
    }
    if (!player && claimedToken) {
      player = room.players.find(p => tokensMatch(p.reconnectToken, claimedToken));
    }
    
    if (!player) {
      callback({ success: false, error: 'Player not found in this room' });
      return;
    }

    if (player.hasLeft) {
      callback({ success: false, error: 'You have left this game' });
      return;
    }

    // Cancel the "reconnect within 30s or forfeit" timer if there is one
    const timerKey = `${roomCode}-${player.id}`;
    if (disconnectionTimers.has(timerKey)) {
      clearTimeout(disconnectionTimers.get(timerKey));
      disconnectionTimers.delete(timerKey);
    }

    // Point the seat at this socket and mark it as reconnected
    player.socketId = socket.id;
    player.disconnected = false;
    socket.join(roomCode);

    addLogToRoom(room, `${getDisplayName(room, player)} reconnected!`, 'info');
    
    // Let them answer whatever is waiting on them, and un-pause it if it was waiting for them
    handlePlayerReconnected(room, player);

    callback({ success: true, reconnectToken: player.reconnectToken, gameState: getPublicGameState(room, socket.id, false) });
    emitToRoom(roomCode, 'gameState');
  });

  onSafe('switchToPlayer', (data, callback) => {
    const { roomCode } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    const result = switchToPlayer(room, socket.id, data.name, authenticatedUser);
    callback(result);
    
    if (result.success) {
      emitToRoom(roomCode, 'gameState');
    }
  });

  onSafe('switchToSpectator', (data, callback) => {
    const { roomCode } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    const result = switchToSpectator(room, socket.id);
    callback(result);
    
    if (result.success) {
      emitToRoom(roomCode, 'gameState');
    }
  });

  onSafe('startGame', (data, callback) => {
    const { roomCode } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    // Who may start? Only the host, and only one time, from the lobby. This
    // used to have no checks at all: anyone who knew the room code (they're
    // listed publicly) - even someone who never joined - could flip a game
    // that was already running back into a countdown and re-deal it.
    const caller = getPlayerBySocketId(room, socket.id);
    if (!caller || caller.hasLeft) {
      callback({ success: false, error: 'Only players in this room can start the game' });
      return;
    }
    if (room.state !== 'lobby') {
      callback({ success: false, error: room.state === 'countdown' ? 'The game is already starting' : 'The game has already started' });
      return;
    }
    if (getRoomHost(room)?.id !== caller.id) {
      callback({ success: false, error: 'Only the host can start the game' });
      return;
    }

    // Validate player count before starting countdown
    const maxPlayers = room.allowLargeGames ? 10 : 6;
    if (room.players.length < 2 || room.players.length > maxPlayers) {
      callback({ success: false, error: `Need 2-${maxPlayers} players` });
      return;
    }

    // Set countdown state
    room.state = 'countdown';
    room.countdownStartTime = Date.now();
    
    callback({ success: true });
    emitToRoom(roomCode, 'gameState');
    
    // After 3 seconds, actually start the game
    setTimeout(() => {
      // The room may have been deleted (everyone left) or changed state meanwhile
      if (rooms.get(roomCode) !== room || room.state !== 'countdown') return;

      const result = startGame(room);
      if (result.success) {
        emitToRoom(roomCode, 'gameState');
        // Broadcast room list update (state changed from lobby to playing)
        broadcastRoomList();
      } else {
        // e.g. players left during the countdown and fewer than 2 remain. Go
        // back to the lobby instead of sitting in "countdown" forever.
        room.state = 'lobby';
        room.countdownStartTime = null;
        addLogToRoom(room, `Game could not start: ${result.error}`, 'info');
        emitToRoom(roomCode, 'gameState');
        broadcastRoomList();
      }
    }, 3000);
  });

  onSafe('performAction', (data, callback) => {
    const { roomCode, action, targetId } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    const result = performAction(room, socket.id, action, targetId);
    callback(result);
    
    if (result.success) {
      emitToRoom(roomCode, 'gameState');
    }
  });

  onSafe('respondToAction', (data, callback) => {
    const { roomCode, response } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    const result = respondToAction(room, socket.id, response);
    callback(result);
    
    if (result.success) {
      emitToRoom(roomCode, 'gameState');
    }
  });

  onSafe('challengeBlock', (data, callback) => {
    const { roomCode } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    const result = challengeBlock(room, socket.id);
    callback(result);
    
    if (result.success) {
      emitToRoom(roomCode, 'gameState');
    }
  });

  onSafe('completeExchange', (data, callback) => {
    const { roomCode, keepIndices } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    const player = getPlayerBySocketId(room, socket.id);
    if (!player) {
      callback({ success: false, error: 'Player not found' });
      return;
    }

    const result = completeExchange(room, player.id, keepIndices);
    callback(result);
    
    if (result.success) {
      emitToRoom(roomCode, 'gameState');
    }
  });

  onSafe('showCardToExaminer', (data, callback) => {
    const { roomCode, cardIndex } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    const player = getPlayerBySocketId(room, socket.id);
    if (!player) {
      callback({ success: false, error: 'Player not found' });
      return;
    }

    const result = showCardToExaminer(room, player.id, cardIndex);
    callback(result);
    
    if (result.success) {
      emitToRoom(roomCode, 'gameState');
    }
  });

  onSafe('completeExamine', (data, callback) => {
    const { roomCode, forceExchange } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    const player = getPlayerBySocketId(room, socket.id);
    if (!player) {
      callback({ success: false, error: 'Player not found' });
      return;
    }

    const result = completeExamine(room, player.id, forceExchange);
    callback(result);
    
    if (result.success) {
      emitToRoom(roomCode, 'gameState');
    }
  });

  onSafe('revealInfluence', (data, callback) => {
    const { roomCode, cardIndex } = data;
    const room = rooms.get(roomCode);

    if (!room) {
      callback({ success: false, error: 'Room not found' });
      return;
    }

    const player = getPlayerBySocketId(room, socket.id);
    if (!player) {
      callback({ success: false, error: 'Player not found' });
      return;
    }

    const result = revealInfluence(room, player.id, cardIndex);
    callback(result);
    
    if (result.success) {
      emitToRoom(roomCode, 'gameState');
    }
  });

  onSafe('leaveRoom', (data) => {
    const { roomCode } = data;
    const room = rooms.get(roomCode);
    
    if (!room) return;
    
    const playerIndex = room.players.findIndex(p => p.socketId === socket.id);
    const spectatorIndex = room.spectators.findIndex(s => s.socketId === socket.id);
    
    if (playerIndex !== -1) {
      const player = room.players[playerIndex];
      socket.leave(roomCode);

      removePlayerFromRoom(room, playerIndex, `${getDisplayName(room, player)} left the game and forfeits!`);

      cleanupRoomIfEmpty(room);
      emitToRoom(roomCode, 'gameState');
    } else if (spectatorIndex !== -1) {
      socket.leave(roomCode);
      removeSpectatorFromRoom(room, spectatorIndex);

      cleanupRoomIfEmpty(room);
      emitToRoom(roomCode, 'gameState');
    }
    
    // Mark user as not in game in lobby
    const lobbyUser = lobbySockets.get(socket.id);
    if (lobbyUser) {
      lobbyUser.inGame = false;
      broadcastOnlineUsers();
    }
    
    // Broadcast room list update
    broadcastRoomList();
  });

  // Lobby events
  onSafe('joinLobby', (data) => {
    if (isSocketRateLimited(`${socket.id}:joinLobby`, 30, 60000)) return; // a page only needs to do this once or twice
    // For authenticated users, always use their actual username from the token
    // For guests, use client-supplied username or generate one
    let username;
    if (authenticatedUser) {
      username = authenticatedUser.username;
    } else {
      username = sanitizeDisplayName(data.username, 40, `Guest_${Math.random().toString(36).substr(2, 6)}`);
    }
    
    // Cancel any pending removal for this user
    if (pendingLobbyRemovals.has(username)) {
      clearTimeout(pendingLobbyRemovals.get(username));
      pendingLobbyRemovals.delete(username);
    }
    
    // Remove any existing socket connections for this user (handles refreshes)
    // For authenticated users, check by userId; for guests, check by username
    const existingSocketsToRemove = [];
    lobbySockets.forEach((userData, socketId) => {
      if (socketId === socket.id) {
        // Skip current socket
        return;
      }
      
      // Match by userId for authenticated users, or by username for guests
      if (authenticatedUser && userData.userId === authenticatedUser.id) {
        existingSocketsToRemove.push(socketId);
      } else if (!authenticatedUser && userData.username === username && !userData.userId) {
        existingSocketsToRemove.push(socketId);
      }
    });
    
    // Remove old connections
    existingSocketsToRemove.forEach(socketId => {
      lobbySockets.delete(socketId);
    });
    
    // Add new connection
    let userRole = 'user';
    if (authenticatedUser && authenticatedUser.id) {
      try {
        const userRecord = db.prepare('SELECT role FROM users WHERE id = ?').get(authenticatedUser.id);
        if (userRecord && userRecord.role) {
          userRole = userRecord.role;
        }
      } catch (e) {
        // Ignore database errors
      }
    }
    
    lobbySockets.set(socket.id, {
      username: username,
      socketId: socket.id,
      isAuthenticated: !!authenticatedUser,
      userId: authenticatedUser ? authenticatedUser.id : null,
      inGame: false,
      role: userRole,
      ip: clientIP,
      // Secret - only used server-side by ownsSeatInRoom(); never sent to anyone.
      reconnectToken: cleanTokenInput(data.reconnectToken)
    });
    
    // Send initial room list to this user
    broadcastRoomList();
    
    // Send recent chat history (last 30 minutes)
    cleanOldChatMessages(); // Clean up old messages first
    const now = Date.now();
    const cutoff = now - CHAT_HISTORY_DURATION;
    const recentMessages = lobbyChatHistory.filter(msg => msg.timestamp >= cutoff);
    
    if (recentMessages.length > 0) {
      recentMessages.forEach(msg => {
        io.to(socket.id).emit('lobbyChatMessage', msg);
      });
    }
    
    // Broadcast updated online users
    broadcastOnlineUsers();
  });

  onSafe('lobbyChatMessage', (data) => {
    if (isChatRateLimited(socket, clientIP, authenticatedUser, 'lobbyChat')) {
      socket.emit('chatRateLimited', { message: 'You are sending messages too quickly. Please slow down.' });
      return;
    }

    const userData = lobbySockets.get(socket.id);
    if (!userData) return;
    
    const message = cleanChatText(data.message);
    if (!message) return;
    
    // Get avatar from database for authenticated users
    let avatar = '👤';
    if (userData.isAuthenticated && userData.userId) {
      try {
        const userRecord = db.prepare('SELECT avatar FROM users WHERE id = ?').get(userData.userId);
        if (userRecord && userRecord.avatar) {
          avatar = userRecord.avatar;
        }
      } catch (e) {
        // Ignore database errors
      }
    }
    
    const chatMessage = {
      username: userData.username,
      message: message,
      isAuthenticated: userData.isAuthenticated,
      role: userData.role || 'user',
      avatar: avatar,
      timestamp: Date.now()
    };
    
    // Store in history
    lobbyChatHistory.push(chatMessage);
    while (lobbyChatHistory.length > MAX_LOBBY_CHAT_HISTORY) lobbyChatHistory.shift();
    
    // Broadcast to all lobby users
    lobbySockets.forEach((otherUserData, socketId) => {
      io.to(socketId).emit('lobbyChatMessage', chatMessage);
    });
  });

  onSafe('disconnect', () => {
    clearSocketRateLimits(socket.id);
    
    // Handle player/spectator disconnection
    rooms.forEach((room, roomCode) => {
      const playerIndex = room.players.findIndex(p => p.socketId === socket.id);
      const spectatorIndex = room.spectators.findIndex(s => s.socketId === socket.id);
      
      if (playerIndex !== -1) {
        const player = room.players[playerIndex];
        
        if (room.state === 'playing' && !player.hasLeft) {
          // Start grace period for reconnection
          player.disconnected = true;
          addLogToRoom(room, `${getDisplayName(room, player)} disconnected. Waiting 30 seconds to reconnect...`, 'info');
          
          const timerKey = `${roomCode}-${player.id}`;
          const forfeitTimer = setTimeout(() => {
            // Grace period expired - forfeit, unless they reconnected (clears
            // `disconnected`) or were already removed some other way in the
            // meantime (e.g. banned - clears via hasLeft, and would also
            // have cleared this exact timer, but check defensively anyway).
            const currentPlayer = room.players[playerIndex];
            if (currentPlayer && currentPlayer.disconnected && !currentPlayer.hasLeft) {
              removePlayerFromRoom(room, playerIndex, `${getDisplayName(room, currentPlayer)} failed to reconnect and forfeits!`);
              emitToRoom(roomCode, 'gameState');
              if (cleanupRoomIfEmpty(room)) {
                broadcastRoomList();
              }
            }
            
            disconnectionTimers.delete(timerKey);
          }, DISCONNECTION_GRACE_PERIOD);
          
          disconnectionTimers.set(timerKey, forfeitTimer);
          emitToRoom(roomCode, 'gameState');
        } else if (room.state === 'playing' && player.hasLeft) {
          // Player already left during active game - don't remove from array
          // They should stay visible with revealed cards
        } else {
          // In lobby, just remove them
          removePlayerFromRoom(room, playerIndex, null);
          if (!cleanupRoomIfEmpty(room)) {
            emitToRoom(roomCode, 'gameState');
          }
        }
      } else if (spectatorIndex !== -1) {
        removeSpectatorFromRoom(room, spectatorIndex);
        
        if (!cleanupRoomIfEmpty(room)) {
          emitToRoom(roomCode, 'gameState');
        }
      }
    });
    
    // Schedule delayed removal from lobby sockets (grace period for page navigation)
    const userData = lobbySockets.get(socket.id);
    if (userData) {
      const username = userData.username;
      const disconnectedSocketId = socket.id;
      
      // Cancel any existing pending removal for this user
      if (pendingLobbyRemovals.has(username)) {
        clearTimeout(pendingLobbyRemovals.get(username));
      }
      
      // Schedule removal after grace period
      const removalTimeout = setTimeout(() => {
        // Check if this specific socket is still in lobbySockets (not replaced by reconnect)
        const currentUserData = lobbySockets.get(disconnectedSocketId);
        
        if (currentUserData) {
          // Socket is still there (not replaced), so user truly disconnected
          lobbySockets.delete(disconnectedSocketId);
          broadcastOnlineUsers();
        }
        
        pendingLobbyRemovals.delete(username);
      }, LOBBY_REMOVAL_DELAY);
      
      pendingLobbyRemovals.set(username, removalTimeout);
    }
  });

  onSafe('sendChatMessage', (data) => {
    if (isChatRateLimited(socket, clientIP, authenticatedUser, 'gameChat')) {
      socket.emit('chatRateLimited', { message: 'You are sending messages too quickly. Please slow down.' });
      return;
    }

    const { roomCode } = data;
    const message = cleanChatText(data.message);
    if (!message) return;
    const room = rooms.get(roomCode);
    
    if (!room) return;
    
    // Check if chat is disabled
    if (room.chatMode === 'none') return;
    
    // Find if sender is player or spectator
    const player = getPlayerBySocketId(room, socket.id);
    const spectator = getSpectatorBySocketId(room, socket.id);
    
    // (A player who has left stays in the list so their cards stay visible, but they shouldn't keep chatting.)
    if ((!player && !spectator) || player?.hasLeft) return;
    
    const senderName = player ? getDisplayName(room, player) : spectator.name;
    const hideIdentity = !!player && isAnonymousPlay(room);
    const senderAvatar = hideIdentity ? ANONYMOUS_AVATAR : (player ? (player.avatar || '👤') : '👤');
    const senderUsername = hideIdentity ? null : (player ? player.username : null);
    const senderIsGuest = hideIdentity ? false : (player ? player.isGuest : true);
    const isSpectatorMessage = !!spectator;
    
    // Add message to game log
    const chatLog = {
      time: Date.now(),
      type: 'chat',
      playerName: senderName,
      avatar: senderAvatar,
      username: senderUsername,
      isGuest: senderIsGuest,
      message: message,
      isSpectator: isSpectatorMessage
    };
    
    appendLog(room, chatLog);
    
    // Emit based on chat mode
    if (room.chatMode === 'unified') {
      // Everyone sees all messages
      emitToRoom(roomCode, 'gameState');
    } else if (room.chatMode === 'separate') {
      // Players only see player chat
      // Spectators see all chat (player + spectator)
      if (isSpectatorMessage) {
        // Spectator message: send to spectators only
        room.spectators.forEach(s => {
          if (!s.hasLeft) {
            io.to(s.socketId).emit('gameState', getPublicGameState(room, s.socketId, true));
          }
        });
      } else {
        // Player message: send to all players AND all spectators
        room.players.forEach(p => {
          if (!p.hasLeft) {
            io.to(p.socketId).emit('gameState', getPublicGameState(room, p.socketId, false));
          }
        });
        room.spectators.forEach(s => {
          if (!s.hasLeft) {
            io.to(s.socketId).emit('gameState', getPublicGameState(room, s.socketId, true));
          }
        });
      }
    }
  });
});

const PORT = process.env.PORT || 3001;

// --- Startup configuration safety checks -----------------------------------
// A wrong-but-silent config here is much worse than a loud one: an unset
// JWT_SECRET means anyone can forge a login for any account (including an
// admin's), and SMTP being unset means "forgot password" links only ever
// reach the server's own console log rather than the actual user. Both
// already have working fallbacks for local testing (see auth.js / email.js),
// so this only escalates to refusing to start once the app shows signs of
// being a real, public-facing deployment rather than someone just trying the
// project out on their own machine - specifically, TRUST_PROXY being set
// (this app's own signal for "there's a proxy/tunnel in front of me") or
// NODE_ENV=production.
function runStartupConfigChecks() {
  const looksLikeRealDeployment = TRUST_PROXY_MODE !== 'off' || process.env.NODE_ENV === 'production';

  // A missing JWT_SECRET is fine now (auth.js generates and remembers a private one).
  // A secret that was set but is short is easy to guess - refuse that on a real deployment.
  const explicitSecret = process.env.JWT_SECRET;
  if (explicitSecret && explicitSecret !== 'coup-secret-key-change-in-production' && explicitSecret.length < 32 && looksLikeRealDeployment) {
    console.error('');
    console.error('❌ Refusing to start: JWT_SECRET is set but shorter than 32 characters, and this looks like a real, public-facing deployment.');
    console.error(`   Use a long random value, e.g.: node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"`);
    console.error('   (Or remove JWT_SECRET and a strong one is generated and remembered for you.)');
    console.error('');
    process.exit(1);
  }

  if (looksLikeRealDeployment && !emailService.isEmailConfigured()) {
    console.warn('');
    console.warn("⚠️  This looks like a real deployment, but no SMTP settings are configured - password reset links will only be logged to this console, not emailed.");
    console.warn("   Anyone who can read these server logs could reset any account's password. See .env.example \"Email\" section.");
    console.warn('');
  }
}

// Says plainly who will become the super admin, so it isn't a surprise.
function reportAdminSetup() {
  try {
    const admins = db.prepare("SELECT COUNT(*) as count FROM users WHERE role = 'admin'").get().count;
    if (admins > 0) return;
    const initialAdmin = (process.env.INITIAL_ADMIN || '').trim();
    if (initialAdmin) {
      console.log(`🛡️  No admin exists yet. The account named "${initialAdmin}" becomes the super admin when it registers - nobody else will.`);
    } else {
      console.log('🛡️  No admin exists yet. The FIRST account registered becomes the super admin - register yours before anyone else can, or set INITIAL_ADMIN in .env to reserve a username.');
    }
  } catch (error) { /* purely informational */ }
}

// Initialize database and start server
// Last line of defence. The socket layer is wrapped in safeSocketHandler(), but
// game timers (auto-reveal, response timeouts, forfeit timers) run outside any
// handler; an exception in one of those should be logged, not take every game
// on the server down with it. Prefer fixing the bug the log points at, and
// still run under a process manager (systemd/pm2/Docker restart policy).
process.on('uncaughtException', (error) => {
  console.error('Uncaught exception (server kept running):', error);
});
// Stopping the server on purpose (Ctrl+C, a service stop, a container stop): write any
// pending database changes first, then exit.
['SIGINT', 'SIGTERM', 'SIGHUP'].forEach((signal) => {
  process.on(signal, () => {
    console.log(`${signal} received - saving the database and shutting down.`);
    try { db.saveDatabaseNow(); } catch (error) { console.error('Could not save on shutdown:', error.message); }
    process.exit(0);
  });
});
process.on('unhandledRejection', (reason) => {
  console.error('Unhandled promise rejection:', reason);
});

async function startServer() {
  try {
    runStartupConfigChecks();

    await db.initDatabase({ lock: true });
    reportAdminSetup();

    // Because of the uncaughtException guard above, a failed listen() (port
    // already in use, etc.) would otherwise leave a zombie process running.
    server.once('error', (error) => {
      console.error('Server failed to start:', error);
      process.exit(1);
    });
    
    server.listen(PORT, () => {
      console.log(`Coup game server running on http://localhost:${PORT}`);
      console.log(`Open your browser to http://localhost:${PORT} to play!`);
    });
  } catch (error) {
    console.error('Failed to initialize database:', error);
    process.exit(1);
  }
}

startServer();