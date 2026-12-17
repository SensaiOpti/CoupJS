# CoupJS
An entirely (well, 99%+) AI generated web version of the social deception card game Coup. Based on my love of [secrethitler.io](https://github.com/cozuya/secret-hitler).

Seriously, I know nothing about coding at all so enter at your own risk. I've done my best to remove em-dashes and emojis (kinda; they're nice for achievements).

## Non-AI Stuff
There are a handful of items that are not AI generated. I've listed them below with extreme praise and thanks to their creator:

- In the default cards, I use a font called Pfeffer Mediæval, which was made by the lovely Dr. Pfeffer and can be found [here](https://robert-pfeffer.net/schriftarten/englisch/). It was used with admiration, appreciation, awe and respect for all that the good doctor does.
- In the anime card set, I use a font called [Lollipoptron](https://www.fontspace.com/lollipoptron-font-f29782) which was designed by heaven castro as a derivative of KineticPlasma Fonts' Hi. A mouthful!
- In the pixel card set, I use a font called [PixelMplus](https://fontmeme.com/fonts/pixelmplus-font/) by the heroic Itou Hiroki. A font that evokes a feeling of nostalgia.
- In the minimalist card set, the font [Rothenburg Decorative](https://www.fontspace.com/rothenburg-decorative-font-f56110) is used, with much love and care. Well done to the designer, Dieter Steffmann.
- For several portrait avatars, images from [SecretHitler.io](https://github.com/cozuya/secret-hitler) are used. In fact, this whole project is really a love letter to what that team has done.

## Technologies Used

### Backend
- **Node.js** - JavaScript runtime environment
- **Express.js** - Web application framework for building RESTful APIs
- **Socket.IO** - Real-time bidirectional event-based communication
- **SQL.js** - SQLite compiled to WebAssembly, running in the browser
- **bcryptjs** - Password hashing library for secure authentication
- **jsonwebtoken (JWT)** - JSON Web Token for stateless authentication

### Frontend
- **HTML/CSS/JavaScript** - Static pages served by Express

### Database
- **SQLite (via SQL.js)** - Embedded SQL database that runs directly in the browser

### More Info the AI Wanted Me to Tell You
- **Real-time multiplayer** - WebSocket-based game communication
- **Authentication system** - User registration, login, and JWT verification
- **Card game mechanics** - Full implementation of Coup rules including the Inquisitor variant
  - Well, duh. I don't...I dunno why it wants you to know this, as if it is isn't the bare minimum as to what you'd expect from this.

## Installation

```bash
npm install
```

## Running the Application

```bash
npm start
```

## Changing the look (Tailwind)
The pages are styled with [Tailwind CSS](https://tailwindcss.com), built ahead of time into `public/tailwind.css` (which is included, so you don't need to build anything to run the game). If you change the classes used in any page, rebuild it:

```bash
npm install        # once - installs the build tool (a dev dependency)
npm run build:css
```
On a server you can install with `npm ci --omit=dev`; the build tool isn't needed to run the game.

## Configuration
Everything below is set via environment variables. Nothing here is required to get a basic instance running, though you should definitely read through this if you plan to expose it to the internet.

### `TRUST_PROXY` - if you're behind a reverse proxy, CDN, or tunnel
By default, this app trusts **no** proxy headers at all - it uses the raw TCP connection address as the client's IP, which is the correct, safe choice if you're just running `node server.js` (or a Docker container) with nothing in front of it. IP addresses matter here for rate limiting (login attempts, room passwords, etc.) and IP bans, so getting this setting right matters once something *is* in front of Node - otherwise every visitor can end up sharing the same apparent IP (breaking rate limits/bans for everyone at once), or worse, a visitor can just set the header themselves and claim to be anyone.

Set `TRUST_PROXY` to:
- **`cloudflare`** - if you're serving this through Cloudflare, whether via a standard Cloudflare-proxied ("orange cloud") domain or a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) (`cloudflared`). This trusts Cloudflare's own `CF-Connecting-IP` header, which is simpler and more reliable than counting proxy hops.
- **A number**, e.g. `1` or `2` - for any other reverse proxy/CDN setup. Use `1` if there's a single reverse proxy (nginx, your host's load balancer) directly in front of Node. Use `2` if there's a CDN in front of *that* reverse proxy, and so on - it should match how many hops of infrastructure you control and trust to have appended their own observed address to `X-Forwarded-For`.

**Whichever mode you use, make sure Node's port isn't *also* reachable directly** (bypassing the proxy/tunnel) - otherwise an attacker can hit that path and set these headers themselves, same as if `TRUST_PROXY` were never set. A Cloudflare Tunnel is safe by default here since it never opens an inbound port at all.

### `CSP_ENFORCE` - locking down which origins scripts/styles/connections can load from
The server sends a [Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP) that only lets pages load scripts, styles and connections from this app's **own** address. Nothing comes from a CDN: the stylesheet is `public/tailwind.css` and the socket.io client is served by the server itself. That matters because logins are kept in `localStorage`, which any script running on the page can read.

By default the policy runs in **report-only** mode - violations are logged to the browser console, but nothing is actually blocked, so it can never break a deployment on its own. Once you've opened each page of your own instance with the browser's developer console open and seen no CSP violations (mainly relevant if you've added custom card decks, sound packs or other assets - see "Customization" below), set `CSP_ENFORCE=true` to have the policy block anything outside the allowlist.

### `JWT_SECRET` - the secret that signs logins
Anyone who knows this value can create a login for **any** account, including the admin, so it must be long, random and private.

You can leave it unset: the first time the server starts it generates a random secret and saves it in a file called `.jwt-secret` next to `server.js` (readable only by the account running the server), and reuses it on every restart so nobody gets logged out. **Keep `.jwt-secret` private and out of git.** If you'd rather manage it yourself, set `JWT_SECRET` in `.env` to a long random string. A secret you set yourself that is shorter than 32 characters stops the server from starting when `TRUST_PROXY` is set or `NODE_ENV=production`. The same startup check also warns (without blocking) if SMTP isn't configured on what looks like a real deployment - see "Email" below for why that matters.

### Email (confirmation and password reset)
See the comment block at the top of `email.js` for the SMTP-related environment variables. If these aren't set, the emails' links are only logged to the server console instead of emailed - fine for local testing, but means anyone who can read your server's logs can reset any account's password, so make sure real SMTP credentials are configured before letting the public register.

An email address is only trusted once its owner has confirmed it:
- When someone adds or changes their address (at sign-up, or in Settings), the server emails a one-time link to **that** address. Until it's clicked the address is "pending" and isn't used for anything. Links expire after 24 hours and work once.
- Password reset links are only ever sent to confirmed addresses, so typing in somebody else's address gets you nothing. Only one account can have a given address confirmed.
- Changing or removing an address needs the account's current password, so a stolen login can't be used to point "forgot password" at an attacker's mailbox.
- Each account can request 5 confirmation emails an hour.
- Addresses saved before this existed count as unconfirmed. Their owners can confirm them from Settings. (If you'd rather trust them as they are, stop the server and run `UPDATE users SET email_verified = 1 WHERE email IS NOT NULL AND email != '';` against `coup.db`.)

### Abuse limits
The server limits how fast anything can be done to stop floods and password guessing, but it is built on the assumption that many *actual* people may share one IP address (e.g.: a household, school, office or VPN). So:

- Limits that count **per IP** are high ceilings. A busy group of friends, or a whole class, should never meet them.
- The strict limits are tied to **one specific thing**: a single account's wrong passwords, one account's password-reset emails (5 an hour), one account's chat speed, one connection's room creation. Correct logins never count against anyone.
- Every per-IP number can be changed in `.env`; see the "Abuse limits" section in that file (or the `.env.example` file).

Other protections worth knowing about: password hashing runs on worker threads so a burst of logins can't freeze games in progress; passwords are limited to 72 characters (bcrypt ignores anything longer); moderators can't IP-ban their own address or one an admin is online from, and a ban applies to everyone behind that address, so use it sparingly; and the server only accepts socket connections started from pages it serves itself, `APP_BASE_URL`, or `ALLOWED_ORIGINS` (in `.env`, set `ALLOW_ANY_ORIGIN=true` to turn that check off).

### First Time Use / Administrators
The first created user account is an administrator...a super one! This super admin has access to special privileges. I **strongly advise** you, as the one hosting this, to create an admin user prior to allowing others to register. 

To be safe regardless of timing, set `INITIAL_ADMIN=yourusername` in `.env`: then only the account with that username can ever be made super admin automatically, and nobody else is. The server tells you at startup which rule applies. To promote an existing account from the command line, **stop the server** and run `node make-admin.js yourusername` (it refuses to run while the server is up, because the server would silently overwrite the change).

All admin users:
- Have access to the Admin Panel page, where they can see a list of users
- Can timeout and ban specific users. (Or undo any of these actions!)
- Can access moderation logs to see any recent actions performed by other admins.

Additionally, the super admin is able to promote users to be administrators.

Please note that administrators cannot be timed out nor banned. Be careful who you promote!

### IP bans
Only the super admin can ban or unban IP addresses, and only the super admin can see the addresses of people online. Remember that one address can be shared by a whole household, school or office, and a ban blocks all of them. The server refuses to ban the address you're connected from, one an admin is online from, or any private/local address (those usually mean `TRUST_PROXY` isn't set for a proxy or tunnel in front of the server). Bans and unbans appear in the Admin Log.

A banned address can't reach the Admin Panel, so if a ban ever locks the wrong people out, **stop the server** and run `node unban-ip.js` to list the bans, `node unban-ip.js <address>` to lift one, or `node unban-ip.js --all`.

### Your data: saves, backups and restoring
Everything is stored in `coup.db`. The server keeps it in memory and saves it to disk safely:

- A save is written to a temporary file first and swapped in with a single rename, so if the server is killed or the power fails mid-save, `coup.db` is still the previous complete file. (Older versions overwrote the file in place, which could leave it truncated and unusable.)
- Changes are batched: many changes within a moment become one write, within about 5 seconds at most. Accounts, passwords and bans are written immediately. Stopping the server normally (Ctrl+C, a service or container stop) saves anything pending first. Only a hard kill or a power cut can lose the last few seconds of non-critical changes.
- A rolling set of backups is kept in the `backups` folder (default: one per hour, newest 48; see `DB_BACKUP_*` in `_env.example`).
- If `coup.db` is ever damaged, the server **refuses to start** and says so, rather than creating an empty database over it. **To restore:** stop the server, copy the newest file from `backups` over `coup.db`, start again.
- Only one copy of the server can use a database at a time, and `make-admin.js` won't run while it is running; this is tracked in `coup.db.lock`. If the server was killed and a stale lock remains, it is detected and ignored.
- `query.js` is read-only and safe to run while the server is up (what it shows can be a few seconds behind).
- **Keep these out of git and out of anything public:** `.env`, `.jwt-secret`, `coup.db`, `coup.db.lock`, `coup.db.tmp` and the `backups` folder (they contain password hashes and email addresses). A ready-made `_gitignore` is provided; rename it to `.gitignore`.

## Customization
### Updating Cards
You can add in more folders for your own custom cards. Simply create a folder in `CoupJS/public/images/cards/` and name it whatever you like. Inside that folder, include a PNG of each character, as well as one for the back:

| Image name | Actual card |
|---|---|
| `ambassador.png` | Ambassador |
| `assassin.png` | Assassin |
| `back.png` | Card back / face down card |
| `captain.png` | Captain |
| `contessa.png` | Contessa |
| `duke.png` | Duke |
| `inquisitor.png` | Inquisitor |

If you don't have one of these cards available, it will fallback to the equivalent image in the default set.

### Updating Sounds
Similar to cards above, you can add in more folders for your own custom sounds. Create a folder in `CoupJS/public/sounds` and name it whatever you like. Inside it, include an MP3 file of the following:

| Sound name | When it plays |
|---|---|
| `action.mp3` | Any action is taken |
| `block.mp3` | Someone declares a block |
| `challenge.mp3` | Someone issues a challenge |
| `coins.mp3` | Coins are gained |
| `countdown.mp3` | 3-2-1 countdown before the game starts |
| `deal.mp3` | Cards dealt at game start |
| `eliminate.mp3` | A player is fully eliminated |
| `fail.mp3` | A challenge fails / bluff caught |
| `gameover.mp3` | Everyone else's end-game sound |
| `lose-influence.mp3` | Plays alongside `reveal.mp3` |
| `notification.mp3` | General notification blip |
| `reveal.mp3` | A player reveals/loses a card |
| `success.mp3` | An action/claim succeeds |
| `tick.mp3` | Countdown-timer ticks (last 3 seconds of a decision) |
| `victory.mp3` | Winner's end-game sound |
| `your-turn.mp3` | It becomes your turn |

If you don't have one of these sounds available, the equivalent sound from the default set will play instead. If there's no equivalent sound there, then it will use a syntheized tone as its last ditch effort to play a sound.

You can dictate an icon for the sound pack by putting a PNG file at `CoupJS/public/images/sound-icons`; if the name of that file matches exactly with a sound pack, it will be the icon for it.
