const fs = require('fs');
const path = require('path');
const initSqlJs = require('sql.js');

let db = null;
const dbPath = path.join(__dirname, 'coup.db');
const tmpPath = dbPath + '.tmp';
const lockPath = dbPath + '.lock';
const BACKUP_DIR = path.join(__dirname, 'backups');

// --- How the database is stored -------------------------------------------------
// The whole database lives in memory and is written out to coup.db. Three rules keep
// that file safe:
//  1. A save never overwrites coup.db directly. The new copy is written to a temp file,
//     forced to disk, and only then swapped in with a single rename. If the server is
//     killed or the power goes out half way, coup.db is still the previous, complete
//     file. (It used to be overwritten in place, so a badly timed stop left a truncated,
//     unusable file.)
//  2. Saves are batched: many changes within a moment become ONE write, at most about
//     5 seconds after the first of them. The file keeps growing with every game played,
//     and rewriting all of it on every login froze the server while it happened.
//     Changes to accounts and passwords are written immediately.
//  3. A rolling set of backups is kept in the "backups" folder (see below).
// Stopping normally (Ctrl+C, SIGTERM, process exit) writes any pending changes first.
// Only a hard kill or power cut can lose the last few seconds of changes.
function envNumber(name, fallback, { allowZero = false } = {}) {
  const value = parseFloat(process.env[name]);
  if (!Number.isFinite(value)) return fallback;
  return (value > 0 || (allowZero && value === 0)) ? value : fallback;
}
const SAVE_DELAY_MS = 750;
const SAVE_MAX_DELAY_MS = 5000;
const BACKUP_INTERVAL_MS = envNumber('DB_BACKUP_INTERVAL_MINUTES', 60) * 60 * 1000;
const BACKUP_KEEP = envNumber('DB_BACKUP_KEEP', 48, { allowZero: true }); // 0 turns backups off

let readOnly = false;      // look-but-don't-touch mode (query.js)
let dirty = false;         // changes in memory not yet on disk
let saveTimer = null;
let firstDirtyAt = 0;
let lastBackupAt = 0;
let lockHeld = false;

// --- Lock: one copy of the server per database, and no scripts changing it underneath ---
function isPidAlive(pid) {
  try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; }
}
function readLockPid() {
  try { return parseInt(fs.readFileSync(lockPath, 'utf8'), 10) || null; } catch (error) { return null; }
}
function isServerRunning() {
  const pid = readLockPid();
  return !!pid && pid !== process.pid && isPidAlive(pid);
}
function acquireLock() {
  const pid = readLockPid();
  if (pid && pid !== process.pid && isPidAlive(pid)) {
    throw new Error(`Another copy of the server (process ${pid}) is already using this database. Two copies would overwrite each other's changes, so this one will not start. Stop the other one first. (If you are sure nothing else is running, delete ${lockPath}.)`);
  }
  fs.writeFileSync(lockPath, String(process.pid));
  lockHeld = true;
}
function releaseLock() {
  if (!lockHeld) return;
  lockHeld = false;
  try { if (readLockPid() === process.pid) fs.unlinkSync(lockPath); } catch (error) { /* already gone */ }
}

// --- Backups ---
function listBackups() {
  try {
    return fs.readdirSync(BACKUP_DIR).filter(name => /^coup-\d{8}-\d{6}\.db$/.test(name)).sort().reverse(); // newest first
  } catch (error) { return []; }
}
function newestBackupTime() {
  const newest = listBackups()[0];
  if (!newest) return 0;
  try { return fs.statSync(path.join(BACKUP_DIR, newest)).mtimeMs; } catch (error) { return 0; }
}
function maybeBackup() {
  if (readOnly || BACKUP_KEEP === 0 || !fs.existsSync(dbPath)) return;
  const now = Date.now();
  if (now - lastBackupAt < BACKUP_INTERVAL_MS) return;
  try {
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
    const stamp = new Date(now).toISOString().replace(/[-:]/g, '').replace(/\..*$/, '').replace('T', '-'); // 20250131-142501
    fs.copyFileSync(dbPath, path.join(BACKUP_DIR, `coup-${stamp}.db`));
    lastBackupAt = now;
    listBackups().slice(BACKUP_KEEP).forEach(old => { try { fs.unlinkSync(path.join(BACKUP_DIR, old)); } catch (error) { /* ignore */ } });
  } catch (error) {
    console.error('Could not make a database backup:', error.message);
  }
}

function damagedMessage(reason) {
  const newest = listBackups()[0];
  return `The database file (${dbPath}) is damaged: ${reason}.\n` +
    `   The server has NOT changed or replaced it.\n` +
    `   To restore: stop the server, copy ${newest ? `the newest backup (backups/${newest})` : 'a backup (there are none yet)'} over coup.db, then start again.`;
}

// Initialize database.
//   options.lock     - used by the game server: claim the database (refuse to start if another copy has it)
//   options.readOnly - used by query.js: never writes anything
async function initDatabase(options = {}) {
  readOnly = options.readOnly === true;
  const SQL = await initSqlJs();

  if (!readOnly) {
    if (options.lock) acquireLock();
    // A leftover temp file means the server stopped in the middle of a save. coup.db itself
    // was never touched (saves go to the temp file first), so the unfinished copy is discarded.
    if (fs.existsSync(tmpPath)) {
      try {
        fs.unlinkSync(tmpPath);
        console.log('Removed an unfinished save left by an interrupted shutdown (your database was not affected)');
      } catch (error) { /* ignore */ }
    }
  }

  // Load existing database or create new one
  if (fs.existsSync(dbPath)) {
    const buffer = fs.readFileSync(dbPath);
    try {
      db = new SQL.Database(buffer);
      const verdict = db.exec('PRAGMA quick_check')[0]?.values?.[0]?.[0];
      if (verdict !== 'ok') throw new Error(String(verdict));
    } catch (error) {
      db = null;
      throw new Error(damagedMessage(error.message));
    }
    console.log('Database loaded from file');
    if (!readOnly) {
      lastBackupAt = newestBackupTime();
      maybeBackup(); // a copy of the file as it was before this run touches it (at most one per backup interval)
    }
  } else {
    db = new SQL.Database();
    console.log('New database created');
    if (listBackups().length > 0) {
      console.warn('⚠️  There is no coup.db, but there ARE backups in the "backups" folder. Starting with an empty database. To restore instead, stop the server and copy the newest backup over coup.db.');
    }
  }

  // Create tables
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      email TEXT,
      display_name TEXT NOT NULL,
      deck_preference TEXT DEFAULT 'default',
      sound_preference TEXT DEFAULT 'default',
      reset_token_hash TEXT DEFAULT NULL,
      reset_token_expires DATETIME DEFAULT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      last_login DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);
  
  // Add deck_preference column if it doesn't exist (for existing databases)
  try {
    db.run(`ALTER TABLE users ADD COLUMN deck_preference TEXT DEFAULT 'default'`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  // Add sound_preference column if it doesn't exist (for existing databases)
  try {
    db.run(`ALTER TABLE users ADD COLUMN sound_preference TEXT DEFAULT 'default'`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  // Add privacy_settings column if it doesn't exist
  try {
    db.run(`ALTER TABLE users ADD COLUMN privacy_settings TEXT DEFAULT '{}'`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  // Add bio column if it doesn't exist
  try {
    db.run(`ALTER TABLE users ADD COLUMN bio TEXT DEFAULT ''`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  // Add profanity_filter column if it doesn't exist
  try {
    db.run(`ALTER TABLE users ADD COLUMN profanity_filter INTEGER DEFAULT 0`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  // Add avatar column if it doesn't exist
  try {
    db.run(`ALTER TABLE users ADD COLUMN avatar TEXT DEFAULT '👤'`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  // Add moderation columns if they don't exist
  try {
    db.run(`ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  try {
    db.run(`ALTER TABLE users ADD COLUMN banned INTEGER DEFAULT 0`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  try {
    db.run(`ALTER TABLE users ADD COLUMN timeout_until DATETIME DEFAULT NULL`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  try {
    db.run(`ALTER TABLE users ADD COLUMN reset_token_hash TEXT DEFAULT NULL`);
  } catch (e) {
    // Column already exists, ignore
  }
  
  try {
    db.run(`ALTER TABLE users ADD COLUMN reset_token_expires DATETIME DEFAULT NULL`);
  } catch (e) {
    // Column already exists, ignore
  }

  // Bumped on every password change (self-service or admin-initiated) and
  // embedded in each JWT at sign time - lets verifyToken() reject tokens
  // issued before the most recent password change, since JWTs are otherwise
  // self-contained and stay valid for their full lifetime regardless of
  // what happens to the account afterward.
  try {
    db.run(`ALTER TABLE users ADD COLUMN token_version INTEGER DEFAULT 0`);
  } catch (e) {
    // Column already exists, ignore
  }

  // Email verification. `email` is the address of record; it is only used for password reset
  // once `email_verified` is 1. A new or changed address waits in `pending_email` until its owner
  // clicks the emailed link (only the hash of the link's token is stored).
  [
    `ALTER TABLE users ADD COLUMN email_verified INTEGER DEFAULT 0`,
    `ALTER TABLE users ADD COLUMN pending_email TEXT DEFAULT NULL`,
    `ALTER TABLE users ADD COLUMN email_token_hash TEXT DEFAULT NULL`,
    `ALTER TABLE users ADD COLUMN email_token_expires DATETIME DEFAULT NULL`
  ].forEach(statement => {
    try { db.run(statement); } catch (e) { /* column already exists, ignore */ }
  });
  // One account per VERIFIED address. (Unverified claims can overlap - nobody is blocked from an
  // address just because someone else typed it in.)
  try {
    db.run(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_verified_email ON users(email COLLATE NOCASE) WHERE email_verified = 1`);
  } catch (e) {
    console.error('Could not create the verified-email index:', e.message);
  }

  db.run(`
    CREATE TABLE IF NOT EXISTS user_stats (
      user_id INTEGER PRIMARY KEY,
      games_played INTEGER DEFAULT 0,
      games_won INTEGER DEFAULT 0,
      elo_rating INTEGER DEFAULT 1200,
      
      -- Core stats
      coins_earned INTEGER DEFAULT 0,
      coins_spent INTEGER DEFAULT 0,
      coins_lost INTEGER DEFAULT 0,
      coins_stolen INTEGER DEFAULT 0,
      influences_lost INTEGER DEFAULT 0,
      income_taken INTEGER DEFAULT 0,
      coups_enacted INTEGER DEFAULT 0,
      players_eliminated INTEGER DEFAULT 0,
      
      -- Challenge/Bluff stats
      successful_challenges INTEGER DEFAULT 0,
      failed_challenges INTEGER DEFAULT 0,
      claims_defended INTEGER DEFAULT 0,
      bluffs_caught INTEGER DEFAULT 0,
      bluffs_succeeded INTEGER DEFAULT 0,
      
      -- Action-specific stats
      tax_succeeded INTEGER DEFAULT 0,
      tax_failed INTEGER DEFAULT 0,
      foreignaid_accepted INTEGER DEFAULT 0,
      foreignaid_denied INTEGER DEFAULT 0,
      foreignaidblock_succeeded INTEGER DEFAULT 0,
      foreignaidblock_failed INTEGER DEFAULT 0,
      steals_succeeded INTEGER DEFAULT 0,
      steals_blocked INTEGER DEFAULT 0,
      
      -- Assassination stats
      assassinations_succeeded INTEGER DEFAULT 0,
      assassinations_failed INTEGER DEFAULT 0,
      contessa_succeeded INTEGER DEFAULT 0,
      contessa_failed INTEGER DEFAULT 0,
      
      -- Exchange/Examine stats
      influence_exchanged INTEGER DEFAULT 0,
      influence_examined INTEGER DEFAULT 0,
      influence_forced INTEGER DEFAULT 0,
      
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);

  // Add steals_succeeded column if it doesn't exist (for existing databases)
  try {
    db.run(`ALTER TABLE user_stats ADD COLUMN steals_succeeded INTEGER DEFAULT 0`);
  } catch (e) {
    // Column already exists, ignore
  }

  db.run(`
    CREATE TABLE IF NOT EXISTS game_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      room_code TEXT NOT NULL,
      winner_user_id INTEGER,
      player_data TEXT NOT NULL,
      game_settings TEXT NOT NULL,
      started_at DATETIME NOT NULL,
      ended_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      duration_seconds INTEGER,
      FOREIGN KEY (winner_user_id) REFERENCES users(id) ON DELETE SET NULL
    );
  `);

  db.run(`CREATE INDEX IF NOT EXISTS idx_username ON users(username);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_elo_rating ON user_stats(elo_rating DESC);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_game_history_date ON game_history(ended_at DESC);`);

  db.run(`
    CREATE TABLE IF NOT EXISTS achievement_unlocks (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      achievement_id TEXT NOT NULL,
      unlocked_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(user_id, achievement_id),
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );
  `);
  db.run(`CREATE INDEX IF NOT EXISTS idx_achievement_unlocks ON achievement_unlocks(user_id);`);

  db.run(`
    CREATE TABLE IF NOT EXISTS moderation_actions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      target_user_id INTEGER NOT NULL,
      moderator_user_id INTEGER NOT NULL,
      action_type TEXT NOT NULL,
      reason TEXT,
      duration_hours INTEGER,
      expires_at DATETIME,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (target_user_id) REFERENCES users(id) ON DELETE CASCADE,
      FOREIGN KEY (moderator_user_id) REFERENCES users(id) ON DELETE SET NULL
    );
  `);
  db.run(`CREATE INDEX IF NOT EXISTS idx_moderation_actions_target ON moderation_actions(target_user_id);`);
  db.run(`CREATE INDEX IF NOT EXISTS idx_moderation_actions_date ON moderation_actions(created_at DESC);`);

  db.run(`
    CREATE TABLE IF NOT EXISTS banned_ips (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ip_address TEXT NOT NULL UNIQUE,
      reason TEXT,
      banned_by INTEGER,
      banned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (banned_by) REFERENCES users(id) ON DELETE SET NULL
    );
  `);
  db.run(`CREATE INDEX IF NOT EXISTS idx_banned_ips_address ON banned_ips(ip_address);`);

  // IP bans and unbans have no target user, so they get their own log (shown in the Admin Log).
  // moderator_user_id is NULL for actions taken from the server console (unban-ip.js).
  db.run(`
    CREATE TABLE IF NOT EXISTS ip_ban_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      ip_address TEXT NOT NULL,
      action_type TEXT NOT NULL,
      moderator_user_id INTEGER,
      reason TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);
  db.run(`CREATE INDEX IF NOT EXISTS idx_ip_ban_log_date ON ip_ban_log(created_at DESC);`);

  console.log('Database initialized successfully');
  saveDatabaseNow();
}

// Write the database to disk now (atomically - see the notes at the top of this file)
function writeDatabaseFile() {
  const data = Buffer.from(db.export());
  const fd = fs.openSync(tmpPath, 'w');
  try {
    fs.writeSync(fd, data, 0, data.length, 0);
    fs.fsyncSync(fd); // make sure it is really on disk before it replaces the good file
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, dbPath);
}

// Save right now. Used for things that must not be lost (accounts, passwords, bans) and on shutdown.
function saveDatabaseNow() {
  if (!db || readOnly) return;
  if (saveTimer) { clearTimeout(saveTimer); saveTimer = null; }
  dirty = false;
  firstDirtyAt = 0;
  try {
    writeDatabaseFile();
  } catch (error) {
    console.error('Could not save the database (will keep trying):', error.message);
    dirty = true;
    saveTimer = setTimeout(saveDatabaseNow, 5000);
    saveTimer.unref();
    return;
  }
  maybeBackup();
}

// Save soon. Many calls close together become one write.
function saveDatabase() {
  if (!db || readOnly) return;
  dirty = true;
  const now = Date.now();
  if (!firstDirtyAt) firstDirtyAt = now;
  if (saveTimer) clearTimeout(saveTimer);
  const wait = Math.max(0, Math.min(SAVE_DELAY_MS, firstDirtyAt + SAVE_MAX_DELAY_MS - now));
  saveTimer = setTimeout(saveDatabaseNow, wait);
  saveTimer.unref(); // never keeps a script alive; the exit hook below covers it
}

// Anything still waiting to be written goes to disk as the process ends normally.
process.on('exit', () => {
  try {
    if (dirty && db && !readOnly) writeDatabaseFile();
  } catch (error) {
    console.error('Final database save failed:', error.message);
  }
  releaseLock();
});

// Wrapper functions for prepared statements
function prepare(sql) {
  return {
    run: function(...params) {
      const stmt = db.prepare(sql);
      stmt.bind(params);
      stmt.step();
      
      // Get last insert rowid
      let lastId = 0;
      try {
        const result = db.exec("SELECT last_insert_rowid() as id");
        if (result && result[0] && result[0].values && result[0].values[0]) {
          lastId = result[0].values[0][0];
        }
      } catch (e) {
        console.error('Error getting last insert rowid:', e);
      }
      
      const info = {
        changes: db.getRowsModified(),
        lastInsertRowid: lastId
      };
      stmt.free();
      return info;
    },
    get: function(...params) {
      const stmt = db.prepare(sql);
      stmt.bind(params);
      let result = null;
      if (stmt.step()) {
        const columns = stmt.getColumnNames();
        const values = stmt.get();
        result = {};
        columns.forEach((col, idx) => {
          result[col] = values[idx];
        });
      }
      stmt.free();
      return result;
    },
    all: function(...params) {
      const results = [];
      const stmt = db.prepare(sql);
      stmt.bind(params);
      while (stmt.step()) {
        const columns = stmt.getColumnNames();
        const values = stmt.get();
        const row = {};
        columns.forEach((col, idx) => {
          row[col] = values[idx];
        });
        results.push(row);
      }
      stmt.free();
      return results;
    }
  };
}

// Transaction wrapper
function transaction(fn) {
  return function(...args) {
    let transactionStarted = false;
    try {
      db.run('BEGIN TRANSACTION');
      transactionStarted = true;
      const result = fn(...args);
      db.run('COMMIT');
      saveDatabase();
      return result;
    } catch (error) {
      if (transactionStarted) {
        try {
          db.run('ROLLBACK');
        } catch (rollbackError) {
          console.error('Rollback error:', rollbackError);
        }
      }
      throw error;
    }
  };
}

// Export database interface
module.exports = {
  initDatabase,
  prepare,
  transaction,
  saveDatabase,
  saveDatabaseNow,
  isServerRunning,
  get db() { return db; }
};
