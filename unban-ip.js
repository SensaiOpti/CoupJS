// unban-ip.js - lift IP bans from the command line.
//
// Use this if an IP ban ever locks the wrong people (or you) out, since a banned address can't
// reach the Admin Panel to undo it.
//
//   node unban-ip.js                  list the banned addresses
//   node unban-ip.js 203.0.113.7      lift the ban on that address
//   node unban-ip.js --all            lift every IP ban
//
// STOP THE SERVER FIRST (Ctrl+C in the window running "npm start"), run this, then start it again.
// The running server keeps its own copy of the data in memory and would silently overwrite the change.
const net = require('net');
const db = require('./database');

function normalizeIp(ip) {
  let value = String(ip || '').trim().toLowerCase();
  if (value.startsWith('::ffff:') && net.isIPv4(value.slice(7))) value = value.slice(7);
  return value;
}
// The same visitor can be stored as "1.2.3.4" or "::ffff:1.2.3.4"
function ipVariants(ip) {
  const normalized = normalizeIp(ip);
  const variants = new Set([String(ip).trim(), normalized]);
  if (net.isIPv4(normalized)) variants.add('::ffff:' + normalized);
  return Array.from(variants).filter(Boolean);
}

async function main() {
  if (db.isServerRunning()) {
    console.log('The game server is running. Stop it first (Ctrl+C in the window running "npm start"), run this again, then start the server.');
    process.exit(1);
  }
  await db.initDatabase();

  const banned = db.prepare('SELECT ip_address, reason, banned_at FROM banned_ips ORDER BY banned_at DESC').all();
  const target = process.argv[2];

  if (!target) {
    if (banned.length === 0) {
      console.log('No IP addresses are banned.');
    } else {
      console.log(`${banned.length} banned IP address${banned.length === 1 ? '' : 'es'}:\n`);
      banned.forEach(row => console.log(`  ${row.ip_address}   (${row.banned_at})   ${row.reason || ''}`));
      console.log('\nTo lift one:  node unban-ip.js <address>      To lift all:  node unban-ip.js --all');
    }
    process.exit(0);
  }

  let toLift;
  if (target === '--all') {
    toLift = banned.map(row => row.ip_address);
  } else {
    const ip = normalizeIp(target);
    if (!net.isIP(ip)) {
      console.log(`'${target}' is not a valid IP address.`);
      process.exit(1);
    }
    const variants = ipVariants(ip);
    toLift = banned.filter(row => variants.includes(row.ip_address)).map(row => row.ip_address);
    if (toLift.length === 0) {
      console.log(`${ip} is not banned.`);
      process.exit(0);
    }
  }

  toLift.forEach(ip => {
    db.prepare('DELETE FROM banned_ips WHERE ip_address = ?').run(ip);
    db.prepare("INSERT INTO ip_ban_log (ip_address, action_type, moderator_user_id, reason) VALUES (?, 'ip_unban', NULL, ?)")
      .run(ip, 'Lifted from the server console (unban-ip.js)');
    console.log(`Lifted the ban on ${ip}`);
  });
  db.saveDatabaseNow();
  process.exit(0);
}

main().catch(error => { console.error(error); process.exit(1); });
