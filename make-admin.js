const db = require('./database');

async function makeAdmin(username) {
  // The running server keeps its own copy of the data in memory and saves it over the file,
  // which silently undoes anything this script does. So the server must be stopped first.
  if (db.isServerRunning()) {
    console.log('The game server is running. Stop it first (Ctrl+C in the window running "npm start"), run this again, then start the server.');
    process.exit(1);
  }
  await db.initDatabase();
  
  const user = db.prepare('SELECT id, username, role FROM users WHERE username = ?').get(username);
  
  if (!user) {
    console.log(`User '${username}' not found`);
    return;
  }
  
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run('admin', user.id);
  db.saveDatabaseNow();
  
  console.log(`✓ ${username} is now an admin!`);
  process.exit(0);
}

// Give the username on the command line:   node make-admin.js yourname
// (or replace the text below with it)
makeAdmin(process.argv[2] || 'your_username_here');

// To run this, STOP the server, open the terminal and run:
// node make-admin.js yourname