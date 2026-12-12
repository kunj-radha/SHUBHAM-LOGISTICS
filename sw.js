const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(express.json());
app.use(cors());
app.use(express.static(path.join(__dirname, 'public')));

const SECRET_KEY = "SHUBHAM_LOGISTICS_NAGPUR_2026_PRIVATE_KEY";
const DB_PATH = path.join(__dirname, 'shubham_tms.db');
const BACKUP_DIR = path.join(__dirname, 'backups');

// Ensure backup folder exists
if (!fs.existsSync(BACKUP_DIR)) {
    fs.mkdirSync(BACKUP_DIR);
}

const db = new sqlite3.Database(DB_PATH);

// Database Setup
db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        role TEXT
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS lr_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        lr_no TEXT UNIQUE NOT NULL,
        date TEXT NOT NULL,
        consignor TEXT NOT NULL,
        consignee TEXT NOT NULL,
        from_city TEXT NOT NULL,
        to_city TEXT NOT NULL,
        vehicle_no TEXT NOT NULL,
        material TEXT,
        weight TEXT,
        freight_amount REAL DEFAULT 0,
        payment_mode TEXT,
        pod_status TEXT DEFAULT 'Pending',
        pod_remark TEXT DEFAULT '',
        created_by TEXT,
        last_edited_by TEXT
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS trips (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        lr_no TEXT NOT NULL,
        vehicle_no TEXT NOT NULL,
        driver_name TEXT,
        truck_hire_amount REAL DEFAULT 0,
        diesel_expense REAL DEFAULT 0,
        advance_paid REAL DEFAULT 0,
        toll_bhatta REAL DEFAULT 0,
        created_by TEXT
    )`);

    const ownerPass = bcrypt.hashSync('owner123', 10);
    const staffPass = bcrypt.hashSync('staff123', 10);
    db.run(`INSERT OR IGNORE INTO users (username, password, role) VALUES ('owner', ?, 'OWNER')`, [ownerPass]);
    db.run(`INSERT OR IGNORE INTO users (username, password, role) VALUES ('staff', ?, 'STAFF')`, [staffPass]);
});

// Automatic Daily Backup Function (Checks every hour, takes 1 backup per day)
function runAutoBackup() {
    const today = new Date().toISOString().split('T')[0];
    const backupFile = path.join(BACKUP_DIR, `shubham_backup_${today}.db`);
    if (!fs.existsSync(backupFile) && fs.existsSync(DB_PATH)) {
        fs.copyFileSync(DB_PATH, backupFile);
        console.log(`[AUTO BACKUP] Saved: ${backupFile}`);
    }
}
setInterval(runAutoBackup, 60 * 60 * 1000); // Runs every hour
runAutoBackup(); // Also run on server start

function authenticate(req, res, next) {
    const token = req.headers['authorization'];
    if (!token) return res.status(401).json({ error: "Login zaroori hai" });
    jwt.verify(token, SECRET_KEY, (err, user) => {
        if (err) return res.status(403).json({ error: "Session expire ho gaya, dobara login karein" });
        req.user = user;
        next();
    });
}

// Login API
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: "Username aur Password dalein" });

    db.get(`SELECT * FROM users WHERE username = ?`, [username.trim()], (err, user) => {
        if (err || !user || !bcrypt.compareSync(password, user.password)) {
            return res.status(400).json({ error: "Galat Username ya Password" });
        }
        const token = jwt.sign({ id: user.id, username: user.username, role: user.role }, SECRET_KEY, { expiresIn: '24h' });
        res.json({ token, role: user.role, username: user.username });
    });
});

// Change Password API (Owner Only)
app.post('/api/change-password', authenticate, (req, res) => {
    if (req.user.role !== 'OWNER') return res.status(403).json({ error: "Sirf Owner password badal sakta hai" });
    const { target_username, new_password } = req.body;
    if (!target_username || !new_password) return res.status(400).json({ error: "Details adhuri hain" });

    const hashed = bcrypt.hashSync(new_password, 10);
    db.run(`UPDATE users SET password = ? WHERE username = ?`, [hashed, target_username], function(err) {
        if (err || this.changes === 0) return res.status(400).json({ error: "User nahi mila" });
        res.json({ message: `${target_username} ka password update ho gaya!` });
    });
});

// Manual Database Download API (Owner Only)
app.get('/api/download-backup', authenticate, (req, res) => {
    if (req.user.role !== 'OWNER') return res.status(403).json({ error: "Access Denied" });
    const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
    res.download(DB_PATH, `Shubham_Logistics_Backup_${timestamp}.db`);
});

// LR APIs
app.get('/api/lr', authenticate, (req, res) => {
    db.all(`SELECT * FROM lr_entries ORDER BY id DESC`, [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/lr', authenticate, (req, res) => {
    const { lr_no, date, consignor, consignee, from_city, to_city, vehicle_no, material, weight, freight_amount, payment_mode } = req.body;
    if (!lr_no || !date || !consignor || !from_city || !to_city || !vehicle_no) {
        return res.status(400).json({ error: "LR No, Date, Party, Route aur Truck No bharna zaroori hai!" });
    }

    db.run(`INSERT INTO lr_entries (lr_no, date, consignor, consignee, from_city, to_city, vehicle_no, material, weight, freight_amount, payment_mode, created_by) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [lr_no.trim(), date, consignor.trim(), consignee || '-', from_city.trim(), to_city.trim(), vehicle_no.trim().toUpperCase(), material || '-', weight || '-', Number(freight_amount) || 0, payment_mode, req.user.username],
        function(err) {
            if (err) return res.status(400).json({ error: "Yeh LR Number pehle se entry ho chuka hai!" });
            res.json({ message: "LR Entry Save Ho Gayi!" });
        });
});

app.put('/api/lr/:id', authenticate, (req, res) => {
    const { vehicle_no, weight } = req.body;
    if (!vehicle_no) return res.status(400).json({ error: "Truck number khali nahi ho sakta" });
    db.run(`UPDATE lr_entries SET vehicle_no=?, weight=?, last_edited_by=? WHERE id=?`,
        [vehicle_no.trim().toUpperCase(), weight || '-', req.user.username, req.params.id],
        (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ message: "Correction Save Ho Gaya!" });
        });
});

app.delete('/api/lr/:id', authenticate, (req, res) => {
    if (req.user.role !== 'OWNER') return res.status(403).json({ error: "Permission Denied: Staff delete nahi kar sakta!" });
    db.run(`DELETE FROM lr_entries WHERE id = ?`, [req.params.id], (err) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: "LR Delete Kar Diya Gaya!" });
    });
});

// Trip APIs
app.get('/api/trips', authenticate, (req, res) => {
    db.all(`SELECT * FROM trips ORDER BY id DESC`, [], (err, rows) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json(rows || []);
    });
});

app.post('/api/trips', authenticate, (req, res) => {
    const { lr_no, vehicle_no, driver_name, truck_hire_amount, diesel_expense, advance_paid, toll_bhatta } = req.body;
    if (!lr_no || !vehicle_no) return res.status(400).json({ error: "LR No aur Truck No zaroori hai!" });

    db.run(`INSERT INTO trips (lr_no, vehicle_no, driver_name, truck_hire_amount, diesel_expense, advance_paid, toll_bhatta, created_by) 
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [lr_no.trim(), vehicle_no.trim().toUpperCase(), driver_name || '-', Number(truck_hire_amount) || 0, Number(diesel_expense) || 0, Number(advance_paid) || 0, Number(toll_bhatta) || 0, req.user.username],
        (err) => {
            if (err) return res.status(500).json({ error: err.message });
            res.json({ message: "Trip Kharcha Save Ho Gaya!" });
        });
});

app.delete('/api/trips/:id', authenticate, (req, res) => {
    if (req.user.role !== 'OWNER') return res.status(403).json({ error: "Staff delete nahi kar sakta!" });
    db.run(`DELETE FROM trips WHERE id = ?`, [req.params.id], () => res.json({ message: "Trip Deleted!" }));
});

// POD API
app.put('/api/pod/:id', authenticate, (req, res) => {
    const { pod_status, pod_remark } = req.body;
    db.run(`UPDATE lr_entries SET pod_status=?, pod_remark=?, last_edited_by=? WHERE id=?`,
        [pod_status, pod_remark || 'Received', req.user.username, req.params.id],
        () => res.json({ message: "POD Update Ho Gaya!" }));
});

// Owner Report API
app.get('/api/owner-summary', authenticate, (req, res) => {
    if (req.user.role !== 'OWNER') return res.status(403).json({ error: "Unauthorized" });
    db.get(`SELECT SUM(freight_amount) as total_billing FROM lr_entries`, [], (err, lrRow) => {
        db.get(`SELECT SUM(truck_hire_amount + diesel_expense + toll_bhatta) as total_expense FROM trips`, [], (err, tripRow) => {
            const billing = (lrRow && lrRow.total_billing) ? lrRow.total_billing : 0;
            const expense = (tripRow && tripRow.total_expense) ? tripRow.total_expense : 0;
            res.json({ total_billing: billing, total_expense: expense, net_profit: billing - expense });
        });
    });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Shubham Logistics Server running on port ${PORT}`));
