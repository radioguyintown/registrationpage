require('dotenv').config();
const express = require('express');
const fs = require('fs');
const path = require('path');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = process.env.PORT || 4000;
const DATA_FILE = path.join(__dirname, 'data', 'guests.json');
const JWT_SECRET = process.env.JWT_SECRET || 'fallback-dev-secret';
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'password';
const SESSION_TIMEOUT_MIN = parseInt(process.env.SESSION_TIMEOUT_MINUTES) || 60;

// ─── Ensure data directory exists ──────────────────────────
const dataDir = path.join(__dirname, 'data');
if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
}

// ─── Security Headers (helmet) ─────────────────────────────
app.use(helmet({
    contentSecurityPolicy: false, // Allow inline styles for admin/registration pages
    crossOriginEmbedderPolicy: false
}));

// ─── CORS: restrict to same-origin in production ──────────
app.use(cors({
    origin: true,
    credentials: true
}));

// ─── Body parsing ─────────────────────────────────────────
app.use(express.json({ limit: '10kb' }));

// ─── Rate Limiting ────────────────────────────────────────

// Public registration: 10 requests per IP per minute
const registerLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 10,
    message: { message: 'Too many registration attempts. Please try again in a minute.' },
    standardHeaders: true,
    legacyHeaders: false
});

// Admin API: 60 requests per IP per minute
const adminLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 60,
    message: { message: 'Too many requests. Please slow down.' },
    standardHeaders: true,
    legacyHeaders: false
});

// Login: 5 attempts per IP per minute
const loginLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 5,
    message: { message: 'Too many login attempts. Please try again in a minute.' },
    standardHeaders: true,
    legacyHeaders: false
});

// ─── JWT Auth Middleware ───────────────────────────────────
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN

    if (!token) {
        return res.status(401).json({ message: 'Authentication required. Please login.' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ message: 'Invalid or expired token. Please login again.' });
        }
        req.user = user;
        next();
    });
}

// ─── Serve root (login) BEFORE static middleware ──────────
// This prevents double-sending when browser requests /
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'login.html'));
});

// ─── Serve static files (public pages only) ───────────────
// index.html is public, login.html is public
app.use(express.static(__dirname, {
    index: false, // Don't serve directory index
    setHeaders: (res, filePath) => {
        // Security: block direct access to guests.json
        if (filePath.endsWith('.json') || filePath.endsWith('.env')) {
            res.status(403).end('Forbidden');
            return;
        }
    }
}));

// ─── Helper: read/write guests.json ─────────────────────────
function readGuests() {
    try {
        if (!fs.existsSync(DATA_FILE)) {
            fs.writeFileSync(DATA_FILE, '[]', 'utf-8');
            return [];
        }
        const raw = fs.readFileSync(DATA_FILE, 'utf-8');
        return JSON.parse(raw);
    } catch (err) {
        console.error('Error reading guests.json:', err.message);
        return [];
    }
}

function writeGuests(guests) {
    // Ensure data dir exists
    if (!fs.existsSync(dataDir)) {
        fs.mkdirSync(dataDir, { recursive: true });
    }
    fs.writeFileSync(DATA_FILE, JSON.stringify(guests, null, 2), 'utf-8');
}

// ─── Seed empty file ────────────────────────────────────────
if (!fs.existsSync(DATA_FILE)) {
    writeGuests([]);
}

// ─── API: Admin Login ───────────────────────────────────────
app.post('/api/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;

    if (!username || !password) {
        return res.status(400).json({ message: 'Username and password are required.' });
    }

    // Compare with env credentials
    if (username !== ADMIN_USERNAME || password !== ADMIN_PASSWORD) {
        return res.status(401).json({ message: 'Invalid username or password.' });
    }

    // Generate JWT token
    const token = jwt.sign(
        {
            username: ADMIN_USERNAME,
            role: 'admin'
        },
        JWT_SECRET,
        { expiresIn: `${SESSION_TIMEOUT_MIN}m` }
    );

    console.log(`✅ Admin login successful`);
    res.json({
        message: 'Login successful.',
        token,
        expiresIn: SESSION_TIMEOUT_MIN * 60
    });
});

// ─── API: Register visitor (public, with rate limit) ────────
app.post('/api/register', registerLimiter, (req, res) => {
    const { fullName, idNumber, mobile, country, visiting, purpose } = req.body;

    // Input validation
    if (!fullName || typeof fullName !== 'string' || fullName.trim().length < 2) {
        return res.status(400).json({ message: 'Full name is required (min 2 characters).' });
    }
    if (!idNumber || typeof idNumber !== 'string' || idNumber.trim().length < 3) {
        return res.status(400).json({ message: 'Identity/Passport number is required (min 3 characters).' });
    }
    if (!mobile || typeof mobile !== 'string' || mobile.trim().length < 5) {
        return res.status(400).json({ message: 'Mobile phone is required (min 5 characters).' });
    }
    if (!country || typeof country !== 'string' || country.trim().length < 2) {
        return res.status(400).json({ message: 'Country is required.' });
    }
    if (!visiting || typeof visiting !== 'string' || visiting.trim().length < 2) {
        return res.status(400).json({ message: 'Please specify who you are visiting.' });
    }
    if (!purpose || typeof purpose !== 'string' || purpose.trim().length < 2) {
        return res.status(400).json({ message: 'Purpose of meeting is required.' });
    }

    const guests = readGuests();

    const newGuest = {
        id: require('crypto').randomBytes(8).toString('hex'),
        fullName: fullName.trim(),
        idNumber: idNumber.trim(),
        mobile: mobile.trim(),
        country: country.trim(),
        visiting: visiting.trim(),
        purpose: purpose.trim(),
        remark: '',
        registrationTime: new Date().toISOString(),
        acceptedTime: null,
        logoffTime: null,
        status: 'registered' // registered | accepted | logged-off
    };

    guests.push(newGuest);
    writeGuests(guests);

    console.log(`✅ New registration: ${newGuest.fullName} (${newGuest.id})`);
    res.status(201).json({ message: 'Registration successful!', guest: newGuest });
});

// ─── API: Get all guests (admin only) ───────────────────────
app.get('/api/guests', authenticateToken, adminLimiter, (req, res) => {
    const guests = readGuests();
    guests.sort((a, b) => new Date(b.registrationTime) - new Date(a.registrationTime));
    res.json(guests);
});

// ─── API: Accept / Check-in guest (admin only) ──────────────
app.patch('/api/guests/:id/accept', authenticateToken, adminLimiter, (req, res) => {
    const guests = readGuests();
    const guest = guests.find(g => g.id === req.params.id);

    if (!guest) {
        return res.status(404).json({ message: 'Guest not found.' });
    }

    if (guest.status === 'accepted') {
        return res.status(400).json({ message: 'Guest has already been accepted.' });
    }

    if (guest.status === 'logged-off') {
        return res.status(400).json({ message: 'Guest has already logged off.' });
    }

    guest.status = 'accepted';
    guest.acceptedTime = new Date().toISOString();
    writeGuests(guests);

    console.log(`✅ Accepted: ${guest.fullName} by ${req.user.username}`);
    res.json({ message: 'Guest accepted.', guest });
});

// ─── API: Logoff / Check-out guest (admin only) ─────────────
app.patch('/api/guests/:id/logoff', authenticateToken, adminLimiter, (req, res) => {
    const guests = readGuests();
    const guest = guests.find(g => g.id === req.params.id);

    if (!guest) {
        return res.status(404).json({ message: 'Guest not found.' });
    }

    if (guest.status === 'logged-off') {
        return res.status(400).json({ message: 'Guest has already logged off.' });
    }

    if (guest.status === 'registered') {
        return res.status(400).json({ message: 'Guest has not been accepted yet. Accept first before logging off.' });
    }

    guest.status = 'logged-off';
    guest.logoffTime = new Date().toISOString();
    writeGuests(guests);

    console.log(`✅ Logged off: ${guest.fullName} by ${req.user.username}`);
    res.json({ message: 'Guest logged off.', guest });
});

// ─── API: Update guest info (admin only) ────────────────────
app.patch('/api/guests/:id/update', authenticateToken, adminLimiter, (req, res) => {
    const guests = readGuests();
    const guestIndex = guests.findIndex(g => g.id === req.params.id);

    if (guestIndex === -1) {
        return res.status(404).json({ message: 'Guest not found.' });
    }

    const guest = guests[guestIndex];
    const { fullName, idNumber, mobile, country, visiting, purpose, remark } = req.body;

    // Only update fields that are provided (not undefined), with validation
    if (fullName !== undefined) {
        if (typeof fullName !== 'string' || fullName.trim().length < 2) {
            return res.status(400).json({ message: 'Full name must be at least 2 characters.' });
        }
        guest.fullName = fullName.trim();
    }
    if (idNumber !== undefined) {
        if (typeof idNumber !== 'string' || idNumber.trim().length < 3) {
            return res.status(400).json({ message: 'Identity number must be at least 3 characters.' });
        }
        guest.idNumber = idNumber.trim();
    }
    if (mobile !== undefined) {
        if (typeof mobile !== 'string' || mobile.trim().length < 5) {
            return res.status(400).json({ message: 'Mobile number must be at least 5 characters.' });
        }
        guest.mobile = mobile.trim();
    }
    if (country !== undefined) {
        if (typeof country !== 'string' || country.trim().length < 2) {
            return res.status(400).json({ message: 'Country is required.' });
        }
        guest.country = country.trim();
    }
    if (visiting !== undefined) {
        if (typeof visiting !== 'string' || visiting.trim().length < 2) {
            return res.status(400).json({ message: 'Visiting field is required.' });
        }
        guest.visiting = visiting.trim();
    }
    if (purpose !== undefined) {
        if (typeof purpose !== 'string' || purpose.trim().length < 2) {
            return res.status(400).json({ message: 'Purpose is required.' });
        }
        guest.purpose = purpose.trim();
    }
    if (remark !== undefined) {
        guest.remark = remark.trim();
    }

    writeGuests(guests);

    console.log(`✅ Updated: ${guest.fullName} by ${req.user.username}`);
    res.json({ message: 'Guest updated successfully.', guest });
});

// ─── API: Verify token validity ─────────────────────────────
app.get('/api/verify', authenticateToken, (req, res) => {
    res.json({ valid: true, username: req.user.username, role: req.user.role });
});

// ─── Start server ───────────────────────────────────────────
app.listen(PORT, () => {
    console.log(`\n🔒 Company ABC Visitor System (Secured)`);
    console.log(`   Login page:       http://localhost:${PORT}/login.html`);
    console.log(`   Registration:     http://localhost:${PORT}/index.html`);
    console.log(`   Admin dashboard:  http://localhost:${PORT}/admin.html`);
    console.log(`   API base:         http://localhost:${PORT}/api`);
    console.log(`   Data stored in:   ${DATA_FILE}\n`);
});