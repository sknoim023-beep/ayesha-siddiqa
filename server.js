require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret_in_production';

// --- Security middleware ---
app.use(helmet());
app.use(
  cors({
    origin: '*', // adjust in production to specific domains
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'PATCH'],
  })
);
app.use(express.json({ limit: '1mb' }));

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // limit each IP
});
app.use('/api/', limiter);

// --- Database setup ---
const dbPath = path.join(__dirname, 'data.db');
const db = new sqlite3.Database(dbPath);

db.serialize(() => {
  // Users for authentication and roles
  db.run(
    `CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin', 'teacher', 'accountant')),
      created_at TEXT NOT NULL
    )`
  );

  // Students
  db.run(
    `CREATE TABLE IF NOT EXISTS students (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      admission_no TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      father_name TEXT,
      mother_name TEXT,
      dob TEXT,
      class TEXT,
      section TEXT,
      address TEXT,
      contact TEXT,
      status TEXT DEFAULT 'active',
      created_at TEXT NOT NULL
    )`
  );

  // Teachers
  db.run(
    `CREATE TABLE IF NOT EXISTS teachers (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      dob TEXT,
      qualification TEXT,
      subject TEXT,
      family_members INTEGER,
      family_condition TEXT,
      address TEXT,
      contact TEXT,
      created_at TEXT NOT NULL
    )`
  );

  // Classes / sections
  db.run(
    `CREATE TABLE IF NOT EXISTS class_sections (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      class_name TEXT NOT NULL,
      section TEXT NOT NULL,
      class_teacher_id INTEGER,
      UNIQUE(class_name, section)
    )`
  );

  // Teacher timetable
  db.run(
    `CREATE TABLE IF NOT EXISTS timetable (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      class_section_id INTEGER NOT NULL,
      teacher_id INTEGER NOT NULL,
      day_of_week TEXT NOT NULL,
      period INTEGER NOT NULL,
      subject TEXT NOT NULL,
      UNIQUE(class_section_id, day_of_week, period)
    )`
  );

  // Attendance (students & teachers)
  db.run(
    `CREATE TABLE IF NOT EXISTS attendance (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      person_type TEXT NOT NULL CHECK(person_type IN ('student', 'teacher')),
      person_id INTEGER NOT NULL,
      date TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('present', 'absent', 'leave', 'late', 'half-day', 'on-duty')),
      UNIQUE(person_type, person_id, date)
    )`
  );

  // Donations
  db.run(
    `CREATE TABLE IF NOT EXISTS donations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      donor_name TEXT NOT NULL,
      contact TEXT,
      pan TEXT,
      amount REAL NOT NULL,
      purpose TEXT,
      mode TEXT,
      date TEXT NOT NULL,
      receipt_number TEXT UNIQUE,
      created_at TEXT NOT NULL
    )`
  );

  // Expenses
  db.run(
    `CREATE TABLE IF NOT EXISTS expenses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      category TEXT NOT NULL,
      amount REAL NOT NULL,
      vendor TEXT,
      description TEXT,
      date TEXT NOT NULL,
      payment_mode TEXT,
      created_at TEXT NOT NULL
    )`
  );

  // Student performance
  db.run(
    `CREATE TABLE IF NOT EXISTS student_performance (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      student_id INTEGER NOT NULL,
      term TEXT NOT NULL,
      subject TEXT NOT NULL,
      marks_obtained REAL NOT NULL,
      max_marks REAL NOT NULL,
      exam_date TEXT,
      UNIQUE(student_id, term, subject)
    )`
  );

  // Seed default admin if none exists
  db.get('SELECT COUNT(*) as count FROM users', (err, row) => {
    if (err) {
      console.error('Error checking users table', err);
      return;
    }
    if (row.count === 0) {
      const password_hash = bcrypt.hashSync('admin123', 10);
      const now = new Date().toISOString();
      db.run(
        'INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)',
        ['admin', password_hash, 'admin', now],
        (insertErr) => {
          if (insertErr) console.error('Error seeding admin user', insertErr);
          else console.log('Seeded default admin user: username=admin, password=admin123');
        }
      );
    }
  });
});

// --- Auth helpers ---
function generateToken(user) {
  return jwt.sign(
    { id: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: '8h' }
  );
}

function authMiddleware(requiredRoles = []) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ message: 'Missing or invalid Authorization header' });
    }
    const token = authHeader.split(' ')[1];
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      if (requiredRoles.length && !requiredRoles.includes(payload.role)) {
        return res.status(403).json({ message: 'Forbidden: insufficient role' });
      }
      req.user = payload;
      next();
    } catch (err) {
      return res.status(401).json({ message: 'Invalid or expired token' });
    }
  };
}

// --- Simple input validation helper ---
function requireFields(body, fields) {
  const missing = fields.filter((f) => body[f] === undefined || body[f] === null || body[f] === '');
  return missing;
}

// --- Auth routes ---
app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ message: 'Username and password are required' });
  }
  db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
    if (err) return res.status(500).json({ message: 'DB error' });
    if (!user) return res.status(401).json({ message: 'Invalid credentials' });
    const valid = bcrypt.compareSync(password, user.password_hash);
    if (!valid) return res.status(401).json({ message: 'Invalid credentials' });
    const token = generateToken(user);
    res.json({ token, role: user.role, username: user.username });
  });
});

// Admin-only: create user (e.g., teacher/accountant logins)
app.post('/api/auth/users', authMiddleware(['admin']), (req, res) => {
  const { username, password, role } = req.body;
  const missing = requireFields(req.body, ['username', 'password', 'role']);
  if (missing.length) {
    return res.status(400).json({ message: `Missing fields: ${missing.join(', ')}` });
  }
  if (!['admin', 'teacher', 'accountant'].includes(role)) {
    return res.status(400).json({ message: 'Invalid role' });
  }
  const password_hash = bcrypt.hashSync(password, 10);
  const now = new Date().toISOString();
  db.run(
    'INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)',
    [username, password_hash, role, now],
    function (err) {
      if (err) {
        if (err.message.includes('UNIQUE')) {
          return res.status(409).json({ message: 'Username already exists' });
        }
        return res.status(500).json({ message: 'DB error' });
      }
      res.status(201).json({ id: this.lastID, username, role });
    }
  );
});

// --- Students CRUD ---
app.get('/api/students', authMiddleware(['admin', 'teacher', 'accountant']), (req, res) => {
  db.all('SELECT * FROM students', [], (err, rows) => {
    if (err) return res.status(500).json({ message: 'DB error' });
    res.json(rows);
  });
});

app.post('/api/students', authMiddleware(['admin']), (req, res) => {
  const required = ['admission_no', 'name'];
  const missing = requireFields(req.body, required);
  if (missing.length) {
    return res.status(400).json({ message: `Missing fields: ${missing.join(', ')}` });
  }
  const {
    admission_no,
    name,
    father_name,
    mother_name,
    dob,
    class: className,
    section,
    address,
    contact,
    status = 'active',
  } = req.body;
  const now = new Date().toISOString();
  db.run(
    `INSERT INTO students (admission_no, name, father_name, mother_name, dob, class, section, address, contact, status, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [admission_no, name, father_name, mother_name, dob, className, section, address, contact, status, now],
    function (err) {
      if (err) {
        if (err.message.includes('UNIQUE')) {
          return res.status(409).json({ message: 'Admission number already exists' });
        }
        return res.status(500).json({ message: 'DB error' });
      }
      res.status(201).json({ id: this.lastID });
    }
  );
});

app.put('/api/students/:id', authMiddleware(['admin']), (req, res) => {
  const id = req.params.id;
  db.get('SELECT * FROM students WHERE id = ?', [id], (err, existing) => {
    if (err) return res.status(500).json({ message: 'DB error' });
    if (!existing) return res.status(404).json({ message: 'Student not found' });

    const updated = {
      admission_no: req.body.admission_no ?? existing.admission_no,
      name: req.body.name ?? existing.name,
      father_name: req.body.father_name ?? existing.father_name,
      mother_name: req.body.mother_name ?? existing.mother_name,
      dob: req.body.dob ?? existing.dob,
      class: req.body.class ?? existing.class,
      section: req.body.section ?? existing.section,
      address: req.body.address ?? existing.address,
      contact: req.body.contact ?? existing.contact,
      status: req.body.status ?? existing.status,
    };

    db.run(
      `UPDATE students
       SET admission_no = ?, name = ?, father_name = ?, mother_name = ?, dob = ?, class = ?, section = ?, address = ?, contact = ?, status = ?
       WHERE id = ?`,
      [
        updated.admission_no,
        updated.name,
        updated.father_name,
        updated.mother_name,
        updated.dob,
        updated.class,
        updated.section,
        updated.address,
        updated.contact,
        updated.status,
        id,
      ],
      function (updateErr) {
        if (updateErr) return res.status(500).json({ message: 'DB error' });
        res.json({ message: 'Updated' });
      }
    );
  });
});

// --- Teachers CRUD ---
app.get('/api/teachers', authMiddleware(['admin', 'teacher', 'accountant']), (req, res) => {
  db.all('SELECT * FROM teachers', [], (err, rows) => {
    if (err) return res.status(500).json({ message: 'DB error' });
    res.json(rows);
  });
});

app.post('/api/teachers', authMiddleware(['admin']), (req, res) => {
  const required = ['name'];
  const missing = requireFields(req.body, required);
  if (missing.length) {
    return res.status(400).json({ message: `Missing fields: ${missing.join(', ')}` });
  }
  const {
    name,
    dob,
    qualification,
    subject,
    family_members,
    family_condition,
    address,
    contact,
  } = req.body;
  const now = new Date().toISOString();
  db.run(
    `INSERT INTO teachers (name, dob, qualification, subject, family_members, family_condition, address, contact, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [name, dob, qualification, subject, family_members, family_condition, address, contact, now],
    function (err) {
      if (err) return res.status(500).json({ message: 'DB error' });
      res.status(201).json({ id: this.lastID });
    }
  );
});

// --- Attendance ---
app.post('/api/attendance', authMiddleware(['admin', 'teacher']), (req, res) => {
  const required = ['person_type', 'person_id', 'date', 'status'];
  const missing = requireFields(req.body, required);
  if (missing.length) {
    return res.status(400).json({ message: `Missing fields: ${missing.join(', ')}` });
  }
  const { person_type, person_id, date, status } = req.body;
  if (!['student', 'teacher'].includes(person_type)) {
    return res.status(400).json({ message: 'Invalid person_type' });
  }
  const validStatus = ['present', 'absent', 'leave', 'late', 'half-day', 'on-duty'];
  if (!validStatus.includes(status)) {
    return res.status(400).json({ message: 'Invalid status' });
  }
  db.run(
    `INSERT INTO attendance (person_type, person_id, date, status)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(person_type, person_id, date) DO UPDATE SET status = excluded.status`,
    [person_type, person_id, date, status],
    function (err) {
      if (err) return res.status(500).json({ message: 'DB error' });
      res.status(201).json({ message: 'Attendance saved' });
    }
  );
});

// --- Donations & AI-like receipt text ---
function generateReceiptNumber() {
  const now = new Date();
  return (
    'DON-' +
    now.getFullYear().toString().slice(-2) +
    (now.getMonth() + 1).toString().padStart(2, '0') +
    now.getDate().toString().padStart(2, '0') +
    '-' +
    Math.floor(Math.random() * 10000).toString().padStart(4, '0')
  );
}

app.post('/api/donations', authMiddleware(['admin', 'accountant']), (req, res) => {
  const required = ['donor_name', 'amount', 'date'];
  const missing = requireFields(req.body, required);
  if (missing.length) {
    return res.status(400).json({ message: `Missing fields: ${missing.join(', ')}` });
  }
  const { donor_name, contact, pan, amount, purpose, mode, date } = req.body;
  const now = new Date().toISOString();
  const receipt_number = generateReceiptNumber();
  db.run(
    `INSERT INTO donations (donor_name, contact, pan, amount, purpose, mode, date, receipt_number, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [donor_name, contact, pan, amount, purpose, mode, date, receipt_number, now],
    function (err) {
      if (err) return res.status(500).json({ message: 'DB error' });
      res.status(201).json({ id: this.lastID, receipt_number });
    }
  );
});

app.get('/api/donations/:id/receipt', authMiddleware(['admin', 'accountant']), (req, res) => {
  const id = req.params.id;
  db.get('SELECT * FROM donations WHERE id = ?', [id], (err, donation) => {
    if (err) return res.status(500).json({ message: 'DB error' });
    if (!donation) return res.status(404).json({ message: 'Donation not found' });

    const text = `
Thank you, ${donation.donor_name}.

We gratefully acknowledge the receipt of a donation of INR ${donation.amount.toFixed(
      2
    )} (${donation.purpose || 'General Fund'}) on ${donation.date}.

Receipt No: ${donation.receipt_number}
Mode of payment: ${donation.mode || 'Not specified'}

This contribution will be used to support the educational mission of the school.
`;
    res.json({ receipt_text: text.trim() });
  });
});

// --- Expenses ---
app.post('/api/expenses', authMiddleware(['admin', 'accountant']), (req, res) => {
  const required = ['category', 'amount', 'date'];
  const missing = requireFields(req.body, required);
  if (missing.length) {
    return res.status(400).json({ message: `Missing fields: ${missing.join(', ')}` });
  }
  const { category, amount, vendor, description, date, payment_mode } = req.body;
  const now = new Date().toISOString();
  db.run(
    `INSERT INTO expenses (category, amount, vendor, description, date, payment_mode, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [category, amount, vendor, description, date, payment_mode, now],
    function (err) {
      if (err) return res.status(500).json({ message: 'DB error' });
      res.status(201).json({ id: this.lastID });
    }
  );
});

// --- Finance reports (monthly / quarterly / yearly) ---
app.get('/api/reports/finance-summary', authMiddleware(['admin', 'accountant']), (req, res) => {
  const period = req.query.period || 'month'; // 'month' | 'quarter' | 'year'

  let groupExpr;
  if (period === 'year') {
    groupExpr = "substr(date, 1, 4)"; // YYYY
  } else if (period === 'quarter') {
    // quarter as YYYY-Qn
    groupExpr =
      "substr(date, 1, 4) || '-Q' || ((cast(substr(date, 6, 2) as integer) - 1) / 3 + 1)";
  } else {
    // month as YYYY-MM
    groupExpr = "substr(date, 1, 7)";
  }

  const donationsQuery = `
    SELECT ${groupExpr} as period, SUM(amount) as total_donations
    FROM donations
    GROUP BY period
  `;
  const expensesQuery = `
    SELECT ${groupExpr} as period, SUM(amount) as total_expenses
    FROM expenses
    GROUP BY period
  `;

  db.all(donationsQuery, [], (err, donationRows) => {
    if (err) return res.status(500).json({ message: 'DB error' });
    db.all(expensesQuery, [], (err2, expenseRows) => {
      if (err2) return res.status(500).json({ message: 'DB error' });

      const summary = {};
      donationRows.forEach((row) => {
        summary[row.period] = summary[row.period] || { period: row.period, donations: 0, expenses: 0 };
        summary[row.period].donations = row.total_donations;
      });
      expenseRows.forEach((row) => {
        summary[row.period] = summary[row.period] || { period: row.period, donations: 0, expenses: 0 };
        summary[row.period].expenses = row.total_expenses;
      });

      const result = Object.values(summary).map((row) => ({
        period: row.period,
        donations: row.donations || 0,
        expenses: row.expenses || 0,
        balance: (row.donations || 0) - (row.expenses || 0),
      }));
      res.json({ period_type: period, data: result });
    });
  });
});

// --- Student performance data & statistics ---
app.post('/api/performance', authMiddleware(['admin', 'teacher']), (req, res) => {
  const required = ['student_id', 'term', 'subject', 'marks_obtained', 'max_marks'];
  const missing = requireFields(req.body, required);
  if (missing.length) {
    return res.status(400).json({ message: `Missing fields: ${missing.join(', ')}` });
  }
  const { student_id, term, subject, marks_obtained, max_marks, exam_date } = req.body;
  db.run(
    `INSERT INTO student_performance (student_id, term, subject, marks_obtained, max_marks, exam_date)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(student_id, term, subject)
     DO UPDATE SET marks_obtained = excluded.marks_obtained,
                   max_marks = excluded.max_marks,
                   exam_date = excluded.exam_date`,
    [student_id, term, subject, marks_obtained, max_marks, exam_date],
    function (err) {
      if (err) return res.status(500).json({ message: 'DB error' });
      res.status(201).json({ message: 'Performance saved' });
    }
  );
});

// Per-student performance summary
app.get('/api/performance/student/:id', authMiddleware(['admin', 'teacher']), (req, res) => {
  const studentId = req.params.id;
  const query = `
    SELECT term,
           subject,
           marks_obtained,
           max_marks,
           ROUND((marks_obtained * 100.0 / max_marks), 2) as percentage
    FROM student_performance
    WHERE student_id = ?
    ORDER BY term, subject
  `;
  db.all(query, [studentId], (err, rows) => {
    if (err) return res.status(500).json({ message: 'DB error' });
    res.json(rows);
  });
});

// Aggregate performance statistics by class and term
app.get('/api/reports/performance-summary', authMiddleware(['admin', 'teacher']), (req, res) => {
  const term = req.query.term;
  const params = [];
  let whereTerm = '';
  if (term) {
    whereTerm = 'AND sp.term = ?';
    params.push(term);
  }
  const query = `
    SELECT s.class,
           s.section,
           sp.term,
           AVG(sp.marks_obtained * 100.0 / sp.max_marks) as avg_percentage
    FROM student_performance sp
    JOIN students s ON s.id = sp.student_id
    WHERE 1=1 ${whereTerm}
    GROUP BY s.class, s.section, sp.term
    ORDER BY sp.term, s.class, s.section
  `;
  db.all(query, params, (err, rows) => {
    if (err) return res.status(500).json({ message: 'DB error' });
    res.json(rows);
  });
});

// --- Serve a very simple frontend placeholder ---
app.use(express.static(path.join(__dirname, 'public')));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const server = app.listen(PORT, () => {
  console.log(`School management server running on http://localhost:${PORT}`);
});

module.exports = { app, server };

