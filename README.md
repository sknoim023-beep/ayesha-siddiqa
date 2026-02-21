# School Management System (Aurora SchoolOS)

Secure, minimal school management backend + UI built with **Node.js + Express + SQLite**.

It covers:

- Students and teachers data
- Attendance (students & teachers)
- Donations, expenses, and finance summary (monthly / quarterly / yearly)
- Student performance statistics (per student and per class/term)
- Strong security (JWT auth, password hashing, helmet, CORS, rate limiting)
- Simple dashboard UI to hit core APIs without extra tools

---

## 1. Prerequisites

- Node.js 18+ installed
- npm (comes with Node)
- OS: Windows (project path is already Windows‑friendly)

---

## 2. Install dependencies

Open a terminal and run:

```bash
cd "C:\Users\sknoi\OneDrive\Desktop\edtech"
npm install
```

This installs:

- `express`, `sqlite3`, `jsonwebtoken`, `bcryptjs`, `helmet`, `cors`, `express-rate-limit`, `dotenv`
- Dev dependencies: `nodemon`, `jest`, `supertest`

---

## 3. Environment variables (optional)

By default, the app uses:

- `PORT=4000`
- `JWT_SECRET=change_this_secret_in_production`

To customize, create a `.env` file in the project folder:

```bash
cd "C:\Users\sknoi\OneDrive\Desktop\edtech"
echo PORT=4000 > .env
echo JWT_SECRET=your_super_strong_secret_here >> .env
```

Use a long, random value for `JWT_SECRET` in real deployments.

---

## 4. Running the server

### Development (auto‑reload)

```bash
cd "C:\Users\sknoi\OneDrive\Desktop\edtech"
npm run dev
```

### Production‑style run

```bash
cd "C:\Users\sknoi\OneDrive\Desktop\edtech"
npm start
```

You should see:

```text
School management server running on http://localhost:4000
```

The SQLite database file is `data.db` in the project root.  
On first run, a default **admin** user is seeded:

- Username: `admin`
- Password: `admin123`

---

## 5. Running tests (your "test script")

Automated API tests use **Jest + supertest** and live in `tests/api.test.js`.

Run:

```bash
cd "C:\Users\sknoi\OneDrive\Desktop\edtech"
npm test
```

The test suite will:

- Log in as the default admin (`/api/auth/login`)
- Call `/api/students` using the returned JWT token

If everything is wired correctly, tests should pass.

---

## 6. Using the built‑in dashboard UI

With the server running (`npm start` or `npm run dev`), open:

- `http://localhost:4000/` in your browser

The dashboard (`public/index.html`) lets you:

- Sign in with the pre‑seeded admin account
- Call core APIs without extra tools:
  - **View students** (`GET /api/students`)
  - **Add a sample donation** (`POST /api/donations`)
  - **See monthly finance summary** (`GET /api/reports/finance-summary?period=month`)
  - **Fetch performance summary** (`GET /api/reports/performance-summary`)

The right‑hand metrics cards show:

- Total donations and expenses for the latest month with data
- Average performance percentage for the first class/term in the report

---

## 7. Core API overview

### Auth

- `POST /api/auth/login`
  - Body: `{ "username": "...", "password": "..." }`
  - Returns: `{ "token", "role", "username" }`
- `POST /api/auth/users` (admin only)
  - Create additional `admin`, `teacher`, or `accountant` users.

### Students

- `GET /api/students` (admin / teacher / accountant)
  - Returns all students.
- `POST /api/students` (admin)
  - Body requires: `admission_no`, `name`
- `PUT /api/students/:id` (admin)
  - Update student details.

### Teachers

- `GET /api/teachers` (admin / teacher / accountant)
- `POST /api/teachers` (admin)

### Attendance

- `POST /api/attendance` (admin / teacher)
  - Body: `person_type` (`student` or `teacher`), `person_id`, `date` (YYYY‑MM‑DD), `status` (`present`, `absent`, `leave`, `late`, `half-day`, `on-duty`)

### Donations & receipts (AI‑style text generation)

- `POST /api/donations` (admin / accountant)
  - Body requires: `donor_name`, `amount`, `date`
  - Returns: `id`, `receipt_number`
- `GET /api/donations/:id/receipt` (admin / accountant)
  - Returns a generated `receipt_text` string with donor name, amount, date, purpose, and receipt number.

### Expenses

- `POST /api/expenses` (admin / accountant)
  - Body requires: `category`, `amount`, `date`

### Finance summary

- `GET /api/reports/finance-summary?period=month|quarter|year` (admin / accountant)
  - Returns aggregated donations, expenses, and balance per period.

### Student performance

- `POST /api/performance` (admin / teacher)
  - Body requires: `student_id`, `term`, `subject`, `marks_obtained`, `max_marks`
- `GET /api/performance/student/:id` (admin / teacher)
  - Detailed performance per subject and term for one student.
- `GET /api/reports/performance-summary?term=<optional>` (admin / teacher)
  - Average percentage per class/section for each term.

All protected endpoints require:

- HTTP header: `Authorization: Bearer <JWT_TOKEN_FROM_LOGIN>`

---

## 8. Security features

- **JWT authentication** for all sensitive endpoints
- **Password hashing** with `bcryptjs`
- **Helmet** to set secure HTTP headers
- **CORS** configured (currently open to `*`; restrict to your domain in production)
- **Rate limiting** on `/api/*` (`express-rate-limit`) to reduce brute‑force risk
- Minimal attack surface: only API routes are exposed; database is file‑based (SQLite) and local.

For a real deployment, you should additionally:

- Lock down CORS to specific origins
- Use HTTPS (TLS) at the reverse proxy/load balancer level
- Change the default admin credentials and enforce strong password policies

---

## 9. Next steps / customization

- Add more UI screens (separate pages/components) for:
  - Full student CRUD and detail views
  - Teacher schedules and attendance views
  - Donation and expense history tables
  - Rich performance dashboards per student and per class
- Integrate a PDF generator for donation receipts and report cards.
- Replace SQLite with a production‑grade DB (PostgreSQL/MySQL) when scaling.

This project is structured to be a starting point: API security, key entities, and basic analytics are already wired, so you can focus on customizing the workflows and UI for your specific school.

