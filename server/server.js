require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const sqlite3 = require('sqlite3');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
app.use(cors({ origin: '*' }));
app.use(express.json({ limit: '10mb' }));

const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_in_prod_2026';
const PORT = process.env.PORT || 3000;
const ADMIN_EMAILS = (process.env.ADMIN_EMAIL || '')
    .split(',')
    .map(email => email.trim().toLowerCase())
    .filter(email => email.length > 0);

// Папка для загрузок
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
app.use('/uploads', express.static(uploadDir));

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadDir),
    filename: (req, file, cb) => {
        const ext = path.extname(file.originalname);
        const uniqueName = `avatar_${Date.now()}_${Math.random().toString(36).substr(2, 9)}${ext}`;
        cb(null, uniqueName);
    }
});
const fileFilter = (req, file, cb) => cb(null, /image\/(jpeg|png|gif|webp)/.test(file.mimetype));
const upload = multer({ storage, fileFilter, limits: { fileSize: 2 * 1024 * 1024 } });

let db;
function initDB() {
    return new Promise((resolve, reject) => {
        db = new sqlite3.Database(path.join(__dirname, 'data.sqlite'), (err) => {
            if (err) return reject(err);
            db.run(`CREATE TABLE IF NOT EXISTS users (
                                                         id INTEGER PRIMARY KEY AUTOINCREMENT, nickname TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL,
                                                         password_hash TEXT NOT NULL, avatar TEXT DEFAULT 'default', created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                    )`, err => {
                if (err) return reject(err);
                db.run(`CREATE TABLE IF NOT EXISTS progress (
                                                                user_id INTEGER PRIMARY KEY, levels TEXT NOT NULL DEFAULT '[]', updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                                                                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                    )`, err => {
                    if (err) return reject(err);
                    db.run(`CREATE TABLE IF NOT EXISTS reviews (
                                                                   id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, nickname TEXT, avatar TEXT DEFAULT 'default',
                                                                   text TEXT NOT NULL, rating INTEGER CHECK(rating >= 1 AND rating <= 5), created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
                        )`, resolve);
                });
            });
        });
    });
}

const query = (sql, p=[]) => new Promise((r,j) => db.get(sql, p, (e,row) => e?j(e):r(row)));
const all = (sql, p=[]) => new Promise((r,j) => db.all(sql, p, (e,rows) => e?j(e):r(rows)));
const run = (sql, p=[]) => new Promise((r,j) => db.run(sql, p, function(e) { e?j(e):r({id:this.lastID}); }));

const verifyToken = (req, res, next) => {
    const auth = req.headers.authorization;
    if (!auth?.startsWith('Bearer ')) return res.status(401).json({ error: 'Требуется авторизация' });
    try { req.user = jwt.verify(auth.split(' ')[1], JWT_SECRET); next(); }
    catch { res.status(403).json({ error: 'Неверный токен' }); }
};

const verifyAdmin = (req, res, next) => {
    verifyToken(req, res, (err) => {
        if (err) return;
        // Было: if (req.user.email === ADMIN_EMAIL)
        if (ADMIN_EMAILS.includes(req.user.email.toLowerCase())) return next();
        res.status(403).json({ error: 'Доступ запрещён' });
    });
};

function calculateAchievements(levels) {
    const ach = [];
    const sections = [
        { name: "HTML & CSS Основы", icon: "🌐", desc: "Пройди 50 уровней HTML/CSS", start: 0, end: 50 },
        { name: "JavaScript Логика", icon: "⚡", desc: "Пройди 50 уровней JS", start: 50, end: 100 },
        { name: "Advanced JS & DOM", icon: "🧩", desc: "Пройди 50 уровней Advanced JS", start: 100, end: 150 },
        { name: "Web API & Инструменты", icon: "🚀", desc: "Пройди 50 уровней Web API", start: 150, end: 200 }
    ];
    sections.forEach(s => {
        const count = levels.slice(s.start, s.end).filter(v => v).length;
        ach.push({ name: s.name, icon: s.icon, desc: s.desc, completed: count >= 50, progress: count });
    });
    return ach;
}

// AUTH
app.post('/api/register', async (req, res) => {
    try {
        const { nickname, email, password } = req.body;
        if (!nickname || !email || !password || password.length < 6) return res.status(400).json({ error: 'Заполните все поля. Пароль ≥6 символов' });
        if (nickname.length < 3 || nickname.length > 20 || !/^[a-zA-Z0-9_]+$/.test(nickname)) return res.status(400).json({ error: 'Никнейм: 3-20 символов, a-z 0-9 _' });
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Неверный email' });
        if (await query('SELECT id FROM users WHERE nickname = ? OR email = ?', [nickname, email])) return res.status(409).json({ error: 'Никнейм или email уже занят' });
        const hash = await bcrypt.hash(password, 10);
        const u = await run('INSERT INTO users (nickname, email, password_hash, avatar) VALUES (?, ?, ?, ?)', [nickname, email, hash, 'default']);
        await run('INSERT INTO progress (user_id, levels) VALUES (?, ?)', [u.id, '[]']);
        res.json({ message: 'Аккаунт создан' });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/login', async (req, res) => {
    try {
        const { identifier, password } = req.body;
        if (!identifier || !password) return res.status(400).json({ error: 'Введите логин и пароль' });
        const u = await query('SELECT id, nickname, email, password_hash, avatar FROM users WHERE nickname = ? OR email = ?', [identifier, identifier]);
        if (!u || !(await bcrypt.compare(password, u.password_hash))) return res.status(401).json({ error: 'Неверные данные' });
        // Было: const isAdmin = u.email === ADMIN_EMAIL;
        const isAdmin = ADMIN_EMAILS.includes(u.email.toLowerCase());
        const token = jwt.sign({ id: u.id, nickname: u.nickname, email: u.email, avatar: u.avatar, isAdmin }, JWT_SECRET, { expiresIn: '30d' });
        res.json({ token, nickname: u.nickname, avatar: u.avatar, isAdmin });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// PROFILE
app.get('/api/profile', verifyToken, async (req, res) => {
    try {
        const u = await query('SELECT id, nickname, email, avatar, created_at FROM users WHERE id = ?', [req.user.id]);
        if (!u) return res.status(404).json({ error: 'Не найден' });
        const p = await query('SELECT levels FROM progress WHERE user_id = ?', [req.user.id]);
        const levels = p ? JSON.parse(p.levels) : new Array(200).fill(false);
        res.json({ nickname: u.nickname, email: u.email, avatar: u.avatar, createdAt: u.created_at, isAdmin: req.user.email === ADMIN_EMAIL, progress: { levels, completed: levels.filter(v=>v).length, achievements: calculateAchievements(levels) } });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/profile/:nickname', async (req, res) => {
    try {
        const u = await query('SELECT nickname, avatar, created_at FROM users WHERE nickname = ?', [req.params.nickname]);
        if (!u) return res.status(404).json({ error: 'Пользователь не найден' });
        const userId = await query('SELECT id FROM users WHERE nickname = ?', [req.params.nickname]);
        const p = await query('SELECT levels FROM progress WHERE user_id = ?', [userId.id]);
        const levels = p ? JSON.parse(p.levels) : new Array(200).fill(false);
        res.json({ nickname: u.nickname, avatar: u.avatar, createdAt: u.created_at, completed: levels.filter(v=>v).length, achievements: calculateAchievements(levels) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/profile/avatar/upload', verifyToken, upload.single('avatar'), async (req, res) => {
    try {
        if (!req.file) return res.status(400).json({ error: 'Загрузите изображение (JPG, PNG, GIF, WEBP до 2МБ)' });
        const avatarPath = `uploads/${req.file.filename}`;
        await run('UPDATE users SET avatar = ? WHERE id = ?', [avatarPath, req.user.id]);
        const token = jwt.sign({ id: req.user.id, nickname: req.user.nickname, email: req.user.email, avatar: avatarPath, isAdmin: req.user.email === ADMIN_EMAIL }, JWT_SECRET, { expiresIn: '30d' });
        res.json({ success: true, token, avatar: avatarPath });
    } catch (e) { res.status(500).json({ error: 'Ошибка загрузки' }); }
});

app.post('/api/profile/avatar', verifyToken, async (req, res) => {
    try {
        const { avatar } = req.body;
        const allowed = ['default', 'avatar1', 'avatar2', 'avatar3'];
        if (!allowed.includes(avatar)) return res.status(400).json({ error: 'Недопустимый аватар' });
        await run('UPDATE users SET avatar = ? WHERE id = ?', [avatar, req.user.id]);
        const token = jwt.sign({ id: req.user.id, nickname: req.user.nickname, email: req.user.email, avatar, isAdmin: req.user.email === ADMIN_EMAIL }, JWT_SECRET, { expiresIn: '30d' });
        res.json({ success: true, token, avatar });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// PROGRESS
app.post('/api/progress', verifyToken, async (req, res) => {
    try {
        const { levels } = req.body;
        if (!Array.isArray(levels)) return res.status(400).json({ error: 'Неверный формат' });
        await run(`INSERT INTO progress (user_id, levels, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET levels = ?, updated_at = CURRENT_TIMESTAMP`,
            [req.user.id, JSON.stringify(levels), JSON.stringify(levels)]);
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// REVIEWS
app.get('/api/reviews', async (req, res) => {
    try { res.json(await all('SELECT nickname, avatar, text, rating, created_at FROM reviews ORDER BY created_at DESC') || []); }
    catch (e) { res.status(500).json({ error: 'Ошибка загрузки' }); }
});

app.get('/api/reviews/top', async (req, res) => {
    try { res.json(await all('SELECT nickname, avatar, text, rating, created_at FROM reviews ORDER BY rating DESC, created_at DESC LIMIT 3') || []); }
    catch (e) { res.status(500).json({ error: 'Ошибка' }); }
});

app.post('/api/reviews', verifyToken, async (req, res) => {
    try {
        const { text, rating } = req.body;
        if (!text || text.trim().length < 10) return res.status(400).json({ error: 'Минимум 10 символов' });
        if (!rating || rating < 1 || rating > 5) return res.status(400).json({ error: 'Оценка 1-5' });
        await run('INSERT INTO reviews (user_id, nickname, avatar, text, rating) VALUES (?, ?, ?, ?, ?)',
            [req.user.id, req.user.nickname, req.user.avatar, text.trim(), rating]);
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// 🛡️ ADMIN PANEL
app.get('/api/admin/stats', verifyAdmin, async (req, res) => {
    try {
        const users = await query('SELECT COUNT(*) as count FROM users');
        const reviews = await query('SELECT COUNT(*) as count, COALESCE(AVG(rating),0) as avgRating FROM reviews');
        res.json({ users: users.count, reviews: reviews.count, avgRating: parseFloat(reviews.avgRating).toFixed(1) });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/users', verifyAdmin, async (req, res) => {
    try {
        const users = await all('SELECT nickname, email, avatar, created_at FROM users ORDER BY created_at DESC');
        res.json(users);
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/admin/reviews', verifyAdmin, async (req, res) => {
    try {
        const reviews = await all('SELECT id, nickname, avatar, text, rating, created_at FROM reviews ORDER BY created_at DESC');
        res.json(reviews);
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.delete('/api/admin/reviews/:id', verifyAdmin, async (req, res) => {
    try {
        await run('DELETE FROM reviews WHERE id = ?', [req.params.id]);
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

initDB().then(() => app.listen(PORT, () => console.log(`🚀 Сервер: http://localhost:${PORT}`))).catch(console.error);