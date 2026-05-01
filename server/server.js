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

const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret';
const PORT = process.env.PORT || 3000;
const ADMIN_EMAILS = (process.env.ADMIN_EMAIL || '').split(',').map(e => e.trim().toLowerCase()).filter(e => e);

const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
app.use('/uploads', express.static(uploadDir));

const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, uploadDir),
    filename: (req, file, cb) => cb(null, `avatar_${Date.now()}${path.extname(file.originalname)}`)
});
const upload = multer({ storage, fileFilter: (req, file, cb) => cb(null, /image\/(jpeg|png|gif|webp)/.test(file.mimetype)), limits: { fileSize: 2 * 1024 * 1024 } });

let db;
function initDB() {
    return new Promise((resolve, reject) => {
        db = new sqlite3.Database(path.join(__dirname, 'data.sqlite'), err => {
            if (err) return reject(err);
            db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, unique_id TEXT UNIQUE NOT NULL, nickname TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, avatar TEXT DEFAULT 'default', is_banned INTEGER DEFAULT 0, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`, err => {
                if (err) return reject(err);
                db.run(`CREATE TABLE IF NOT EXISTS progress (user_id INTEGER PRIMARY KEY, levels TEXT NOT NULL DEFAULT '[]', updated_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`, err => {
                    if (err) return reject(err);
                    db.run(`CREATE TABLE IF NOT EXISTS reviews (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, nickname TEXT, avatar TEXT DEFAULT 'default', text TEXT NOT NULL, rating INTEGER CHECK(rating >= 1 AND rating <= 5), created_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)`, err => {
                        if (err) return reject(err);
                        db.run(`CREATE TABLE IF NOT EXISTS friends (user_id INTEGER, friend_id INTEGER, status TEXT DEFAULT 'pending', PRIMARY KEY(user_id, friend_id), FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE, FOREIGN KEY(friend_id) REFERENCES users(id) ON DELETE CASCADE)`, err => {
                            if (err) return reject(err);
                            db.run(`CREATE TABLE IF NOT EXISTS messages (id INTEGER PRIMARY KEY AUTOINCREMENT, sender_id INTEGER, receiver_id INTEGER, text TEXT NOT NULL, created_at DATETIME DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE CASCADE, FOREIGN KEY(receiver_id) REFERENCES users(id) ON DELETE CASCADE)`, resolve);
                        });
                    });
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

const checkBan = async (req, res, next) => {
    try {
        const u = await query('SELECT is_banned FROM users WHERE id = ?', [req.user.id]);
        if (u?.is_banned) return res.status(403).json({ error: 'Аккаунт заблокирован' });
        next();
    } catch { next(); }
};

const verifyAdmin = (req, res, next) => verifyToken(req, res, () => {
    if (ADMIN_EMAILS.includes(req.user.email.toLowerCase())) return next();
    res.status(403).json({ error: 'Доступ запрещён' });
});

// === AUTH ===
app.post('/api/register', async (req, res) => {
    try {
        const { nickname, email, password } = req.body;
        if (!nickname || !email || !password || password.length < 6) return res.status(400).json({ error: 'Заполните все поля. Пароль ≥6 символов' });
        if (nickname.length < 3 || nickname.length > 20 || !/^[a-zA-Z0-9_]+$/.test(nickname)) return res.status(400).json({ error: 'Никнейм: 3-20 символов, a-z 0-9 _' });
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Неверный email' });
        if (await query('SELECT id FROM users WHERE nickname = ? OR email = ?', [nickname, email])) return res.status(409).json({ error: 'Никнейм или email уже занят' });
        const uniqueId = 'CT-' + Math.random().toString(36).slice(2, 8).toUpperCase();
        const hash = await bcrypt.hash(password, 10);
        const u = await run('INSERT INTO users (unique_id, nickname, email, password_hash, avatar) VALUES (?, ?, ?, ?, ?)', [uniqueId, nickname, email, hash, 'default']);
        await run('INSERT INTO progress (user_id, levels) VALUES (?, ?)', [u.id, '[]']);
        res.json({ message: 'Аккаунт создан' });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/login', async (req, res) => {
    try {
        const { identifier, password } = req.body;
        if (!identifier || !password) return res.status(400).json({ error: 'Введите логин и пароль' });
        const u = await query('SELECT id, unique_id, nickname, email, password_hash, avatar, is_banned FROM users WHERE nickname = ? OR email = ?', [identifier, identifier]);
        if (!u || !(await bcrypt.compare(password, u.password_hash))) return res.status(401).json({ error: 'Неверные данные' });
        if (u.is_banned) return res.status(403).json({ error: 'Аккаунт заблокирован' });
        const isAdmin = ADMIN_EMAILS.includes(u.email.toLowerCase());
        const token = jwt.sign({ id: u.id, uniqueId: u.unique_id, nickname: u.nickname, email: u.email, avatar: u.avatar, isAdmin }, JWT_SECRET, { expiresIn: '30d' });
        res.json({ token, uniqueId: u.unique_id, nickname: u.nickname, avatar: u.avatar, isAdmin });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// === SEARCH USER ===
app.get('/api/users/search/:id', verifyToken, checkBan, async (req, res) => {
    try {
        const u = await query('SELECT id, unique_id, nickname, avatar FROM users WHERE unique_id = ?', [req.params.id]);
        if (!u) return res.status(404).json({ error: 'Пользователь не найден' });
        if (u.id === req.user.id) return res.status(400).json({ error: 'Это ваш профиль' });
        res.json(u);
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// === PROFILE ===
app.get('/api/profile', verifyToken, checkBan, async (req, res) => {
    try {
        const u = await query('SELECT id, unique_id, nickname, email, avatar, created_at FROM users WHERE id = ?', [req.user.id]);
        if (!u) return res.status(404).json({ error: 'Не найден' });
        const p = await query('SELECT levels FROM progress WHERE user_id = ?', [req.user.id]);
        const levels = p ? JSON.parse(p.levels) : new Array(200).fill(false);
        res.json({ uniqueId: u.unique_id, nickname: u.nickname, email: u.email, avatar: u.avatar, createdAt: u.created_at, isAdmin: ADMIN_EMAILS.includes(u.email.toLowerCase()), progress: { levels, completed: levels.filter(v=>v).length } });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/profile/:nickname', verifyToken, checkBan, async (req, res) => {
    try {
        const u = await query('SELECT id, unique_id, nickname, avatar, created_at FROM users WHERE nickname = ?', [req.params.nickname]);
        if (!u) return res.status(404).json({ error: 'Пользователь не найден' });
        const p = await query('SELECT levels FROM progress WHERE user_id = ?', [u.id]);
        const levels = p ? JSON.parse(p.levels) : new Array(200).fill(false);
        let friendStatus = null;
        const f = await query('SELECT user_id, friend_id, status FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)', [req.user.id, u.id, u.id, req.user.id]);
        if (f) {
            if (f.status === 'accepted') friendStatus = 'friends';
            else if (f.user_id === req.user.id) friendStatus = 'outgoing';
            else friendStatus = 'incoming';
        }
        res.json({ uniqueId: u.unique_id, nickname: u.nickname, avatar: u.avatar, createdAt: u.created_at, completed: levels.filter(v=>v).length, friendStatus });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/profile/avatar/upload', verifyToken, checkBan, upload.single('avatar'), async (req, res) => {
    try {
        if (!req.file) return res.status(400).json({ error: 'Загрузите изображение (JPG, PNG, GIF, WEBP до 2МБ)' });
        const avatarPath = `uploads/${req.file.filename}`;
        await run('UPDATE users SET avatar = ? WHERE id = ?', [avatarPath, req.user.id]);
        const token = jwt.sign({ id: req.user.id, uniqueId: req.user.uniqueId, nickname: req.user.nickname, email: req.user.email, avatar: avatarPath, isAdmin: ADMIN_EMAILS.includes(req.user.email.toLowerCase()) }, JWT_SECRET, { expiresIn: '30d' });
        res.json({ success: true, token, avatar: avatarPath });
    } catch (e) { res.status(500).json({ error: 'Ошибка загрузки' }); }
});

app.post('/api/profile/avatar', verifyToken, checkBan, async (req, res) => {
    try {
        const { avatar } = req.body;
        if (!['default','avatar1','avatar2','avatar3'].includes(avatar)) return res.status(400).json({ error: 'Недопустимый аватар' });
        await run('UPDATE users SET avatar = ? WHERE id = ?', [avatar, req.user.id]);
        const token = jwt.sign({ id: req.user.id, uniqueId: req.user.uniqueId, nickname: req.user.nickname, email: req.user.email, avatar, isAdmin: ADMIN_EMAILS.includes(req.user.email.toLowerCase()) }, JWT_SECRET, { expiresIn: '30d' });
        res.json({ success: true, token, avatar });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// === PROGRESS ===
app.post('/api/progress', verifyToken, checkBan, async (req, res) => {
    try {
        if (!Array.isArray(req.body.levels)) return res.status(400).json({ error: 'Неверный формат' });
        await run(`INSERT INTO progress (user_id, levels, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP) ON CONFLICT(user_id) DO UPDATE SET levels = ?, updated_at = CURRENT_TIMESTAMP`, [req.user.id, JSON.stringify(req.body.levels), JSON.stringify(req.body.levels)]);
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// === REVIEWS ===
app.get('/api/reviews', async (req, res) => res.json(await all('SELECT nickname, avatar, text, rating, created_at FROM reviews ORDER BY created_at DESC') || []));
app.get('/api/reviews/top', async (req, res) => res.json(await all('SELECT nickname, avatar, text, rating, created_at FROM reviews ORDER BY rating DESC, created_at DESC LIMIT 3') || []));
app.post('/api/reviews', verifyToken, checkBan, async (req, res) => {
    try {
        const { text, rating } = req.body;
        if (!text || text.trim().length < 10) return res.status(400).json({ error: 'Минимум 10 символов' });
        if (!rating || rating < 1 || rating > 5) return res.status(400).json({ error: 'Оценка 1-5' });
        await run('INSERT INTO reviews (user_id, nickname, avatar, text, rating) VALUES (?, ?, ?, ?, ?)', [req.user.id, req.user.nickname, req.user.avatar, text.trim(), rating]);
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// === FRIENDS ===
app.post('/api/friends/request', verifyToken, checkBan, async (req, res) => {
    try {
        const { targetId } = req.body;
        const targetUser = await query('SELECT id FROM users WHERE unique_id = ?', [targetId]);
        if (!targetUser) return res.status(404).json({ error: 'Пользователь не найден' });
        if (targetUser.id === req.user.id) return res.status(400).json({ error: 'Нельзя добавить себя' });
        const existing = await query('SELECT status FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)', [req.user.id, targetUser.id, targetUser.id, req.user.id]);
        if (existing) return res.status(400).json({ error: existing.status === 'accepted' ? 'Вы уже друзья' : 'Заявка уже существует' });
        await run('INSERT INTO friends (user_id, friend_id, status) VALUES (?, ?, ?)', [req.user.id, targetUser.id, 'pending']);
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/friends/accept', verifyToken, checkBan, async (req, res) => {
    try { await run("UPDATE friends SET status = 'accepted' WHERE user_id = ? AND friend_id = ?", [req.body.requesterId, req.user.id]); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/friends/decline', verifyToken, checkBan, async (req, res) => {
    try { await run('DELETE FROM friends WHERE user_id = ? AND friend_id = ?', [req.body.requesterId, req.user.id]); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/friends/remove', verifyToken, checkBan, async (req, res) => {
    try { await run('DELETE FROM friends WHERE (user_id=? AND friend_id=?) OR (user_id=? AND friend_id=?)', [req.user.id, req.body.friendId, req.body.friendId, req.user.id]); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/friends/list', verifyToken, checkBan, async (req, res) => {
    try {
        const myId = req.user.id;
        const [friends, incoming, outgoing] = await Promise.all([
            all(`SELECT u.id, u.nickname, u.avatar, u.unique_id FROM friends f JOIN users u ON (f.user_id = u.id AND f.friend_id = ?) OR (f.friend_id = u.id AND f.user_id = ?) WHERE (f.user_id = ? OR f.friend_id = ?) AND f.status = 'accepted'`, [myId, myId, myId, myId]),
            all('SELECT u.id, u.nickname, u.avatar, u.unique_id FROM friends f JOIN users u ON f.user_id = u.id WHERE f.friend_id = ? AND f.status = \'pending\'', [myId]),
            all('SELECT u.id, u.nickname, u.avatar, u.unique_id FROM friends f JOIN users u ON f.friend_id = u.id WHERE f.user_id = ? AND f.status = \'pending\'', [myId])
        ]);
        res.json({ friends, incoming, outgoing });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// === MESSAGES ===
app.get('/api/messages/:userId', verifyToken, checkBan, async (req, res) => {
    try {
        const m = await all('SELECT sender_id, text, created_at FROM messages WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?) ORDER BY created_at ASC', [req.user.id, req.params.userId, req.params.userId, req.user.id]);
        res.json(m);
    } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/messages/send', verifyToken, checkBan, async (req, res) => {
    try {
        const { receiverId, text } = req.body;
        if (!text?.trim()) return res.status(400).json({ error: 'Пустое сообщение' });
        await run('INSERT INTO messages (sender_id, receiver_id, text) VALUES (?, ?, ?)', [req.user.id, receiverId, text.trim()]);
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: e.message }); }
});

// === ADMIN ===
app.get('/api/admin/stats', verifyAdmin, async (req, res) => {
    try { const users = await query('SELECT COUNT(*) as count FROM users'); const reviews = await query('SELECT COUNT(*) as count, COALESCE(AVG(rating),0) as avgRating FROM reviews'); res.json({ users: users.count, reviews: reviews.count, avgRating: parseFloat(reviews.avgRating).toFixed(1) }); } catch (e) { res.status(500).json({ error: e.message }); }
});
app.get('/api/admin/users', verifyAdmin, async (req, res) => {
    try { const u = await all('SELECT u.id, u.unique_id, u.nickname, u.email, u.avatar, u.created_at, u.is_banned, COALESCE(p.levels,\'[]\') as levels FROM users u LEFT JOIN progress p ON u.id=p.user_id ORDER BY u.created_at DESC'); res.json(u.map(x => ({...x, completed: JSON.parse(x.levels).filter(v=>v).length, created_at: new Date(x.created_at).toLocaleDateString('ru-RU') }))); } catch (e) { res.status(500).json({ error: e.message }); }
});
app.post('/api/admin/users/:id/ban', verifyAdmin, async (req, res) => { try { await run('UPDATE users SET is_banned = 1 - is_banned WHERE id = ?', [req.params.id]); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); } });
app.post('/api/admin/users/:id/reset', verifyAdmin, async (req, res) => { try { await run("UPDATE progress SET levels = '[]' WHERE user_id = ?", [req.params.id]); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); } });
app.post('/api/admin/users/:id/reset-password', verifyAdmin, async (req, res) => { try { const p = 'Temp' + Math.random().toString(36).slice(-6) + '!1'; const h = await bcrypt.hash(p, 10); await run('UPDATE users SET password_hash = ? WHERE id = ?', [h, req.params.id]); res.json({ success: true, tempPassword: p }); } catch (e) { res.status(500).json({ error: e.message }); } });
app.get('/api/admin/reviews', verifyAdmin, async (req, res) => res.json(await all('SELECT id, nickname, avatar, text, rating, created_at FROM reviews ORDER BY created_at DESC')));
app.delete('/api/admin/reviews/:id', verifyAdmin, async (req, res) => { try { await run('DELETE FROM reviews WHERE id = ?', [req.params.id]); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); } });

initDB().then(() => app.listen(PORT, () => console.log(`🚀 Сервер: http://localhost:${PORT}`))).catch(console.error);