const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const store = require('../db');
const { authMiddleware } = require('../middleware/auth');

const router = express.Router();

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Слишком много попыток входа. Попробуйте через 15 минут.' },
});

// Хэш-заглушка: время ответа не выдаёт, существует ли логин
const DUMMY_HASH = bcrypt.hashSync('dummy-password', 10);
const BAD = { error: 'Неверные данные' };

router.post('/login', loginLimiter, async (req, res, next) => {
  try {
    const { username, password } = req.body || {};
    if (
      typeof username !== 'string' || typeof password !== 'string' ||
      !username || !password || username.length > 64 || password.length > 72
    ) {
      return res.status(401).json(BAD);
    }
    const user = store.users.find(
      (u) => u.username.toLowerCase() === username.trim().toLowerCase()
    );
    const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);
    if (!user || !ok) return res.status(401).json(BAD);

    const token = jwt.sign(
      { id: user.id, username: user.username, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: '8h', algorithm: 'HS256' }
    );
    res.json({ token, role: user.role, username: user.username });
  } catch (e) { next(e); }
});

// Проверка токена при загрузке страницы
router.get('/me', authMiddleware, (req, res) => res.json(req.user));

// JWT stateless: фронт просто удаляет токен
router.post('/logout', authMiddleware, (req, res) => res.status(204).end());

module.exports = router;
