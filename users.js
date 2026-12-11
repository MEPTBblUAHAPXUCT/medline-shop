const express = require('express');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const store = require('../db');
const { authMiddleware, requireRole } = require('../middleware/auth');

const router = express.Router();
router.use(authMiddleware, requireRole('owner'));

const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
const pub = ({ id, username, role, createdAt }) => ({ id, username, role, createdAt });

function checkPassword(p) {
  if (typeof p !== 'string' || p.length < 8 || p.length > 72) {
    return 'Пароль: от 8 до 72 символов';
  }
  return null;
}

router.get('/', (req, res) => res.json(store.users.map(pub)));

router.post('/', async (req, res, next) => {
  try {
    const { username, password, role } = req.body || {};
    if (role !== 'editor') return res.status(400).json({ error: 'Можно создать только editor' });
    if (typeof username !== 'string' || !USERNAME_RE.test(username.trim())) {
      return res.status(400).json({ error: 'Логин: 3–32 символа (буквы, цифры, _ . -)' });
    }
    const pwErr = checkPassword(password);
    if (pwErr) return res.status(400).json({ error: pwErr });

    const name = username.trim();
    if (store.users.some((u) => u.username.toLowerCase() === name.toLowerCase())) {
      return res.status(409).json({ error: 'Такой логин уже занят' });
    }
    const user = {
      id: crypto.randomUUID(),
      username: name,
      passwordHash: await bcrypt.hash(password, 10),
      role: 'editor',
      createdAt: new Date().toISOString(),
    };
    store.users.push(user);
    store.save();
    res.status(201).json(pub(user));
  } catch (e) { next(e); }
});

router.delete('/:id', (req, res) => {
  const i = store.users.findIndex((u) => u.id === req.params.id);
  if (i === -1) return res.status(404).json({ error: 'Пользователь не найден' });
  if (store.users[i].role === 'owner') {
    return res.status(403).json({ error: 'Владельца удалить нельзя' });
  }
  store.users.splice(i, 1);
  store.save();
  res.status(204).end();
});

router.patch('/:id/password', async (req, res, next) => {
  try {
    const user = store.users.find((u) => u.id === req.params.id);
    if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
    if (user.role !== 'editor') {
      return res.status(403).json({ error: 'Можно менять пароль только у editor' });
    }
    const pwErr = checkPassword((req.body || {}).password);
    if (pwErr) return res.status(400).json({ error: pwErr });
    user.passwordHash = await bcrypt.hash(req.body.password, 10);
    store.save();
    res.json({ ok: true });
  } catch (e) { next(e); }
});

module.exports = router;
