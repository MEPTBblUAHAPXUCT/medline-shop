const jwt = require('jsonwebtoken');
const store = require('../db');

// Проверяет Bearer-токен и кладёт пользователя в req.user.
// Роль берём из БД, а не из токена: удалённый пользователь теряет доступ сразу.
function authMiddleware(req, res, next) {
  const [scheme, token] = (req.headers.authorization || '').split(' ');
  if (scheme !== 'Bearer' || !token) {
    return res.status(401).json({ error: 'Требуется авторизация' });
  }
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
    const user = store.users.find((u) => u.id === payload.id);
    if (!user) return res.status(401).json({ error: 'Требуется авторизация' });
    req.user = { id: user.id, username: user.username, role: user.role };
    next();
  } catch {
    res.status(401).json({ error: 'Сессия недействительна или истекла' });
  }
}

const requireRole = (...roles) => (req, res, next) =>
  req.user && roles.includes(req.user.role)
    ? next()
    : res.status(403).json({ error: 'Недостаточно прав' });

module.exports = { authMiddleware, requireRole };
