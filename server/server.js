require('dotenv').config();
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const multer = require('multer');
const store = require('./db');

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  console.error('Ошибка: JWT_SECRET в .env должен быть не короче 32 символов.');
  process.exit(1);
}
try { store.init(); } catch (e) { console.error('Ошибка:', e.message); process.exit(1); }

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const ORIGINS = (process.env.CORS_ORIGIN || `http://localhost:${PORT}`)
  .split(',').map((s) => s.trim()).filter(Boolean);

const app = express();
app.disable('x-powered-by');
// За nginx/прокси раскомментируйте, чтобы rate-limit видел реальный IP:
// app.set('trust proxy', 1);

app.use(helmet({
  crossOriginResourcePolicy: { policy: 'cross-origin' }, // фото доступны фронтенду с другого origin
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdn.jsdelivr.net'],
      styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:', 'blob:', ...ORIGINS],
      connectSrc: ["'self'", ...ORIGINS],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
    },
  },
}));
app.use(cors({
  origin: ORIGINS,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization'],
}));
app.use(express.json({ limit: '10kb' }));

app.use('/api/auth', require('./routes/auth'));
app.use('/api/products', require('./routes/products'));
app.use('/api/users', require('./routes/users'));
app.use('/api', (req, res) => res.status(404).json({ error: 'Не найдено' }));

// Фронтенд и загруженные фото (/uploads/...)
app.use(express.static(path.join(__dirname, '..', 'public'), { dotfiles: 'ignore' }));

// Централизованный обработчик ошибок
app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    return res.status(400).json({
      error: err.code === 'LIMIT_FILE_SIZE' ? 'Файл больше 5 МБ' : 'Ошибка загрузки файла',
    });
  }
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Некорректный JSON' });
  const status = err.status && err.status < 600 ? err.status : 500;
  if (status >= 500) console.error(IS_PROD ? err.message : err);
  res.status(status).json({ error: status < 500 ? err.message : 'Внутренняя ошибка сервера' });
});

app.listen(PORT, () => console.log(`Сервер запущен: http://localhost:${PORT}`));
