const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const store = require('../db');
const { authMiddleware, requireRole } = require('../middleware/auth');

const router = express.Router();
const EXT = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp', 'image/gif': '.gif' };

const upload = multer({
  storage: multer.diskStorage({
    destination: (req, file, cb) => cb(null, store.UPLOADS_DIR),
    filename: (req, file, cb) => cb(null, crypto.randomUUID() + EXT[file.mimetype]),
  }),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, cb) => {
    if (EXT[file.mimetype]) return cb(null, true);
    const e = new Error('Допустимы только изображения JPEG, PNG, WebP, GIF');
    e.status = 400;
    cb(e);
  },
});

// Заявленный mimetype можно подделать — сверяем сигнатуру файла
function looksLikeImage(file) {
  const buf = Buffer.alloc(12);
  const fd = fs.openSync(file.path, 'r');
  try { fs.readSync(fd, buf, 0, 12, 0); } finally { fs.closeSync(fd); }
  const hex = buf.toString('hex');
  switch (file.mimetype) {
    case 'image/jpeg': return hex.startsWith('ffd8ff');
    case 'image/png': return hex.startsWith('89504e47');
    case 'image/gif': return buf.toString('ascii', 0, 4) === 'GIF8';
    case 'image/webp': return buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP';
    default: return false;
  }
}

function removeImage(image) {
  if (!image) return;
  fs.unlink(path.join(store.UPLOADS_DIR, path.basename(image)), () => {});
}

function parse(body) {
  const name = String(body.name ?? '').trim();
  const description = String(body.description ?? '').trim();
  const rawPrice = String(body.price ?? '').trim().replace(',', '.');
  const price = Number(rawPrice);
  if (!name || name.length > 120) return { error: 'Название: от 1 до 120 символов' };
  if (description.length > 2000) return { error: 'Описание: не более 2000 символов' };
  if (rawPrice === '' || !Number.isFinite(price) || price < 0 || price > 10000000) {
    return { error: 'Некорректная цена' };
  }
  return { value: { name, description, price: Math.round(price * 100) / 100 } };
}

const editors = [authMiddleware, requireRole('owner', 'editor')];

// Публичная витрина
router.get('/', (req, res) => {
  res.json([...store.products].sort((a, b) => b.createdAt.localeCompare(a.createdAt)));
});

router.post('/', ...editors, upload.single('image'), (req, res, next) => {
  const file = req.file;
  try {
    let { error, value } = parse(req.body || {});
    if (!error && file && !looksLikeImage(file)) error = 'Файл не является изображением';
    if (error) {
      removeImage(file && file.filename);
      return res.status(400).json({ error });
    }
    const now = new Date().toISOString();
    const product = {
      id: crypto.randomUUID(),
      ...value,
      image: file ? '/uploads/' + file.filename : null,
      createdAt: now,
      updatedAt: now,
      createdBy: req.user.username,
    };
    store.products.push(product);
    store.save();
    res.status(201).json(product);
  } catch (e) {
    removeImage(file && file.filename);
    next(e);
  }
});

router.put('/:id', ...editors, upload.single('image'), (req, res, next) => {
  const file = req.file;
  try {
    const product = store.products.find((p) => p.id === req.params.id);
    if (!product) {
      removeImage(file && file.filename);
      return res.status(404).json({ error: 'Товар не найден' });
    }
    let { error, value } = parse(req.body || {});
    if (!error && file && !looksLikeImage(file)) error = 'Файл не является изображением';
    if (error) {
      removeImage(file && file.filename);
      return res.status(400).json({ error });
    }
    Object.assign(product, value, { updatedAt: new Date().toISOString() });
    if (file) {
      removeImage(product.image);
      product.image = '/uploads/' + file.filename;
    }
    store.save();
    res.json(product);
  } catch (e) {
    removeImage(file && file.filename);
    next(e);
  }
});

router.delete('/:id', ...editors, (req, res) => {
  const i = store.products.findIndex((p) => p.id === req.params.id);
  if (i === -1) return res.status(404).json({ error: 'Товар не найден' });
  const [removed] = store.products.splice(i, 1);
  store.save();
  removeImage(removed.image);
  res.status(204).end();
});

module.exports = router;
