// Простое JSON-хранилище: { users: [], products: [] }.
// Запись атомарная (tmp-файл + rename), чтобы не повредить db.json при сбое.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');

const FILE = path.join(__dirname, 'db.json');
const UPLOADS_DIR = path.join(__dirname, '..', 'public', 'uploads');

let data = { users: [], products: [] };

function save() {
  const tmp = FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, FILE);
}

function init() {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });

  if (fs.existsSync(FILE)) {
    try {
      data = JSON.parse(fs.readFileSync(FILE, 'utf8'));
    } catch {
      throw new Error('db.json повреждён: исправьте или удалите файл');
    }
    data.users = Array.isArray(data.users) ? data.users : [];
    data.products = Array.isArray(data.products) ? data.products : [];
  } else {
    save();
  }

  if (!data.users.some((u) => u.role === 'owner')) {
    const { OWNER_USERNAME, OWNER_PASSWORD } = process.env;
    if (!OWNER_USERNAME || !OWNER_PASSWORD) {
      throw new Error('Задайте OWNER_USERNAME и OWNER_PASSWORD в .env для создания владельца');
    }
    if (OWNER_PASSWORD.length < 8) {
      throw new Error('OWNER_PASSWORD должен быть не короче 8 символов');
    }
    data.users.push({
      id: crypto.randomUUID(),
      username: OWNER_USERNAME.trim(),
      passwordHash: bcrypt.hashSync(OWNER_PASSWORD, 10),
      role: 'owner',
      createdAt: new Date().toISOString(),
    });
    save();
    console.log(`Создан владелец: ${OWNER_USERNAME.trim()}`);
  }
}

module.exports = {
  init,
  save,
  UPLOADS_DIR,
  get users() { return data.users; },
  get products() { return data.products; },
};
