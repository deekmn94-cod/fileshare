// ເວັບສົ່ງຟາຍ: ໃຊ້ Node.js 18+ ບໍ່ຕ້ອງ npm install
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { pipeline } = require('stream');

const PORT = process.env.PORT || 3000;
const DIR = path.join(__dirname, 'data');
const GB = 1024 ** 3;
const MAX_FILE = 2 * GB;            // ຂະໜາດສູງສຸດຕໍ່ຟາຍ
const MAX_TOTAL = 10 * GB;          // ບ່ອນເກັບລວມ
const TTL = 24 * 3600e3;            // ອາຍຸຟາຍ 24 ຊົ່ວໂມງ
const CHUNK = 5 * 1024 * 1024;      // ອັບໂຫຼດເທື່ອລະ 5MB
const meta = new Map(), fails = new Map(), tokens = new Map();
fs.mkdirSync(DIR, { recursive: true });

const bin = id => path.join(DIR, id + '.bin');
const info = id => path.join(DIR, id + '.json');
const save = m => fs.writeFileSync(info(m.id), JSON.stringify(m));
for (const f of fs.readdirSync(DIR)) if (f.endsWith('.json')) {
  try { const m = JSON.parse(fs.readFileSync(path.join(DIR, f))); meta.set(m.id, m); } catch {}
}
const expired = m => Date.now() > m.created + TTL || (!m.done && Date.now() > m.touched + 3600e3);
function sweep() {
  for (const m of meta.values()) if (expired(m)) {
    meta.delete(m.id);
    for (const f of [bin(m.id), info(m.id)]) fs.rm(f, { force: true }, () => {});
  }
  for (const [k, f] of fails) if (Date.now() > f.until) fails.delete(k);
  for (const [k, t] of tokens) if (Date.now() > t.until) tokens.delete(k);
}
sweep(); setInterval(sweep, 60e3);

const random = n => crypto.randomBytes(n).toString('base64url');
const scrypt = (pw, salt) => crypto.scryptSync(pw, salt, 32);
const norm = s => s.normalize('NFC').trim().toLowerCase();
function freeName() {   // ສ້າງຊື່ອັດຕະໂນມັດ: A1, A2, A3, ...
  const taken = new Set([...meta.values()].map(m => norm(m.user || '')));
  let n = 1;
  while (taken.has('a' + n)) n++;
  return 'A' + n;
}
const send = (res, code, obj) => {
  res.writeHead(code, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
};
const body = (req, max) => new Promise((ok, no) => {
  const parts = []; let n = 0;
  req.on('data', d => { n += d.length; if (n > max) { req.destroy(); no(new Error('big')); } else parts.push(d); });
  req.on('end', () => ok(Buffer.concat(parts)));
  req.on('error', no);
  req.on('aborted', () => no(new Error('aborted')));
});

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    const [, a, b, id] = url.pathname.split('/');

    if (req.method === 'GET' && url.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return pipeline(fs.createReadStream(path.join(__dirname, 'index.html')), res, () => {});
    }

    if (req.method === 'POST' && a === 'api' && b === 'start') {
      const { name, size, password } = JSON.parse(await body(req, 4096));
      if (typeof name !== 'string' || !name || !Number.isInteger(size) || size < 1 ||
          typeof password !== 'string' || password.length < 6)
        return send(res, 400, { error: 'ຂໍ້ມູນບໍ່ຖືກຕ້ອງ (ຟາຍຕ້ອງບໍ່ວ່າງ)' });
      sweep();
      const used = [...meta.values()].reduce((s, m) => s + m.size, 0);
      if (size > MAX_FILE) return send(res, 413, { error: 'ຟາຍໃຫຍ່ເກີນກຳນົດ' });
      if (used + size > MAX_TOTAL) return send(res, 507, { error: 'ບ່ອນເກັບເຕັມ ລອງໃໝ່ພາຍຫຼັງ' });
      const salt = random(16);
      const m = { id: random(9), key: random(18), user: freeName(), name: [...name].slice(0, 200).join(''), size,
        salt, hash: scrypt(password, salt).toString('hex'), created: Date.now(), touched: Date.now(), done: false };
      fs.writeFileSync(bin(m.id), ''); save(m); meta.set(m.id, m);
      return send(res, 200, { id: m.id, key: m.key, chunk: CHUNK, user: m.user });
    }

    if (req.method === 'PUT' && a === 'api' && b === 'chunk') {
      const m = meta.get(id);
      if (!m || req.headers['x-key'] !== m.key) return send(res, 403, { error: 'ບໍ່ອະນຸຍາດ' });
      const data = await body(req, CHUNK);
      if (m.done) return send(res, 200, { offset: m.size });
      const have = fs.statSync(bin(id)).size;
      if (Number(url.searchParams.get('offset')) !== have) return send(res, 409, { offset: have });
      if (have + data.length > m.size) return send(res, 400, { error: 'ຂະໜາດບໍ່ກົງ' });
      fs.appendFileSync(bin(id), data);
      m.touched = Date.now(); m.done = have + data.length === m.size; save(m);
      return send(res, 200, { offset: have + data.length });
    }

    if (req.method === 'POST' && a === 'api' && b === 'open') {
      const { user, password } = JSON.parse(await body(req, 4096));
      const who = norm(String(user));
      let f = fails.get(who);
      if (!f || Date.now() > f.until) f = { n: 0, until: Date.now() + 15 * 60e3 };
      if (f.n >= 10) return send(res, 429, { error: 'ໃສ່ຜິດຫຼາຍເກີນໄປ ລໍຖ້າ 15 ນາທີ' });
      const m = [...meta.values()].find(m => m.done && !expired(m) && norm(m.user || '') === who);
      if (!m || !crypto.timingSafeEqual(scrypt(String(password), m.salt), Buffer.from(m.hash, 'hex'))) {
        f.n++; fails.set(who, f);
        return send(res, 401, { error: 'ຊື່ ຫຼື ລະຫັດຜ່ານບໍ່ຖືກ' });
      }
      const token = random(18);
      tokens.set(token, { id: m.id, until: Date.now() + 3600e3 });
      return send(res, 200, { name: m.name, size: m.size, url: '/d/' + token });
    }

    if (req.method === 'GET' && a === 'd') {
      const t = tokens.get(b), m = t && meta.get(t.id);
      if (!m || Date.now() > t.until || expired(m)) return send(res, 404, { error: 'ລິ້ງໝົດອາຍຸ' });
      const safe = encodeURIComponent(m.name).replace(/['()*]/g, c => '%' + c.charCodeAt(0).toString(16));
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': m.size,
        'Content-Disposition': "attachment; filename*=UTF-8''" + safe, 'X-Content-Type-Options': 'nosniff' });
      return pipeline(fs.createReadStream(bin(m.id)), res, () => {});
    }
    send(res, 404, { error: 'not found' });
  } catch {
    if (!res.headersSent) send(res, 400, { error: 'ຄຳຂໍບໍ່ຖືກຕ້ອງ' }); else res.destroy();
  }
}).listen(PORT, () => console.log('ເປີດ http://localhost:' + PORT));
