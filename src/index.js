// ベタ焼きギャラリー — API と画像配信
//   GET    /api/data                 ギャラリー全体（タイトル・アルバム・写真）
//   POST   /api/login                パスワード確認 → 役割を返す
//   PATCH  /api/site                 ギャラリー名の変更（管理者）
//   POST   /api/albums               アルバム作成（アップロード権限）
//   PATCH  /api/albums/:id           アルバム名の変更（管理者 or 作成者）
//   DELETE /api/albums/:id           アルバム削除（管理者 or 作成者）
//   POST   /api/photos               写真追加（multipart: big, thumb, album, name, w, h）
//   PATCH  /api/photos/:id           表示 / 非表示（管理者 or 追加した人）
//   DELETE /api/photos/:id           写真削除（管理者 or 追加した人）
//   GET    /img/:id  /th/:id         画像（R2）
//
// 認証: ヘッダー X-Key にパスワード（ADMIN_KEY または UPLOAD_KEY）、
//       X-Owner にブラウザごとのランダムな ID（自分が追加した物の判定用）。
//       UPLOAD_KEY を設定しない場合、誰でもアップロードできます。

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS site (k TEXT PRIMARY KEY, v TEXT)`,
  `CREATE TABLE IF NOT EXISTS albums (id TEXT PRIMARY KEY, title TEXT NOT NULL, owner TEXT, created_at INTEGER NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS photos (id TEXT PRIMARY KEY, album TEXT NOT NULL, name TEXT NOT NULL, w INTEGER, h INTEGER,
     hidden INTEGER NOT NULL DEFAULT 0, owner TEXT, created_at INTEGER NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS photos_album ON photos(album)`,
];
let ready = null;
const init = env => ready ??= env.DB.batch(SCHEMA.map(s => env.DB.prepare(s))).catch(e => { ready = null; throw e; });

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
});
const err = (status, code) => json({ error: code }, status);
const newId = p => p + crypto.randomUUID().replace(/-/g, '').slice(0, 16);

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const x = new TextEncoder().encode(a), y = new TextEncoder().encode(b);
  if (x.length !== y.length) return false;
  let d = 0; for (let i = 0; i < x.length; i++) d |= x[i] ^ y[i];
  return d === 0;
}
async function hash(s) {
  if (!s || s.length < 16 || s.length > 128) return null;
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('owner:' + s));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('').slice(0, 32);
}
async function who(req, env) {
  const key = req.headers.get('x-key') || '';
  const admin = safeEqual(key, env.ADMIN_KEY);
  const upload = admin || !env.UPLOAD_KEY || safeEqual(key, env.UPLOAD_KEY);
  return { admin, upload, owner: await hash(req.headers.get('x-owner')) };
}
const canManage = (u, row) => u.admin || (!!u.owner && row.owner === u.owner);
const clean = (s, max) => String(s ?? '').replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, max);

async function body(req) { try { return await req.json(); } catch { return {}; } }

async function getData(env, u) {
  const [site, albums, photos] = await env.DB.batch([
    env.DB.prepare(`SELECT v FROM site WHERE k = 'title'`),
    env.DB.prepare(`SELECT id, title, owner, created_at FROM albums ORDER BY created_at DESC`),
    env.DB.prepare(`SELECT id, album, name, w, h, hidden, owner, created_at FROM photos ORDER BY created_at`),
  ]);
  return {
    title: site.results[0]?.v || null,
    role: u.admin ? 'admin' : (u.upload ? 'uploader' : 'viewer'),
    albums: albums.results.map(a => ({ id: a.id, title: a.title, createdAt: a.created_at, mine: canManage(u, a) })),
    photos: photos.results
      .filter(p => !p.hidden || canManage(u, p))
      .map(p => ({ id: p.id, album: p.album, name: p.name, w: p.w, h: p.h, hidden: !!p.hidden, createdAt: p.created_at, mine: canManage(u, p) })),
  };
}

async function removePhotos(env, rows) {
  if (!rows.length) return;
  await env.PHOTOS.delete(rows.flatMap(r => [`img/${r.id}.jpg`, `th/${r.id}.jpg`]));
  await env.DB.batch(rows.map(r => env.DB.prepare(`DELETE FROM photos WHERE id = ?`).bind(r.id)));
}

async function api(req, env, path) {
  await init(env);
  const u = await who(req, env);
  const m = req.method;
  let r;

  if (path === '/api/data' && m === 'GET') return json(await getData(env, u));

  if (path === '/api/login' && m === 'POST') {
    if (!u.admin && !(env.UPLOAD_KEY && u.upload)) return err(401, 'wrong_password');
    return json({ role: u.admin ? 'admin' : 'uploader' });
  }

  if (path === '/api/site' && m === 'PATCH') {
    if (!u.admin) return err(403, 'forbidden');
    const title = clean((await body(req)).title, 80);
    await env.DB.prepare(`INSERT INTO site (k, v) VALUES ('title', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`).bind(title).run();
    return json({ ok: true });
  }

  if (path === '/api/albums' && m === 'POST') {
    if (!u.upload) return err(403, 'forbidden');
    const title = clean((await body(req)).title, 80) || '新しいアルバム';
    const id = newId('a');
    await env.DB.prepare(`INSERT INTO albums (id, title, owner, created_at) VALUES (?, ?, ?, ?)`).bind(id, title, u.owner, Date.now()).run();
    return json({ id });
  }

  if ((r = path.match(/^\/api\/albums\/([a-z0-9]{1,40})$/))) {
    const row = await env.DB.prepare(`SELECT id, owner FROM albums WHERE id = ?`).bind(r[1]).first();
    if (!row) return err(404, 'not_found');
    if (!canManage(u, row)) return err(403, 'forbidden');
    if (m === 'PATCH') {
      const title = clean((await body(req)).title, 80) || '新しいアルバム';
      await env.DB.prepare(`UPDATE albums SET title = ? WHERE id = ?`).bind(title, row.id).run();
      return json({ ok: true });
    }
    if (m === 'DELETE') {
      const ps = await env.DB.prepare(`SELECT id FROM photos WHERE album = ?`).bind(row.id).all();
      for (let i = 0; i < ps.results.length; i += 50) await removePhotos(env, ps.results.slice(i, i + 50));
      await env.DB.prepare(`DELETE FROM albums WHERE id = ?`).bind(row.id).run();
      return json({ ok: true });
    }
  }

  if (path === '/api/photos' && m === 'POST') {
    if (!u.upload) return err(403, 'forbidden');
    let form; try { form = await req.formData(); } catch { return err(400, 'bad_request'); }
    const album = clean(form.get('album'), 40), big = form.get('big'), thumb = form.get('thumb');
    if (!(big instanceof File) || !(thumb instanceof File)) return err(400, 'bad_request');
    if (big.size > 25e6 || thumb.size > 2e6) return err(413, 'too_large');
    const head = new Uint8Array(await big.slice(0, 3).arrayBuffer());
    if (head[0] !== 0xff || head[1] !== 0xd8 || head[2] !== 0xff) return err(415, 'not_jpeg');
    const exists = await env.DB.prepare(`SELECT 1 FROM albums WHERE id = ?`).bind(album).first();
    if (!exists) return err(404, 'album_not_found');
    const id = newId('p'), meta = { httpMetadata: { contentType: 'image/jpeg', cacheControl: 'public, max-age=31536000, immutable' } };
    await env.PHOTOS.put(`img/${id}.jpg`, big.stream(), meta);
    await env.PHOTOS.put(`th/${id}.jpg`, thumb.stream(), meta);
    await env.DB.prepare(`INSERT INTO photos (id, album, name, w, h, hidden, owner, created_at) VALUES (?, ?, ?, ?, ?, 0, ?, ?)`)
      .bind(id, album, clean(form.get('name'), 200) || 'photo.jpg', parseInt(form.get('w')) || null, parseInt(form.get('h')) || null, u.owner, Date.now()).run();
    return json({ id });
  }

  if ((r = path.match(/^\/api\/photos\/([a-z0-9]{1,40})$/))) {
    const row = await env.DB.prepare(`SELECT id, owner FROM photos WHERE id = ?`).bind(r[1]).first();
    if (!row) return err(404, 'not_found');
    if (!canManage(u, row)) return err(403, 'forbidden');
    if (m === 'PATCH') {
      const b = await body(req);
      await env.DB.prepare(`UPDATE photos SET hidden = ? WHERE id = ?`).bind(b.hidden ? 1 : 0, row.id).run();
      return json({ ok: true });
    }
    if (m === 'DELETE') { await removePhotos(env, [row]); return json({ ok: true }); }
  }

  return err(404, 'not_found');
}

async function image(req, env, kind, id) {
  const obj = await env.PHOTOS.get(`${kind}/${id}.jpg`, { onlyIf: req.headers });
  if (!obj) return new Response('Not found', { status: 404 });
  const headers = new Headers();
  obj.writeHttpMetadata(headers);
  headers.set('etag', obj.httpEtag);
  headers.set('cache-control', 'public, max-age=31536000, immutable');
  if (!('body' in obj) || !obj.body) return new Response(null, { status: 304, headers });
  return new Response(obj.body, { headers });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), path = url.pathname;
    try {
      if (path.startsWith('/api/')) return await api(req, env, path);
      const im = path.match(/^\/(img|th)\/([a-z0-9]{1,40})\.jpg$/);
      if (im) return await image(req, env, im[1], im[2]);
      return env.ASSETS.fetch(req);
    } catch (e) {
      console.error(e);
      return err(500, 'server_error');
    }
  },
};
