const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');

const { DATABASE_URL, JWT_SECRET, PORT = 3000 } = process.env;
if (!DATABASE_URL || !JWT_SECRET) throw new Error('Set DATABASE_URL and JWT_SECRET in .env');
const db = new Pool({ connectionString: DATABASE_URL });
const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const fail = (status, message) => Object.assign(new Error(message), { status });
const text = (value, name, max) => {
  const s = String(value || '').trim();
  if (!s || s.length > max) throw fail(400, `${name} must be 1 to ${max} characters`);
  return s;
};
const auth = (req, res, next) => {
  try { req.userId = jwt.verify((req.headers.authorization || '').slice(7), JWT_SECRET).id; }
  catch { throw fail(401, 'Please log in'); }
  next();
};
const session = u => ({ id: u.id, name: u.name, token: jwt.sign({ id: u.id }, JWT_SECRET, { expiresIn: '1d' }) });

app.post('/api/register', async (req, res) => {
  const name = text(req.body.name, 'Name', 50);
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!email.includes('@') || password.length < 8) throw fail(400, 'Enter an email and a password of 8+ characters');
  const u = (await db.query(
    'INSERT INTO users(name,email,password_hash) VALUES($1,$2,$3) ON CONFLICT DO NOTHING RETURNING *',
    [name, email, await bcrypt.hash(password, 10)])).rows[0];
  if (!u) throw fail(409, 'That email is already registered');
  res.status(201).json(session(u));
});
app.post('/api/login', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const u = (await db.query('SELECT * FROM users WHERE email=$1', [email])).rows[0];
  if (!u || !await bcrypt.compare(String(req.body.password || ''), u.password_hash))
    throw fail(401, 'Wrong email or password');
  res.json(session(u));
});

const POSTS = 'SELECT p.*, u.name AS author FROM posts p JOIN users u ON u.id=p.user_id';
app.param('id', (req, res, next, id) => {
  if (!/^\d{1,9}$/.test(id)) throw fail(404, 'Not found');
  next();
});
app.get('/api/posts', async (req, res) => {
  res.json((await db.query(`${POSTS} ORDER BY p.id DESC`)).rows);
});
app.get('/api/posts/:id', async (req, res) => {
  const post = (await db.query(`${POSTS} WHERE p.id=$1`, [req.params.id])).rows[0];
  if (!post) throw fail(404, 'Post not found');
  post.comments = (await db.query(
    'SELECT c.*, u.name AS author FROM comments c JOIN users u ON u.id=c.user_id WHERE post_id=$1 ORDER BY c.id',
    [post.id])).rows;
  res.json(post);
});
const fields = b => [text(b.title, 'Title', 150), text(b.body, 'Post', 20000)];
app.post('/api/posts', auth, async (req, res) => {
  const r = await db.query('INSERT INTO posts(title,body,user_id) VALUES($1,$2,$3) RETURNING *', [...fields(req.body), req.userId]);
  res.status(201).json(r.rows[0]);
});
app.put('/api/posts/:id', auth, async (req, res) => {
  const r = await db.query('UPDATE posts SET title=$1,body=$2 WHERE id=$3 AND user_id=$4 RETURNING *',
    [...fields(req.body), req.params.id, req.userId]);
  if (!r.rows[0]) throw fail(403, 'You can only edit your own posts');
  res.json(r.rows[0]);
});
app.delete('/api/posts/:id', auth, async (req, res) => {
  const r = await db.query('DELETE FROM posts WHERE id=$1 AND user_id=$2', [req.params.id, req.userId]);
  if (!r.rowCount) throw fail(403, 'You can only delete your own posts');
  res.sendStatus(204);
});
app.post('/api/posts/:id/comments', auth, async (req, res) => {
  const r = await db.query(
    'INSERT INTO comments(post_id,user_id,body) SELECT id,$2,$3 FROM posts WHERE id=$1 RETURNING *',
    [req.params.id, req.userId, text(req.body.body, 'Comment', 2000)]);
  if (!r.rows[0]) throw fail(404, 'Post not found');
  res.status(201).json(r.rows[0]);
});
// A comment can be removed by its writer or by the owner of the post
app.delete('/api/comments/:id', auth, async (req, res) => {
  const r = await db.query(
    `DELETE FROM comments c USING posts p WHERE c.id=$1 AND p.id=c.post_id AND (c.user_id=$2 OR p.user_id=$2)`,
    [req.params.id, req.userId]);
  if (!r.rowCount) throw fail(403, 'You cannot delete this comment');
  res.sendStatus(204);
});

app.use((err, req, res, next) => {
  if (!err.status) console.error(err);
  res.status(err.status || 500).json({ error: err.status ? err.message : 'Something went wrong' });
});
(async () => {
  await db.query(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));
  app.listen(PORT, () => console.log(`Blog running at http://localhost:${PORT}`));
})();
