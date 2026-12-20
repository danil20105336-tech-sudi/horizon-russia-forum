const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const path = require('path');

const app = express();
const db = new Database(process.env.DB_FILE || 'forum.sqlite');
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS topics(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, section TEXT NOT NULL DEFAULT 'Общее', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS replies(id INTEGER PRIMARY KEY, topic_id INTEGER NOT NULL, user_id INTEGER NOT NULL, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, topic_id INTEGER, reason TEXT NOT NULL, status TEXT DEFAULT 'Новая', created_at TEXT DEFAULT CURRENT_TIMESTAMP);
`);
app.use(helmet({contentSecurityPolicy: false}));
app.use(express.urlencoded({extended:false}));
app.use(express.json());
app.use(session({
  store: new SQLiteStore({db: 'sessions.sqlite', dir: process.env.DATA_DIR || '.'}),
  secret: process.env.SESSION_SECRET || 'change-this-secret-before-launch',
  resave: false, saveUninitialized: false,
  cookie: {httpOnly:true, sameSite:'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7*24*60*60*1000}
}));
app.use(express.static(path.join(__dirname, 'public')));
const user = req => req.session.user;
const requireAuth = (req,res,next) => user(req) ? next() : res.status(401).json({error:'Сначала войдите в аккаунт'});
const requireAdmin = (req,res,next) => user(req)?.role === 'admin' ? next() : res.status(403).json({error:'Доступ только для администрации'});
app.get('/api/me',(req,res)=>res.json({user:user(req)||null}));
app.post('/api/register', async (req,res)=>{
  const {username,password}=req.body||{};
  if(!/^[a-zA-Z0-9_]{3,20}$/.test(username||'') || (password||'').length<8) return res.status(400).json({error:'Логин: 3–20 символов (латиница, цифры, _), пароль: от 8 символов'});
  try {
    const hash=await bcrypt.hash(password,12);
    const info=db.prepare('INSERT INTO users(username,password) VALUES(?,?)').run(username,hash);
    req.session.user={id:Number(info.lastInsertRowid),username,role:'user'};
    res.json({user:req.session.user});
  } catch(e){res.status(409).json({error:'Такой логин уже занят'});}
});
app.post('/api/login',async(req,res)=>{
  const row=db.prepare('SELECT * FROM users WHERE username=?').get(req.body.username||'');
  if(!row || !(await bcrypt.compare(req.body.password||'',row.password))) return res.status(401).json({error:'Неверный логин или пароль'});
  req.session.user={id:row.id,username:row.username,role:row.role}; res.json({user:req.session.user});
});
app.post('/api/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/topics',(req,res)=>{
  const rows=db.prepare(`SELECT t.id,t.title,t.body,t.section,t.created_at,u.username,
  (SELECT COUNT(*) FROM replies r WHERE r.topic_id=t.id) replies
  FROM topics t JOIN users u ON u.id=t.user_id ORDER BY t.id DESC`).all();
  res.json(rows);
});
app.post('/api/topics',requireAuth,(req,res)=>{
  const title=(req.body.title||'').trim(), body=(req.body.body||'').trim(), section=(req.body.section||'Общее').trim();
  if(title.length<4||title.length>100||body.length<5||body.length>10000) return res.status(400).json({error:'Проверьте длину заголовка и сообщения'});
  const info=db.prepare('INSERT INTO topics(user_id,title,body,section) VALUES(?,?,?,?)').run(user(req).id,title,body,section.slice(0,40));
  res.json({id:Number(info.lastInsertRowid)});
});
app.get('/api/topics/:id',(req,res)=>{
  const topic=db.prepare('SELECT t.*,u.username FROM topics t JOIN users u ON u.id=t.user_id WHERE t.id=?').get(req.params.id);
  if(!topic) return res.status(404).json({error:'Тема не найдена'});
  const replies=db.prepare('SELECT r.*,u.username FROM replies r JOIN users u ON u.id=r.user_id WHERE topic_id=? ORDER BY r.id').all(req.params.id);
  res.json({topic,replies});
});
app.post('/api/topics/:id/replies',requireAuth,(req,res)=>{
  const body=(req.body.body||'').trim();
  if(body.length<2||body.length>5000) return res.status(400).json({error:'Сообщение должно содержать от 2 до 5000 символов'});
  if(!db.prepare('SELECT id FROM topics WHERE id=?').get(req.params.id)) return res.status(404).json({error:'Тема не найдена'});
  db.prepare('INSERT INTO replies(topic_id,user_id,body) VALUES(?,?,?)').run(req.params.id,user(req).id,body);
  res.json({ok:true});
});
app.post('/api/reports',requireAuth,(req,res)=>{
  const reason=(req.body.reason||'').trim();
  if(reason.length<5) return res.status(400).json({error:'Опишите причину жалобы'});
  db.prepare('INSERT INTO reports(user_id,topic_id,reason) VALUES(?,?,?)').run(user(req).id,req.body.topic_id||null,reason);
  res.json({ok:true});
});
app.get('/api/admin/reports',requireAuth,requireAdmin,(req,res)=>res.json(db.prepare(`SELECT r.*,u.username FROM reports r JOIN users u ON u.id=r.user_id ORDER BY r.id DESC`).all()));
app.post('/api/admin/role',requireAuth,requireAdmin,(req,res)=>{
  const {username,role}=req.body;
  if(!['user','moderator','admin'].includes(role)) return res.status(400).json({error:'Недопустимая роль'});
  const result=db.prepare('UPDATE users SET role=? WHERE username=?').run(role,username);
  res.json({updated:result.changes});
});
app.get('/health',(req,res)=>res.send('ok'));
const port=process.env.PORT||3000;
app.listen(port,'0.0.0.0',()=>console.log(`HORIZON RUSSIA forum listening on ${port}`));
