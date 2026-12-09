require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const multer = require('multer');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

if (!process.env.SESSION_SECRET || !process.env.DATA_ENCRYPTION_KEY) {
  console.error('Missing SESSION_SECRET or DATA_ENCRYPTION_KEY. Copy .env.example to .env and configure secrets.');
  process.exit(1);
}
const ENC_KEY = Buffer.from(process.env.DATA_ENCRYPTION_KEY, 'hex');
if (ENC_KEY.length !== 32) {
  console.error('DATA_ENCRYPTION_KEY must be exactly 64 hexadecimal characters (32 bytes).');
  process.exit(1);
}

const db = new sqlite3.Database(path.join(DATA_DIR, 'app.sqlite'));
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL, created_at TEXT NOT NULL
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS applicants (
    id INTEGER PRIMARY KEY AUTOINCREMENT, phone_enc TEXT NOT NULL,
    national_enc TEXT NOT NULL, phone_lookup TEXT UNIQUE NOT NULL,
    national_lookup TEXT UNIQUE NOT NULL, photo_enc TEXT NOT NULL,
    signature_enc TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL
  )`);
  db.run(`CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, admin_id INTEGER,
    action TEXT NOT NULL, applicant_id INTEGER, created_at TEXT NOT NULL
  )`);
});

function encrypt(buffer) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  const body = Buffer.concat([cipher.update(buffer), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64');
}
function decrypt(encoded) {
  const all = Buffer.from(encoded, 'base64');
  const iv = all.subarray(0, 12), tag = all.subarray(12, 28), body = all.subarray(28);
  const decipher = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]);
}
function lookup(value) {
  return crypto.createHmac('sha256', ENC_KEY).update(value).digest('hex');
}
function run(sql, params=[]) {
  return new Promise((resolve,reject)=>db.run(sql,params,function(err){err?reject(err):resolve(this)}));
}
function get(sql, params=[]) {
  return new Promise((resolve,reject)=>db.get(sql,params,(err,row)=>err?reject(err):resolve(row)));
}
function all(sql, params=[]) {
  return new Promise((resolve,reject)=>db.all(sql,params,(err,rows)=>err?reject(err):resolve(rows)));
}
const asyncRoute = fn => (req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);

app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'"],
    scriptSrc: ["'self'"], imgSrc: ["'self'", "data:"], connectSrc: ["'self'"],
    objectSrc: ["'none'"], frameAncestors: ["'none'"]
  }
}}));
app.use(express.json({limit:'1mb'}));
app.use(express.urlencoded({extended:false,limit:'1mb'}));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: DATA_DIR }),
  secret: process.env.SESSION_SECRET,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly:true, sameSite:'strict', secure:process.env.NODE_ENV==='production', maxAge: 1000*60*60*4 }
}));
app.use((req,res,next)=>{
  if (!req.session.csrf) req.session.csrf = crypto.randomBytes(24).toString('hex');
  res.setHeader('Cache-Control','no-store');
  next();
});
app.use(express.static(path.join(ROOT,'public')));
const authLimiter = rateLimit({windowMs:15*60*1000,limit:8,standardHeaders:true,legacyHeaders:false});
const registerLimiter = rateLimit({windowMs:60*60*1000,limit:5,standardHeaders:true,legacyHeaders:false});
const upload = multer({storage:multer.memoryStorage(),limits:{fileSize:5*1024*1024,files:1}});
const requireCsrf = (req,res,next)=>{
  if (!req.headers['x-csrf-token'] || req.headers['x-csrf-token'] !== req.session.csrf)
    return res.status(403).json({error:'درخواست معتبر نیست؛ صفحه را تازه‌سازی کنید.'});
  next();
};
const requireAdmin = (req,res,next)=>req.session.adminId?next():res.status(401).json({error:'ابتدا وارد پنل مدیریت شوید.'});
function captchaText(){return crypto.randomBytes(4).toString('hex').slice(0,5).toUpperCase();}
function captchaSvg(text){
  const safe = text.split('').map((c,i)=>`<text x="${18+i*24}" y="${34+(i%2?3:-2)}" font-size="24" font-family="monospace" font-weight="bold" fill="#213f86" transform="rotate(${(i%3-1)*8} ${18+i*24} 28)">${c}</text>`).join('');
  return `<svg xmlns="http://www.w3.org/2000/svg" width="145" height="52"><rect width="100%" height="100%" rx="8" fill="#eaf0ff"/><path d="M0 12L145 42M0 40L145 9" stroke="#b6c8ef"/>${safe}</svg>`;
}
app.get('/api/captcha',(req,res)=>{
  const text=captchaText(); req.session.captcha=text;
  res.type('svg').send(captchaSvg(text));
});
app.get('/api/csrf',(req,res)=>res.json({token:req.session.csrf}));
app.post('/api/register',registerLimiter,requireCsrf,upload.single('photo'),asyncRoute(async(req,res)=>{
  const {phone,nationalId,captcha,signature}=req.body;
  const cleanPhone=String(phone||'').trim();
  const cleanNational=String(nationalId||'').trim();
  if (!/^09\d{9}$/.test(cleanPhone)) return res.status(400).json({error:'شماره موبایل معتبر نیست.'});
  if (!/^\d{10}$/.test(cleanNational)) return res.status(400).json({error:'کد ملی باید ۱۰ رقم باشد.'});
  if (!req.session.captcha || String(captcha||'').toUpperCase()!==req.session.captcha) {
    req.session.captcha=null; return res.status(400).json({error:'کپچا صحیح نیست. کد تازه دریافت کنید.'});
  }
  req.session.captcha=null;
  if (!req.file || !req.file.mimetype.startsWith('image/')) return res.status(400).json({error:'بارگذاری عکس الزامی است.'});
  if (!/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(String(signature||''))) return res.status(400).json({error:'امضای معتبر ثبت نشده است.'});
  const sig=Buffer.from(signature.split(',')[1],'base64');
  if (sig.length>1024*1024) return res.status(400).json({error:'حجم امضا بیش از حد مجاز است.'});
  try {
    await run(`INSERT INTO applicants(phone_enc,national_enc,phone_lookup,national_lookup,photo_enc,signature_enc,status,created_at)
      VALUES(?,?,?,?,?,?,?,?)`,[
      encrypt(Buffer.from(cleanPhone)),encrypt(Buffer.from(cleanNational)),lookup(cleanPhone),lookup(cleanNational),
      encrypt(req.file.buffer),encrypt(sig),'pending',new Date().toISOString()
    ]);
    res.json({ok:true,message:'درخواست شما ثبت شد و پس از بررسی مدیر اعلام نتیجه می‌شود.'});
  } catch(e) {
    if (String(e.message).includes('UNIQUE')) return res.status(409).json({error:'این شماره موبایل یا کد ملی قبلاً ثبت شده است.'});
    throw e;
  }
}));
app.post('/api/admin/login',authLimiter,requireCsrf,asyncRoute(async(req,res)=>{
  const {username,password,captcha}=req.body;
  if (!req.session.captcha || String(captcha||'').toUpperCase()!==req.session.captcha) {
    req.session.captcha=null; return res.status(400).json({error:'کپچا صحیح نیست.'});
  }
  req.session.captcha=null;
  const admin=await get('SELECT * FROM admins WHERE username=?',[String(username||'')]);
  if (!admin || !(await bcrypt.compare(String(password||''),admin.password_hash)))
    return res.status(401).json({error:'نام کاربری یا رمز عبور اشتباه است.'});
  req.session.adminId=admin.id;
  req.session.adminName=admin.username;
  res.json({ok:true,username:admin.username});
}));
app.post('/api/admin/logout',requireCsrf,requireAdmin,(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/admin/me',requireAdmin,(req,res)=>res.json({username:req.session.adminName}));
app.get('/api/admin/applicants',requireAdmin,asyncRoute(async(req,res)=>{
  const rows=await all('SELECT * FROM applicants ORDER BY id DESC');
  res.json(rows.map(r=>({id:r.id,phone:decrypt(r.phone_enc).toString(),nationalId:decrypt(r.national_enc).toString(),status:r.status,createdAt:r.created_at})));
}));
app.get('/api/admin/file/:id/:kind',requireAdmin,asyncRoute(async(req,res)=>{
  const row=await get('SELECT photo_enc,signature_enc FROM applicants WHERE id=?',[Number(req.params.id)]);
  if(!row)return res.sendStatus(404);
  const kind=req.params.kind;
  if(!['photo','signature'].includes(kind))return res.sendStatus(404);
  const data=decrypt(kind==='photo'?row.photo_enc:row.signature_enc);
  res.type('png').send(data);
}));
app.post('/api/admin/applicants/:id/status',requireAdmin,requireCsrf,asyncRoute(async(req,res)=>{
  const status=String(req.body.status||'');
  if(!['approved','rejected','pending'].includes(status))return res.status(400).json({error:'وضعیت نامعتبر است.'});
  const result=await run('UPDATE applicants SET status=? WHERE id=?',[status,Number(req.params.id)]);
  if(!result.changes)return res.sendStatus(404);
  await run('INSERT INTO audit_log(admin_id,action,applicant_id,created_at) VALUES(?,?,?,?)',
    [req.session.adminId,'status:'+status,Number(req.params.id),new Date().toISOString()]);
  res.json({ok:true});
}));
app.delete('/api/admin/applicants/:id',requireAdmin,requireCsrf,asyncRoute(async(req,res)=>{
  await run('DELETE FROM applicants WHERE id=?',[Number(req.params.id)]);
  await run('INSERT INTO audit_log(admin_id,action,applicant_id,created_at) VALUES(?,?,?,?)',
    [req.session.adminId,'delete',Number(req.params.id),new Date().toISOString()]);
  res.json({ok:true});
}));
app.use((err,req,res,next)=>{
  console.error(err);
  if(err instanceof multer.MulterError)return res.status(400).json({error:'فایل معتبر نیست یا حجم آن بیش از حد مجاز است.'});
  res.status(500).json({error:'خطای داخلی سرور. لطفاً بعداً تلاش کنید.'});
});
app.listen(PORT,()=>console.log(`Gharardad Otagh running on http://localhost:${PORT}`));
