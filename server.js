
const express=require('express');
const crypto=require('crypto');
const fs=require('fs');
const path=require('path');
const app=express();
const USER=process.env.PORTAL_USER;
const PASS=process.env.PORTAL_PASS;
const SECRET=process.env.SESSION_SECRET||'change-me-on-render';
const DATA_FILE=path.join(__dirname,'data.json');
let pool=null;
if(process.env.DATABASE_URL){ const {Pool}=require('pg'); pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:false}}); }
function seedData(){ try{ return require('./data.json'); }catch(e){ try{ return JSON.parse(fs.readFileSync(DATA_FILE,'utf8')); }catch(e2){ return []; } } }
async function ensureTable(){
  await pool.query('CREATE TABLE IF NOT EXISTS app_data (id INT PRIMARY KEY, data JSONB NOT NULL)');
  const r=await pool.query('SELECT data FROM app_data WHERE id=1');
  if(!r.rows.length || !Array.isArray(r.rows[0].data) || !r.rows[0].data.length){
    const seed=seedData();
    await pool.query('INSERT INTO app_data(id,data) VALUES(1,$1::jsonb) ON CONFLICT(id) DO UPDATE SET data=EXCLUDED.data',[JSON.stringify(seed)]);
    return seed;
  }
  return r.rows[0].data;
}
app.use(express.json({limit:'10mb'}));
function sign(v){return crypto.createHmac('sha256',SECRET).update(v).digest('hex');}
function makeToken(){const exp=Date.now()+1000*60*60*12;const v=USER+'.'+exp;return v+'.'+sign(v);}
function isAuthed(req){
  const c=(req.headers.cookie||'').split(';').map(s=>s.trim()).find(s=>s.startsWith('session='));
  if(!c) return false;
  const t=decodeURIComponent(c.slice(8)); const parts=t.split('.');
  if(parts.length!==3) return false;
  const v=parts[0]+'.'+parts[1];
  return parts[0]===USER && Number(parts[1])>Date.now() && crypto.timingSafeEqual(Buffer.from(parts[2]),Buffer.from(sign(v)));
}
function requireAuth(req,res,next){ if(!isAuthed(req)) return res.status(401).json({ok:false}); next(); }
app.post('/api/login',(req,res)=>{
  if(!USER||!PASS) return res.status(500).json({ok:false,error:'Set PORTAL_USER and PORTAL_PASS on Render'});
  const {user,pass}=req.body||{};
  if(user!==USER||pass!==PASS) return res.status(401).json({ok:false});
  res.setHeader('Set-Cookie','session='+encodeURIComponent(makeToken())+'; HttpOnly; Path=/; SameSite=Lax; Max-Age=43200'+(req.secure||req.headers['x-forwarded-proto']==='https'?'; Secure':''));
  res.json({ok:true});
});
app.post('/api/logout',(req,res)=>{res.setHeader('Set-Cookie','session=; HttpOnly; Path=/; Max-Age=0');res.json({ok:true});});
app.get('/api/me',requireAuth,(req,res)=>res.json({ok:true,user:USER}));
app.get('/api/data',requireAuth,async(req,res)=>{
  try{ if(pool) return res.json(await ensureTable()); res.type('json').send(fs.readFileSync(DATA_FILE,'utf8')); }
  catch(e){ console.error(e); res.status(500).json({ok:false}); }
});
app.post('/api/data',requireAuth,async(req,res)=>{
  if(!Array.isArray(req.body)) return res.status(400).json({ok:false});
  try{
    if(pool){ await pool.query('CREATE TABLE IF NOT EXISTS app_data (id INT PRIMARY KEY, data JSONB NOT NULL)'); await pool.query('INSERT INTO app_data(id,data) VALUES(1,$1::jsonb) ON CONFLICT(id) DO UPDATE SET data=EXCLUDED.data',[JSON.stringify(req.body)]); }
    else fs.writeFileSync(DATA_FILE,JSON.stringify(req.body));
    res.json({ok:true});
  }catch(e){ console.error(e); res.status(500).json({ok:false}); }
});
// Serve only the page files, never data.json or server.js
['index.html','manifest.json','sw.js','icon-192.png'].forEach(f=>{
  app.get('/'+(f==='index.html'?'':f),(req,res)=>res.sendFile(path.join(__dirname,f)));
});
app.listen(process.env.PORT||3000,()=>console.log('Alex Area running'));
