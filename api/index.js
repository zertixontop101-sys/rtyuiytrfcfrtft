'use strict';
const express = require('express');
const fs      = require('fs');
const path    = require('path');
const crypto  = require('crypto');

const app   = express();
const PORT  = process.env.PORT || 3000;
const OWNER = 'privateuseonly1011@gmail.com';
const IS_VERCEL = !!(process.env.VERCEL || process.env.VERCEL_ENV);

// ── Storage: /tmp on Vercel, ./data locally ───────────────────────────────────
const DATA = IS_VERCEL ? '/tmp/fc_data' : path.join(__dirname, '..', 'data');
const UPLOAD_DIR = path.join(DATA, 'uploads');
function mkdir(d) { try { fs.mkdirSync(d, { recursive: true }); } catch(e) {} }
function readJSON(f, def) {
  try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch(e) { return def; }
}
function writeJSON(f, d) {
  try { mkdir(path.dirname(f)); fs.writeFileSync(f, JSON.stringify(d)); } catch(e) {}
}

mkdir(DATA); mkdir(UPLOAD_DIR);

// ── In-memory store (fast reads, persisted to /tmp on writes) ─────────────────
const DB = {
  users:    readJSON(path.join(DATA,'users.json'),    []),
  bookings: readJSON(path.join(DATA,'bookings.json'), []),
  cars:     readJSON(path.join(DATA,'cars.json'),     []),
  clients:  readJSON(path.join(DATA,'clients.json'),  []),
  jobs:     readJSON(path.join(DATA,'jobs.json'),     []),
  requests: readJSON(path.join(DATA,'requests.json'), []),
  incidents:readJSON(path.join(DATA,'incidents.json'),[]),
};
function save(key) { writeJSON(path.join(DATA, key+'.json'), DB[key]); }

// ── Seed owner admin ──────────────────────────────────────────────────────────
const SECRET = process.env.AUTH_SALT || 'fc_secret_2026';
function hash(p) { return crypto.createHmac('sha256',SECRET).update(p).digest('hex'); }
function makeToken(uid) {
  const pl = uid+':'+Date.now();
  const sig = crypto.createHmac('sha256',SECRET).update(pl).digest('hex').slice(0,24);
  return Buffer.from(pl).toString('base64url')+'.'+sig;
}
function readToken(tok) {
  try {
    const [enc,sig] = (tok||'').split('.');
    if(!enc||!sig) return null;
    const pl = Buffer.from(enc,'base64url').toString();
    if(crypto.createHmac('sha256',SECRET).update(pl).digest('hex').slice(0,24)!==sig) return null;
    return pl.split(':')[0];
  } catch(e){ return null; }
}

if (!DB.users.find(u=>u.email===OWNER)) {
  DB.users.push({ id:'admin_1', name:'Admin', username:'admin', email:OWNER,
    password:hash('admin123'), role:'admin', createdAt:new Date().toISOString(),
    phone:'', address:'', dob:'', license:'', profileComplete:true, approved:true });
  save('users');
}

// ── Middleware ────────────────────────────────────────────────────────────────
app.use(express.json({ limit:'30mb' }));
app.use(express.urlencoded({ extended:true }));
app.use(function(req,res,next){
  res.setHeader('Access-Control-Allow-Origin','*');
  res.setHeader('Access-Control-Allow-Headers','Content-Type,x-auth-token');
  res.setHeader('Access-Control-Allow-Methods','GET,POST,PUT,PATCH,DELETE,OPTIONS');
  if(req.method==='OPTIONS') return res.sendStatus(200);
  next();
});

function auth(req,res,next) {
  const uid = readToken(req.headers['x-auth-token']);
  if(!uid) return res.status(401).json({error:'Not authenticated'});
  const u = DB.users.find(u=>u.id===uid);
  if(!u) return res.status(401).json({error:'Session expired — please sign in again'});
  req.user = u; next();
}
function adminOnly(req,res,next){
  if(req.user.role!=='admin') return res.status(403).json({error:'Admin only'});
  next();
}

// ── Health ────────────────────────────────────────────────────────────────────
app.get('/api/health', (_,res)=>res.json({ok:true,ts:Date.now(),env:IS_VERCEL?'vercel':'local'}));

// ── Auth ──────────────────────────────────────────────────────────────────────
app.post('/api/auth/signup', (req,res)=>{
  try {
    const {name,username,email,password}=req.body||{};
    if(!name||!email||!password) return res.status(400).json({error:'Name, email and password required'});
    if(password.length<6) return res.status(400).json({error:'Password must be 6+ characters'});
    const norm=email.toLowerCase().trim();
    if(DB.users.find(u=>u.email===norm)) return res.status(409).json({error:'Email already registered'});
    const uname=(username||'').trim().toLowerCase()||name.trim().toLowerCase().replace(/[^a-z0-9_]/g,'').slice(0,20)||'user'+Date.now();
    if(DB.users.find(u=>u.username===uname)) return res.status(409).json({error:'Username already taken'});
    const role=norm===OWNER?'admin':'customer';
    const user={id:'u_'+Date.now(),name:name.trim(),username:uname,email:norm,
      password:hash(password),role,createdAt:new Date().toISOString(),
      phone:'',address:'',dob:'',license:'',profileComplete:false,approved:true};
    DB.users.push(user); save('users');
    const {password:_,...safe}=user;
    res.json({token:makeToken(user.id),user:safe});
  } catch(e){res.status(500).json({error:e.message});}
});

app.post('/api/auth/login', (req,res)=>{
  try {
    const {email,password}=req.body||{};
    if(!email||!password) return res.status(400).json({error:'Email and password required'});
    const u=DB.users.find(u=>u.email===email.toLowerCase().trim());
    if(!u||u.password!==hash(password)) return res.status(401).json({error:'Invalid email or password'});
    const {password:_,...safe}=u;
    res.json({token:makeToken(u.id),user:safe});
  } catch(e){res.status(500).json({error:e.message});}
});

app.get('/api/auth/me', auth, (req,res)=>{
  const {password:_,...safe}=req.user; res.json(safe);
});

app.post('/api/auth/logout', (_,res)=>res.json({ok:true}));

app.put('/api/auth/profile', auth, (req,res)=>{
  const idx=DB.users.findIndex(u=>u.id===req.user.id);
  if(idx<0) return res.status(404).json({error:'User not found'});
  ['name','phone','address','dob','license','avatar','profileComplete','username']
    .forEach(k=>{ if(req.body[k]!==undefined) DB.users[idx][k]=req.body[k]; });
  save('users');
  const {password:_,...safe}=DB.users[idx];
  res.json(safe);
});

app.post('/api/auth/set-password', auth, (req,res)=>{
  const {password}=req.body||{};
  if(!password||password.length<6) return res.status(400).json({error:'Min 6 characters'});
  const idx=DB.users.findIndex(u=>u.id===req.user.id);
  DB.users[idx].password=hash(password);
  DB.users[idx].mustChangePassword=false;
  delete DB.users[idx].tempPassword;
  save('users');
  res.json({ok:true});
});

// ── Users ─────────────────────────────────────────────────────────────────────
app.get('/api/users', auth, adminOnly, (_,res)=>
  res.json(DB.users.map(({password:_,...u})=>u)));

app.post('/api/users/create', auth, adminOnly, (req,res)=>{
  try {
    const {name,email,role,phone,address,dob,license}=req.body||{};
    if(!name||!email) return res.status(400).json({error:'Name and email required'});
    const norm=email.toLowerCase().trim();
    if(DB.users.find(u=>u.email===norm)) return res.status(409).json({error:'Email already registered'});
    const tmp=Math.random().toString(36).slice(2,10);
    const uname=name.trim().toLowerCase().replace(/[^a-z0-9_]/g,'').slice(0,20)||'user'+Date.now();
    const user={id:'u_'+Date.now(),name:name.trim(),username:uname,email:norm,
      password:hash(tmp),role:role||'customer',createdAt:new Date().toISOString(),
      phone:phone||'',address:address||'',dob:dob||'',license:license||'',
      profileComplete:false,approved:true,tempPassword:tmp,mustChangePassword:true};
    DB.users.push(user); save('users');
    const {password:_,...safe}=user;
    res.json({...safe,tempPassword:tmp});
  } catch(e){res.status(500).json({error:e.message});}
});

app.put('/api/users/:id', auth, adminOnly, (req,res)=>{
  const idx=DB.users.findIndex(u=>u.id===req.params.id);
  if(idx<0) return res.status(404).json({error:'Not found'});
  ['role','name','phone','address','dob','license','approved','username']
    .forEach(k=>{ if(req.body[k]!==undefined) DB.users[idx][k]=req.body[k]; });
  save('users');
  const {password:_,...safe}=DB.users[idx];
  res.json(safe);
});

app.delete('/api/users/:id', auth, adminOnly, (req,res)=>{
  if(req.params.id===req.user.id) return res.status(400).json({error:"Can't delete yourself"});
  DB.users=DB.users.filter(u=>u.id!==req.params.id); save('users');
  res.json({ok:true});
});

// ── Fleet / Cars ──────────────────────────────────────────────────────────────
app.get('/api/fleet', (_,res)=>res.json(DB.cars));
app.get('/api/clients', (_,res)=>res.json(DB.clients));

// Shared store (for portal sync)
app.get('/api/data', (_,res)=>{
  res.json({ fc_cars:DB.cars, fc_clients:DB.clients, fc_history:[] });
});
app.put('/api/data/:key', (req,res)=>{
  if(req.body.value===undefined) return res.status(400).json({error:'Missing value'});
  if(req.params.key==='fc_cars')    { DB.cars=req.body.value;    save('cars'); }
  if(req.params.key==='fc_clients') { DB.clients=req.body.value; save('clients'); }
  res.json({ok:true});
});
app.delete('/api/data', (_,res)=>{
  DB.cars=[]; DB.clients=[]; DB.bookings=[]; DB.jobs=[]; DB.requests=[];
  ['cars','clients','bookings','jobs','requests'].forEach(save);
  res.json({ok:true});
});

// ── Bookings ──────────────────────────────────────────────────────────────────
app.post('/api/bookings', auth, (req,res)=>{
  try {
    const b=req.body;
    if(!b.carId||!b.carName) return res.status(400).json({error:'carId and carName required'});
    const booking={
      id: b.id||'bk_'+Date.now(),
      carId:b.carId, carName:b.carName,
      clientId:b.clientId||null, clientName:b.clientName||'',
      clientEmail:b.clientEmail||'', clientPhone:b.clientPhone||'',
      brokerId:req.user.id, brokerName:req.user.name,
      start:b.start, end:b.end, days:b.days||1,
      sellPrice:b.sellPrice||0, cost:b.cost||0, margin:b.margin||0,
      depositAmount:b.depositAmount||0, deliveryMode:b.deliveryMode||'porter',
      notes:b.notes||'', status:'pending_delivery',
      paymentConfirmed:false, depositPaid:false,
      createdAt:new Date().toISOString(),
    };
    DB.bookings.push(booking);
    // Mark car as pending
    const ci=DB.cars.findIndex(c=>c.id===b.carId);
    if(ci>=0) { DB.cars[ci].status='pending'; DB.cars[ci].pendingBookingId=booking.id; save('cars'); }
    save('bookings');
    res.json(booking);
  } catch(e){res.status(500).json({error:e.message});}
});

app.get('/api/bookings', auth, (req,res)=>{
  if(req.user.role==='admin') return res.json(DB.bookings);
  if(req.user.role==='broker') return res.json(DB.bookings.filter(b=>b.brokerId===req.user.id));
  res.status(403).json({error:'Not authorized'});
});

app.patch('/api/bookings/:id', auth, (req,res)=>{
  try {
    const bid=req.params.id;
    const idx=DB.bookings.findIndex(b=>b.id===bid||String(b.id)===bid);
    if(idx<0) return res.status(404).json({error:'Booking not found'});
    const ok=['status','paymentConfirmed','depositPaid','depositAmount','rentalAmount',
               'paymentMethod','inspection','sig','deliveredAt','returnedAt',
               'lateReturn','damageFlagged','porterJobId'];
    ok.forEach(k=>{ if(req.body[k]!==undefined) DB.bookings[idx][k]=req.body[k]; });
    if(req.body.status==='active'){
      const ci=DB.cars.findIndex(c=>c.id===DB.bookings[idx].carId);
      if(ci>=0){
        DB.cars[ci].status='rented';
        DB.cars[ci].renterName=DB.bookings[idx].clientName;
        DB.cars[ci].rentStart=DB.bookings[idx].start;
        DB.cars[ci].rentEnd=DB.bookings[idx].end;
        save('cars');
      }
    }
    if(req.body.status==='returned'){
      const ci=DB.cars.findIndex(c=>c.id===DB.bookings[idx].carId);
      if(ci>=0){ DB.cars[ci].status='available'; DB.cars[ci].renterName=''; save('cars'); }
    }
    save('bookings');
    res.json(DB.bookings[idx]);
  } catch(e){res.status(500).json({error:e.message});}
});

// Customer's own rentals
app.get('/api/rentals', auth, (req,res)=>{
  const uid=req.user.id, email=(req.user.email||'').toLowerCase();
  res.json(DB.bookings.filter(b=>
    String(b.clientId)===String(uid)||
    (b.clientEmail||'').toLowerCase()===email
  ));
});

// ── Porter jobs ───────────────────────────────────────────────────────────────
app.post('/api/porter-jobs', auth, (req,res)=>{
  try {
    const b=req.body;
    const job={id:b.id||'job_'+Date.now(),type:b.type||'dropoff',
      bookingId:b.bookingId||null,carId:b.carId,carName:b.carName,
      clientId:b.clientId||null,clientName:b.clientName||'',
      clientPhone:b.clientPhone||'',address:b.address||'',
      time:b.time||'',notes:b.notes||'',
      brokerName:req.user.name,brokerId:req.user.id,
      status:'pending',createdAt:new Date().toISOString()};
    DB.jobs.push(job); save('jobs');
    res.json(job);
  } catch(e){res.status(500).json({error:e.message});}
});

app.get('/api/porter-jobs', auth, (_,res)=>
  res.json(DB.jobs.filter(j=>j.status!=='done')));

app.patch('/api/porter-jobs/:id', auth, (req,res)=>{
  const idx=DB.jobs.findIndex(j=>j.id===req.params.id||String(j.id)===req.params.id);
  if(idx<0) return res.status(404).json({error:'Job not found'});
  ['status','inspection','sig','completedAt'].forEach(k=>{
    if(req.body[k]!==undefined) DB.jobs[idx][k]=req.body[k];
  });
  save('jobs');
  res.json(DB.jobs[idx]);
});

// ── Booking requests (customer inquiries) ─────────────────────────────────────
app.post('/api/booking-requests', auth, (req,res)=>{
  try {
    const u=req.user,b=req.body;
    const rq={id:'req_'+Date.now(),carId:b.carId,carName:b.carName,
      clientId:u.id,clientName:u.name,clientEmail:u.email,
      clientPhone:u.phone||b.phone||'',
      start:b.start,end:b.end,days:b.days,notes:b.notes||'',
      status:'inquiry',createdAt:new Date().toISOString()};
    DB.requests.push(rq); save('requests');
    res.json(rq);
  } catch(e){res.status(500).json({error:e.message});}
});

app.get('/api/booking-requests', auth, (req,res)=>{
  if(req.user.role==='admin'||req.user.role==='broker') return res.json(DB.requests);
  res.json(DB.requests.filter(r=>r.clientId===req.user.id));
});

// ── Incidents ─────────────────────────────────────────────────────────────────
app.post('/api/incidents', (req,res)=>{
  try {
    const {rentalId,carId,carName,clientName,type,note}=req.body||{};
    if(!type) return res.status(400).json({error:'type required'});
    const e={id:'inc_'+Date.now(),rentalId,carId,carName,clientName,
      type,note:note||'',reportedAt:new Date().toISOString()};
    DB.incidents.push(e); save('incidents');
    res.json(e);
  } catch(e){res.status(500).json({error:e.message});}
});

// ── Payments / Reviews ────────────────────────────────────────────────────────
app.post('/api/payments/confirm', (req,res)=>{
  const {rentalId,depositAmount,rentalAmount,method}=req.body||{};
  if(!rentalId) return res.status(400).json({error:'rentalId required'});
  const idx=DB.bookings.findIndex(b=>b.id===rentalId||String(b.id)===rentalId);
  if(idx>=0){ DB.bookings[idx].paymentConfirmed=true; DB.bookings[idx].depositPaid=true; save('bookings'); }
  res.json({ok:true,rentalId,depositAmount,rentalAmount,method});
});

app.post('/api/reviews', (req,res)=>{
  const {rentalId,clientId,rating,lateReturn,damageFlagged,note}=req.body||{};
  const idx=DB.bookings.findIndex(b=>b.id===rentalId||String(b.id)===rentalId);
  if(idx>=0){
    DB.bookings[idx].reviewed=true;
    DB.bookings[idx].lateReturn=!!lateReturn;
    DB.bookings[idx].damageFlagged=!!damageFlagged;
    save('bookings');
  }
  res.json({ok:true,rentalId,rating,lateReturn,damageFlagged,note});
});

// ── Photo upload ──────────────────────────────────────────────────────────────
app.post('/api/upload', (req,res)=>{
  try {
    const {data}=req.body||{};
    if(!data||!data.startsWith('data:')) return res.status(400).json({error:'Invalid image'});
    const m=data.match(/^data:([^;]+);base64,(.+)$/);
    if(!m) return res.status(400).json({error:'Bad base64'});
    const ext=m[1].includes('png')?'png':m[1].includes('gif')?'gif':'jpg';
    mkdir(UPLOAD_DIR);
    const fn='photo_'+Date.now()+'_'+Math.random().toString(36).slice(2)+'.'+ext;
    fs.writeFileSync(path.join(UPLOAD_DIR,fn),Buffer.from(m[2],'base64'));
    res.json({url:'/uploads/'+fn});
  } catch(e){res.status(500).json({error:'Upload failed: '+e.message});}
});

// Serve uploaded photos
app.use('/uploads', express.static(UPLOAD_DIR));

// ── SSE (graceful degradation on Vercel) ──────────────────────────────────────
app.get('/api/events', (req,res)=>{
  if(IS_VERCEL){ return res.json({ok:true,msg:'SSE not available on Vercel serverless'}); }
  res.set({'Content-Type':'text/event-stream','Cache-Control':'no-cache','Connection':'keep-alive'});
  res.flushHeaders(); res.write(': connected\n\n');
  const hb=setInterval(()=>{ try{res.write(': ping\n\n');}catch(e){} },25000);
  req.on('close',()=>clearInterval(hb));
});

// ── Serve static files (local dev fallback) ───────────────────────────────────
// Serve static files in ALL environments (Vercel routes everything here)
const PUBLIC = path.join(__dirname, '..', 'public');
app.use(express.static(PUBLIC));
app.get('*', (_, res) => {
  res.sendFile(path.join(PUBLIC, 'login.html'));
});

// Local dev server
if(!IS_VERCEL && require.main === module){
  app.listen(PORT, ()=>console.log(`\n🚗  http://localhost:${PORT}\n`));
}

module.exports = app;
