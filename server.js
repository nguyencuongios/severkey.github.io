import "dotenv/config";
import express from "express";
import helmet from "helmet";
import cors from "cors";
import rateLimit from "express-rate-limit";
import crypto from "node:crypto";
import pg from "pg";

const { Pool } = pg;
const app = express();
const pool = new Pool({ connectionString: process.env.DATABASE_URL });

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet());
app.use(cors({
  origin: process.env.CORS_ORIGIN ? process.env.CORS_ORIGIN.split(",").map(x=>x.trim()) : false
}));
app.use(express.json({ limit: "16kb" }));

const verifyLimiter = rateLimit({windowMs:60000,limit:30,standardHeaders:true,legacyHeaders:false});
const adminLimiter = rateLimit({windowMs:60000,limit:60,standardHeaders:true,legacyHeaders:false});

const hmac = (value) => crypto.createHmac("sha256", process.env.SERVER_HMAC_SECRET).update(value).digest("hex");
const hashKey = key => hmac(`key:${key.trim()}`);
const hashDevice = id => hmac(`device:${id.trim()}`);

function safeEqualHex(a,b){
  try { const aa=Buffer.from(a,"hex"), bb=Buffer.from(b,"hex"); return aa.length===bb.length && crypto.timingSafeEqual(aa,bb); }
  catch { return false; }
}

/*
  Password format:
    ADMIN_PASSWORD_HASH=scrypt$<salt-base64>$<derived-key-base64>
  Generate one with:
    node -e "const c=require('crypto');const s=c.randomBytes(16);c.scrypt(process.argv[1],s,64,(e,d)=>console.log('scrypt$'+s.toString('base64')+'$'+d.toString('base64')))" "YOUR_PASSWORD"
*/
async function verifyPassword(password, encoded) {
  try {
    const [kind,salt64,hash64] = String(encoded||"").split("$");
    if(kind !== "scrypt" || !salt64 || !hash64) return false;
    const salt=Buffer.from(salt64,"base64"), expected=Buffer.from(hash64,"base64");
    const actual=await new Promise((resolve,reject)=>crypto.scrypt(password,salt,expected.length,(e,d)=>e?reject(e):resolve(d)));
    return safeEqualHex(actual.toString("hex"),expected.toString("hex"));
  } catch { return false; }
}

function issueSession(username) {
  const exp = Math.floor(Date.now()/1000)+3600;
  const payload = Buffer.from(JSON.stringify({u:username,e:exp})).toString("base64url");
  const sig = hmac(`session:${payload}`);
  return `${payload}.${sig}`;
}

function verifySession(token) {
  try {
    const [payload,sig] = String(token||"").split(".");
    if(!payload||!sig) return false;
    const expected=hmac(`session:${payload}`);
    if(!safeEqualHex(sig,expected)) return false;
    const data=JSON.parse(Buffer.from(payload,"base64url").toString());
    return data.e > Math.floor(Date.now()/1000) ? data : false;
  } catch { return false; }
}

function authAdmin(req,res,next){
  const header=req.get("authorization")||"";
  if(!header.startsWith("Bearer ")) return res.status(401).json({ok:false,error:"admin_auth_required"});
  const session=verifySession(header.slice(7));
  if(!session) return res.status(401).json({ok:false,error:"admin_session_expired"});
  req.admin=session.u; next();
}

function makeKey(){
  const r=crypto.randomBytes(18).toString("base64url").replace(/[-_]/g,"").toUpperCase();
  return `PK-${r.slice(0,6)}-${r.slice(6,12)}-${r.slice(12,18)}`;
}

function mapPackage(r){
  return {
    id:r.id, name:r.name, description:r.description, version:r.version,
    status:r.status, api_id:r.api_id, createdAt:r.created_at
  };
}

function mapKey(r){
  return {
    id:r.id, packageId:r.package_id, key_prefix:r.key_prefix,
    maxUses:r.max_uses, usedCount:r.used_count, expiresAt:r.expires_at,
    status:r.status, createdAt:r.created_at
  };
}

app.get("/health", async (_req,res)=>{
  try { await pool.query("SELECT 1"); res.json({ok:true,service:"key-api",version:"2.0.0"}); }
  catch { res.status(503).json({ok:false}); }
});

/* Admin login — password is checked against a scrypt hash on the server. */
app.post("/v1/admin/login",adminLimiter,async(req,res)=>{
  const {username,password}=req.body||{};
  if(username!==process.env.ADMIN_USERNAME || !(await verifyPassword(password,process.env.ADMIN_PASSWORD_HASH)))
    return res.status(401).json({ok:false,error:"admin_auth_invalid"});
  res.json({ok:true,token:issueSession(username),expires_in:3600});
});

/* Client endpoint */
app.post("/v1/verify",verifyLimiter,async(req,res)=>{
  const {api_id,key,device_id,nonce}=req.body||{};
  if(!api_id||!key||!device_id||!nonce||String(nonce).length<16||String(nonce).length>128)
    return res.status(400).json({ok:false,error:"invalid_request"});

  const client=await pool.connect();
  try{
    await client.query("BEGIN");
    const pkg=await client.query("SELECT id,name,version,status FROM packages WHERE api_id=$1 LIMIT 1",[String(api_id)]);
    if(!pkg.rowCount){await client.query("ROLLBACK");return res.status(403).json({ok:false,error:"package_not_found"});}
    const p=pkg.rows[0];
    if(p.status!=="active"){await client.query("ROLLBACK");return res.status(423).json({ok:false,error:"package_unavailable"});}

    const kh=hashKey(String(key)), dh=hashDevice(String(device_id));
    const r=await client.query(`SELECT id,max_uses,used_count,device_hash,status,expires_at
      FROM license_keys WHERE package_id=$1 AND key_hash=$2 FOR UPDATE`,[p.id,kh]);
    if(!r.rowCount){await client.query("ROLLBACK");return res.status(403).json({ok:false,error:"invalid_key"});}
    const k=r.rows[0];

    if(k.status!=="active"){await client.query("ROLLBACK");return res.status(403).json({ok:false,error:"key_revoked"});}
    if(new Date(k.expires_at)<=new Date()){await client.query("ROLLBACK");return res.status(403).json({ok:false,error:"key_expired"});}
    if(k.device_hash&&!safeEqualHex(k.device_hash,dh)){await client.query("ROLLBACK");return res.status(403).json({ok:false,error:"device_mismatch"});}
    if(k.used_count>=k.max_uses){await client.query("ROLLBACK");return res.status(403).json({ok:false,error:"use_limit_reached"});}

    await client.query(`UPDATE license_keys SET used_count=used_count+1,
      device_hash=COALESCE(device_hash,$1),last_seen_at=now() WHERE id=$2`,[dh,k.id]);
    await client.query(`INSERT INTO audit_events(event_type,package_id,key_id,ip_hash)
      VALUES($1,$2,$3,$4)`,["verify_ok",p.id,k.id,hmac(`ip:${req.ip}`)]);
    await client.query("COMMIT");

    res.json({ok:true,package:{name:p.name,version:p.version},expires_at:k.expires_at,
      remaining_uses:Math.max(0,k.max_uses-k.used_count-1),server_time:new Date().toISOString()});
  }catch(e){
    await client.query("ROLLBACK").catch(()=>{});
    console.error(e);res.status(500).json({ok:false,error:"server_error"});
  }finally{client.release();}
});

/* Packages */
app.get("/v1/admin/packages",adminLimiter,authAdmin,async(_req,res)=>{
  const r=await pool.query("SELECT * FROM packages ORDER BY created_at DESC");
  res.json({ok:true,packages:r.rows.map(mapPackage)});
});

app.post("/v1/admin/packages",adminLimiter,authAdmin,async(req,res)=>{
  const {name,description="",version="1.0.0",status="active",contactLink="",updateLink="",notifyMessage=""}=req.body||{};
  if(!name?.trim()||!["active","maintenance","disabled"].includes(status))
    return res.status(400).json({ok:false,error:"invalid_request"});
  const api_id=`pkg_${crypto.randomBytes(10).toString("hex")}`;
  const r=await pool.query(`INSERT INTO packages(name,description,version,status,api_id,contact_link,update_link,notify_message)
    VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
    [name.trim(),description,version,status,api_id,contactLink,updateLink,notifyMessage]);
  res.status(201).json({ok:true,package:mapPackage(r.rows[0])});
});

app.patch("/v1/admin/packages/:id",adminLimiter,authAdmin,async(req,res)=>{
  const {name,description,version,status,contactLink,updateLink,notifyMessage}=req.body||{};
  const r=await pool.query(`UPDATE packages SET
    name=COALESCE($1,name),description=COALESCE($2,description),version=COALESCE($3,version),
    status=COALESCE($4,status),contact_link=COALESCE($5,contact_link),
    update_link=COALESCE($6,update_link),notify_message=COALESCE($7,notify_message)
    WHERE id=$8 RETURNING *`,
    [name,description,version,status,contactLink,updateLink,notifyMessage,req.params.id]);
  if(!r.rowCount)return res.status(404).json({ok:false,error:"package_not_found"});
  res.json({ok:true,package:mapPackage(r.rows[0])});
});

app.delete("/v1/admin/packages/:id",adminLimiter,authAdmin,async(req,res)=>{
  const r=await pool.query("DELETE FROM packages WHERE id=$1 RETURNING id",[req.params.id]);
  res.json({ok:!!r.rowCount});
});

/* Keys */
app.get("/v1/admin/keys",adminLimiter,authAdmin,async(req,res)=>{
  const params=[]; let where="";
  if(req.query.package_id){params.push(req.query.package_id);where="WHERE package_id=$1";}
  const r=await pool.query(`SELECT id,package_id,key_prefix,max_uses,used_count,status,expires_at,created_at
    FROM license_keys ${where} ORDER BY created_at DESC`,params);
  res.json({ok:true,keys:r.rows.map(mapKey)});
});

app.post("/v1/admin/key/create",adminLimiter,authAdmin,async(req,res)=>{
  const {package_id,max_uses=1,expires_at}=req.body||{};
  if(!package_id||!expires_at)return res.status(400).json({ok:false,error:"invalid_request"});
  const plain=makeKey();
  const r=await pool.query(`INSERT INTO license_keys(package_id,key_hash,key_prefix,max_uses,expires_at)
    VALUES($1,$2,$3,$4,$5) RETURNING id,package_id,key_prefix,max_uses,used_count,status,expires_at,created_at`,
    [package_id,hashKey(plain),plain.slice(0,8),Math.max(1,Number(max_uses)||1),expires_at]);
  res.status(201).json({ok:true,key:plain,record:mapKey(r.rows[0])});
});

app.post("/v1/admin/key/revoke",adminLimiter,authAdmin,async(req,res)=>{
  if(!req.body?.id)return res.status(400).json({ok:false,error:"invalid_request"});
  const r=await pool.query("UPDATE license_keys SET status='revoked' WHERE id=$1 RETURNING id",[req.body.id]);
  res.json({ok:!!r.rowCount});
});

app.post("/v1/admin/keys/revoke-all",adminLimiter,authAdmin,async(_req,res)=>{
  const r=await pool.query("UPDATE license_keys SET status='revoked' WHERE status='active'");
  res.json({ok:true,count:r.rowCount});
});

app.get("/v1/admin/stats",adminLimiter,authAdmin,async(_req,res)=>{
  const [p,k,b]=await Promise.all([
    pool.query("SELECT count(*)::int AS n FROM packages"),
    pool.query("SELECT count(*)::int AS n FROM license_keys"),
    pool.query("SELECT count(*)::int AS n FROM license_keys WHERE status='revoked'")
  ]);
  res.json({ok:true,stats:{packages:p.rows[0].n,keys:k.rows[0].n,bannedKeys:b.rows[0].n,bannedDevices:0}});
});

app.use((_req,res)=>res.status(404).json({ok:false,error:"not_found"}));
app.listen(Number(process.env.PORT||8080),()=>console.log(`key-api listening on :${process.env.PORT||8080}`));
