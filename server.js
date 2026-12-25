const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");

const app = express();
const db = new Database(process.env.DB_FILE || "enamla.db");
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 email TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 balance INTEGER NOT NULL DEFAULT 1000,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS ledger (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 kind TEXT NOT NULL,
 amount INTEGER NOT NULL,
 note TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
`);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({limit:"20kb"}));
app.use(rateLimit({windowMs:15*60*1000, max:120}));
app.use(session({
 secret: process.env.SESSION_SECRET || "CHANGE_THIS_BEFORE_DEPLOYMENT",
 resave:false, saveUninitialized:false,
 cookie:{httpOnly:true, sameSite:"lax", secure:process.env.NODE_ENV==="production", maxAge:86400000}
}));
app.use(express.static(path.join(__dirname,"public")));

const getUser = req => req.session.userId
 ? db.prepare("SELECT id,email,balance FROM users WHERE id=?").get(req.session.userId) : null;
const auth = (req,res,next) => { if(!getUser(req)) return res.status(401).json({error:"Connexion requise"}); next(); };

app.post("/api/register", async (req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase();
 const password=String(req.body.password||"");
 if(!/^\S+@\S+\.\S+$/.test(email) || password.length<10)
   return res.status(400).json({error:"E-mail invalide ou mot de passe trop court (10 caractères minimum)."});
 try {
  const hash=await bcrypt.hash(password,12);
  const info=db.prepare("INSERT INTO users(email,password_hash) VALUES(?,?)").run(email,hash);
  req.session.userId=info.lastInsertRowid;
  db.prepare("INSERT INTO ledger(user_id,kind,amount,note) VALUES(?,?,?,?)").run(info.lastInsertRowid,"demo_credit",1000,"Crédits fictifs de bienvenue");
  res.json({user:getUser(req)});
 } catch(e){res.status(409).json({error:"Cet e-mail est déjà utilisé."});}
});
app.post("/api/login", async (req,res)=>{
 const email=String(req.body.email||"").trim().toLowerCase();
 const row=db.prepare("SELECT * FROM users WHERE email=?").get(email);
 if(!row || !(await bcrypt.compare(String(req.body.password||""),row.password_hash)))
   return res.status(401).json({error:"Identifiants incorrects."});
 req.session.userId=row.id; res.json({user:getUser(req)});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/me",auth,(req,res)=>res.json({user:getUser(req)}));
app.get("/api/ledger",auth,(req,res)=>{
 const rows=db.prepare("SELECT kind,amount,note,created_at FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 50").all(req.session.userId);
 res.json({transactions:rows});
});
// Demo game endpoint only: no cash value, deposits, withdrawals, or real wagering.
app.post("/api/demo/play",auth,(req,res)=>{
 const cost=10;
 const user=getUser(req);
 if(user.balance<cost) return res.status(400).json({error:"Crédits fictifs insuffisants."});
 const win=Math.random()>.55?20:0;
 const amount=win-cost;
 const update=db.transaction(()=>{
  db.prepare("UPDATE users SET balance=balance+? WHERE id=?").run(amount,user.id);
  db.prepare("INSERT INTO ledger(user_id,kind,amount,note) VALUES(?,?,?,?)")
   .run(user.id,"demo_game",amount,win?"Gain fictif de démonstration":"Partie fictive");
 });
 update();
 res.json({balance:getUser(req).balance,win});
});
app.get("/api/admin/summary",(req,res)=>{
 // Admin endpoint deliberately disabled until a proper role system and MFA are configured.
 res.status(403).json({error:"Administration désactivée : configurez rôles, MFA et contrôle d'accès avant activation."});
});
const port=process.env.PORT||3000;
app.listen(port,()=>console.log("eNamla demo backend on port "+port));
