require('dotenv').config();
const sqlite3=require('sqlite3').verbose();
const bcrypt=require('bcryptjs');
const fs=require('fs');const path=require('path');
if(!process.env.ADMIN_USERNAME||!process.env.ADMIN_PASSWORD){console.error('Set ADMIN_USERNAME and ADMIN_PASSWORD first.');process.exit(1);}
if(process.env.ADMIN_PASSWORD.length<14){console.error('ADMIN_PASSWORD must be at least 14 characters.');process.exit(1);}
const dir=path.join(__dirname,'data');fs.mkdirSync(dir,{recursive:true});
const db=new sqlite3.Database(path.join(dir,'app.sqlite'));
(async()=>{
 const hash=await bcrypt.hash(process.env.ADMIN_PASSWORD,12);
 db.run('INSERT INTO admins(username,password_hash,created_at) VALUES(?,?,?) ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash',
 [process.env.ADMIN_USERNAME,hash,new Date().toISOString()],err=>{
  if(err){console.error(err);process.exit(1);}
  console.log('Admin account configured:',process.env.ADMIN_USERNAME);db.close();
 });
})();
