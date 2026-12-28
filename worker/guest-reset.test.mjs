
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {join,extname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import vm from 'node:vm';
import worker from './worker.js';

const root=fileURLToPath(new URL('..',import.meta.url));
const origin='https://present.test';

function fixture(){
  const db=new DatabaseSync(':memory:');
  // Start with the original accounts schema to verify an additive upgrade.
  db.exec(
    "PRAGMA foreign_keys=ON;" +
    readFileSync(join(root,'worker/schema.sql'),'utf8').replace(/,\s*phone\s+TEXT[^\n]*/, '')
  );
  db.exec("DROP TABLE password_resets; DROP TABLE auth_rate_limits;");
  class Stmt{
    constructor(sql,args=[]){this.sql=sql;this.args=args;}
    bind(...args){return new Stmt(this.sql,args);}
    exec(){
      queries.push(this.sql);
      const st=db.prepare(this.sql);
      if(/^\s*(SELECT|PRAGMA)/i.test(this.sql)||/RETURNING/i.test(this.sql))
        return {results:st.all(...this.args),meta:{changes:0}};
      const r=st.run(...this.args);
      return {results:[],meta:{changes:Number(r.changes),last_row_id:Number(r.lastInsertRowid)}};
    }
    async first(){return this.exec().results[0]||null;}
    async all(){return this.exec();}
    async run(){return this.exec();}
  }
  const queries=[];
  const DB={
    prepare:sql=>new Stmt(sql),
    async batch(stmts){
      db.exec('BEGIN');
      try{const out=stmts.map(s=>s.exec());db.exec('COMMIT');return out;}
      catch(e){db.exec('ROLLBACK');throw e;}
    }
  };
  const cache=new Map();
  globalThis.caches={default:{
    async match(k){return cache.get(k.url)?.clone();},
    async put(k,v){cache.set(k.url,v.clone());},
    async delete(k){return cache.delete(k.url);}
  }};
  const env={DB,PRESENT_PASSWORD:'test-invite',RESEND_API_KEY:'test-key',RESEND_FROM:'Present <present@example.com>',
    ASSETS:{async fetch(req){
      const p=new URL(req.url).pathname;
      try{return new Response(readFileSync(join(root,p==='/'?'index.html':p.slice(1))),{headers:{'content-type':extname(p)==='.png'?'image/png':'text/html'}});}
      catch{return new Response('Not found',{status:404});}
    }}};
  const emails=[];
  let emailMode='ok';
  globalThis.fetch=async(url,init)=>{
    assert.equal(String(url),'https://api.resend.com/emails');
    if(emailMode==='throw')throw new Error('network failure');
    if(emailMode==='fail')return new Response('{}',{status:500});
    emails.push({headers:init.headers,body:JSON.parse(init.body)});
    return new Response('{}',{status:200});
  };
  async function call(path,{method='GET',form,cookie='',ip='192.0.2.1',headers={},body}={}){
    const h=new Headers(headers);
    h.set('cf-connecting-ip',ip);
    if(cookie)h.set('cookie',cookie);
    let data=body;
    if(form){data=new URLSearchParams(form);h.set('content-type','application/x-www-form-urlencoded');}
    const jobs=[];
    const res=await worker.fetch(new Request(origin+path,{method,headers:h,body:data}),env,{waitUntil:p=>jobs.push(p)});
    await Promise.all(jobs);
    return res;
  }
  return {db,env,queries,emails,call,setEmailMode:m=>emailMode=m};
}
function session(res){
  const c=res.headers.getSetCookie().find(c=>c.startsWith('present_sid='));
  assert.ok(c);
  return c.split(';')[0];
}
const account=(email='person@example.com',phone='')=>({name:'Person',email,phone,password:'original-password',invite:'test-invite'});
function tokenFrom(email){
  return new URL(email.body.text.match(/https:\/\/\S+/)[0]).searchParams.get('token');
}
const message=html=>html.match(/<div class="msg[^"]*"[^>]*>(.*?)<\/div>/s)?.[1];

test('guest access is ephemeral and cannot use account APIs',async()=>{
  const f=fixture();
  const login=await (await f.call('/login')).text();
  assert.match(login,/Join as a guest/);
  assert.match(login,/Forgot password\?/);
  const g=await f.call('/guest',{method:'POST'});
  assert.equal(g.status,303);
  const gc=g.headers.getSetCookie().find(c=>c.startsWith('present_guest=1'));
  assert.match(gc,/HttpOnly/);assert.match(gc,/Secure/);assert.doesNotMatch(gc,/Max-Age/);
  const cookie='present_guest=1';
  f.queries.length=0;
  const page=await f.call('/',{cookie});
  assert.equal(page.status,200);
  assert.match(await page.text(),/window.PRESENT_ACCOUNT=\{"guest":true/);
  assert.equal((await (await f.call('/api/me',{cookie})).json()).guest,true);
  for(const [method,path] of [
    ['POST','/api/generate'],['GET','/api/memories'],['POST','/api/memories'],
    ['POST','/api/memories/extract'],['PUT','/api/memories/settings'],['DELETE','/api/memories/m_123456'],
    ['PUT','/api/prefs'],['POST','/api/conversations'],['GET','/api/conversations'],
    ['DELETE','/api/data'],['DELETE','/api/account'],['POST','/api/therapy']
  ]){
    const r=await f.call(path,{method,cookie});
    assert.equal(r.status,403,method+' '+path);
  }
  assert.equal(f.queries.length,0,'guest requests must not query or write D1');
  assert.equal((await f.call('/login',{cookie})).status,200);
  assert.equal((await f.call('/signup',{cookie})).status,200);
  assert.equal((await f.call('/api/me')).status,401);
  assert.equal((await f.call('/guest',{method:'POST',headers:{origin:'https://other.test'}})).status,403);
  const out=await f.call('/logout',{cookie});
  assert.ok(out.headers.getSetCookie().some(c=>c.startsWith('present_guest=;')&&c.includes('Max-Age=0')));
});

test('signup upgrades existing database and stores optional phone',async()=>{
  const f=fixture();
  f.db.prepare("INSERT INTO users (id,email,name,pw_hash,pw_salt,pw_iter,created_at) VALUES ('legacy','legacy@example.com','Legacy','x','x',100000,1)").run();
  const signup=await (await f.call('/signup')).text();
  assert.match(signup,/<input id="phone" name="phone" type="tel"/);
  assert.doesNotMatch(signup.match(/<input id="phone"[^>]*>/)[0],/required/);
  const a=await f.call('/signup',{method:'POST',form:account('person@example.com','+1 (555) 123-4567'),cookie:'present_guest=1'});
  assert.equal(a.status,303);
  assert.ok(a.headers.getSetCookie().some(c=>c.startsWith('present_guest=;')));
  assert.equal(f.db.prepare('SELECT phone FROM users WHERE email=?').get('person@example.com').phone,'+15551234567');
  assert.equal((await f.call('/signup',{method:'POST',form:account('second@example.com')})).status,303);
  assert.equal(f.db.prepare('SELECT phone FROM users WHERE email=?').get('second@example.com').phone,null);
  assert.equal((await f.call('/signup',{method:'POST',form:account('bad@example.com','not a phone')})).status,400);
  assert.equal(f.db.prepare('SELECT name FROM users WHERE id=?').get('legacy').name,'Legacy');
  const cookie=session(a);
  assert.equal((await f.call('/api/prefs',{method:'PUT',cookie,headers:{'content-type':'application/json'},body:JSON.stringify({prefs:{presentTheme:'calm'}})})).status,200);
  assert.equal((await f.call('/api/memories',{cookie})).status,200);
});

test('password reset sends a single-use hashed token and invalidates sessions',async()=>{
  const f=fixture();
  const first=session(await f.call('/signup',{method:'POST',form:account()}));
  const second=session(await f.call('/login',{method:'POST',form:{email:'person@example.com',password:'original-password'}}));
  const known=await f.call('/forgot-password',{method:'POST',form:{email:'PERSON@example.com'}});
  const unknown=await f.call('/forgot-password',{method:'POST',form:{email:'unknown@example.com'}});
  assert.equal(known.status,200);assert.equal(unknown.status,200);
  assert.equal(message(await known.text()),message(await unknown.text()));
  assert.equal(f.emails.length,1);
  assert.equal(f.emails[0].headers.authorization,'Bearer test-key');
  assert.equal(f.emails[0].body.from,'Present <present@example.com>');
  assert.deepEqual(f.emails[0].body.to,['person@example.com']);
  const token=tokenFrom(f.emails[0]);
  assert.equal(Buffer.from(token,'base64url').length,32);
  const row=f.db.prepare('SELECT * FROM password_resets').get();
  assert.equal(row.token_hash,createHash('sha256').update(token).digest('base64url'));
  assert.ok(row.expires_at>Date.now()+3590000 && row.expires_at<=Date.now()+3600000);
  assert.equal(row.used_at,null);
  assert.equal((await f.call('/reset-password?token='+token)).status,200);
  assert.equal((await f.call('/reset-password',{method:'POST',form:{token,password:'short',confirm:'short'}})).status,400);
  assert.equal((await f.call('/reset-password',{method:'POST',form:{token,password:'new-password',confirm:'different'}})).status,400);
  const reset=await f.call('/reset-password',{method:'POST',form:{token,password:'new-password',confirm:'new-password'}});
  assert.equal(reset.status,303);
  assert.equal(reset.headers.get('location'),'/login?reset=1');
  assert.match(await (await f.call('/login?reset=1')).text(),/Your password has been updated/);
  const u=f.db.prepare('SELECT * FROM users').get();
  assert.equal(u.pw_iter,100000);
  assert.ok(f.db.prepare('SELECT used_at FROM password_resets').get().used_at);
  for(const cookie of [first,second])assert.equal((await f.call('/api/me',{cookie})).status,401);
  assert.equal((await f.call('/reset-password',{method:'POST',form:{token,password:'another-password',confirm:'another-password'}})).status,400);
  assert.equal((await f.call('/login',{method:'POST',form:{email:'person@example.com',password:'original-password'}})).status,401);
  const logged=await f.call('/login',{method:'POST',form:{email:'person@example.com',password:'new-password'}});
  assert.equal(logged.status,303);
  await f.call('/forgot-password',{method:'POST',form:{email:'person@example.com'}});
  const expired=tokenFrom(f.emails[1]);
  f.db.prepare('UPDATE password_resets SET expires_at=? WHERE used_at IS NULL').run(Date.now()-1);
  assert.equal((await f.call('/reset-password?token='+expired)).status,400);
  assert.equal((await f.call('/reset-password',{method:'POST',form:{token:expired,password:'another-password',confirm:'another-password'}})).status,400);
  const deleted=await f.call('/api/account',{method:'DELETE',cookie:session(logged),headers:{'content-type':'application/json'},body:JSON.stringify({password:'new-password'})});
  assert.equal(deleted.status,200);
  assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM password_resets').get().n,0);
});

test('recovery rate limits and email failures do not expose account or token data',async()=>{
  const f=fixture();
  await f.call('/signup',{method:'POST',form:account()});
  const logs=[];const original=console.log;
  console.log=(...args)=>logs.push(args.join(' '));
  try{
    delete f.env.RESEND_API_KEY;
    const r=await f.call('/forgot-password',{method:'POST',form:{email:'person@example.com'},ip:'192.0.2.2'});
    assert.equal(r.status,200);
    assert.equal(f.emails.length,0);
    f.env.RESEND_API_KEY='test-key';
    for(const mode of ['fail','throw']){
      f.setEmailMode(mode);
      assert.equal((await f.call('/forgot-password',{method:'POST',form:{email:'person@example.com'},ip:'192.0.2.2'})).status,200);
    }
    assert.equal(f.db.prepare('SELECT COUNT(*) AS n FROM password_resets').get().n,0);
    for(let i=0;i<5;i++)assert.equal((await f.call('/forgot-password',{method:'POST',form:{email:'unknown@example.com'},ip:'192.0.2.3'})).status,200);
    assert.equal((await f.call('/forgot-password',{method:'POST',form:{email:'person@example.com'},ip:'192.0.2.3'})).status,429);
    assert.equal((await f.call('/forgot-password',{method:'POST',form:{email:'person@example.com'},headers:{origin:'https://other.test'}})).status,403);
    assert.equal((await f.call('/reset-password?token=bad')).status,400);
  }finally{console.log=original;}
  assert.ok(logs.some(l=>l.includes('not_configured')));
  assert.ok(logs.every(l=>!l.includes('person@example.com')&&!l.includes('test-key')&&!l.includes('reset-password?')));
});

test('all inline app scripts parse',()=>{
  const html=readFileSync(join(root,'index.html'),'utf8');
  let count=0;
  for(const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)){
    if(/\bsrc\s*=/.test(m[1])||/type=["']application\/(ld\+)?json["']/i.test(m[1]))continue;
    new vm.Script(m[2],{filename:'index.html script '+(++count)});
  }
  assert.ok(count>0);
});
