// Pages의 정적 파일은 그대로 제공하고 명부 요청만 D1에서 처리합니다.
const encoder=new TextEncoder();
const maxDocument=700000;
function reply(status,data={ok:status===200},headers={}){
 return Response.json(data,{status,headers:{'Cache-Control':'no-store',...headers}});
}
async function readBody(request) {
  const reader = request.body?.getReader();
  if (!reader) throw new Error('body');
  const decoder = new TextDecoder('utf-8', {fatal:true});
  let size = 0;
  let text = '';
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > 725000) { await reader.cancel(); throw new RangeError('size'); }
      text += decoder.decode(value, {stream:true});
    }
    return JSON.parse(text + decoder.decode());
  } finally { reader.releaseLock(); }
}

function validEnvelope(text) {
  if (typeof text !== 'string' || text.length > maxDocument) return false;
  try {
    const data = JSON.parse(text);
    return data.format === 'visit-directory' && data.version === 1 &&
      [data.salt, data.iv, data.data].every(x => typeof x === 'string' && /^[A-Za-z0-9+/]+={0,2}$/.test(x)) &&
      atob(data.salt).length === 16 && atob(data.iv).length === 12 && atob(data.data).length >= 16;
  } catch { return false; }
}
const digest = async value => new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(value)));
const hexHash = async value => Array.from(await digest(value), n=>n.toString(16).padStart(2,'0')).join('');
// 같은 길이의 해시를 끝까지 비교하며 운영 암호는 Cloudflare Secret에서만 읽습니다.
async function authorized(input,secret) {
 if(typeof input!=='string'||!input||!secret)return false;
 const [a,b]=await Promise.all([digest(input),digest(secret)]);
 return a.reduce((difference,n,i)=>difference|(n^b[i]),0)===0;
}
const metadataFields='listId,name,description,mode,revision';
// 보관 마지막 날은 한국 업무일을 기준으로 포함합니다.
function businessDay(){return new Date(Date.now()+9*3600000).toISOString().slice(0,10)}
function validExpiry(day){
  if(typeof day!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(day)||day<businessDay())return false;
  const date=new Date(day+'T00:00:00Z');
  return Number.isFinite(date.getTime())&&date.toISOString().slice(0,10)===day;
}
function limited(){
  const retry=60-Math.floor(Date.now()/1000)%60;
  return reply(429,{retryAfter:retry},{'Retry-After':String(retry)});
}
export default {
 async fetch(request,env){
  if(new URL(request.url).pathname!=='/directory')return env.ASSETS.fetch(request);
  if(request.method!=='POST'||request.headers.get('Origin')!=='https://visit-request-prep.pages.dev'||request.headers.get('Content-Type')!=='application/json')return reply(403);
  const db=env.DB;
  if(!db)return reply(503);
  try{
   const data=await readBody(request);
   if(!data||typeof data!=='object')return reply(400);
   const {action,token,ciphertext,sha,listId,adminPassword}=data;
   const admin=['adminList','create','link','rename','rotate','retire','retention'].includes(action);
   if(!admin&&!['list','open','check','update'].includes(action))return reply(400);
   const minute=Math.floor(Date.now()/60000);
   const client=minute+':'+request.headers.get('CF-Connecting-IP');
   const bucket=admin?'admin':action==='update'?'write':'read';
   const ip=await hexHash(client+':'+bucket),failureKey=await hexHash(client+':fail:'+bucket);
   await db.prepare('CREATE TABLE IF NOT EXISTS limits (ip TEXT PRIMARY KEY, minute INTEGER, hits INTEGER)').run();
   await db.prepare('DELETE FROM limits WHERE minute < ?').bind(minute-1).run();
   const count=await db.prepare('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(ip) DO UPDATE SET hits=hits+1 RETURNING hits').bind(ip,minute).first();
   if(count.hits>({read:600,write:180,admin:120})[bucket])return limited();
   const checkAuth=admin||action==='open'||action==='check';
   if(checkAuth&&(await db.prepare('SELECT hits FROM limits WHERE ip=?').bind(failureKey).first())?.hits>=20)return limited();
   async function denied(status){
     await db.prepare('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(ip) DO UPDATE SET hits=hits+1').bind(failureKey,minute).run();
     return reply(status);
   }
   if(admin){
    const secret=env.DIRECTORY_ADMIN_PASSWORD;
    if(!secret)return reply(503,{reason:'role_unconfigured'});
    if(!await authorized(adminPassword,secret))return denied(401);
   }
   await db.prepare('CREATE TABLE IF NOT EXISTS books (id TEXT PRIMARY KEY, sha TEXT NOT NULL, ciphertext TEXT NOT NULL)').run();
   // 표시용 식별자와 기존 books 키를 분리합니다. 암호나 방문자 이름은 목록에 넣지 않습니다.
   await db.prepare("CREATE TABLE IF NOT EXISTS directory_catalog (listId TEXT PRIMARY KEY, bookId TEXT UNIQUE NOT NULL REFERENCES books(id), name TEXT UNIQUE NOT NULL, description TEXT NOT NULL, mode TEXT NOT NULL, revision TEXT NOT NULL)").run();
   await db.prepare('CREATE TABLE IF NOT EXISTS retention (listId TEXT PRIMARY KEY, expiresOn TEXT NOT NULL)').run();
   // 카탈로그 행을 제거하는 같은 트랜잭션에서 암호문과 기한도 제거합니다.
   await db.prepare('CREATE TRIGGER IF NOT EXISTS retire_directory AFTER DELETE ON directory_catalog BEGIN DELETE FROM books WHERE id=OLD.bookId; DELETE FROM retention WHERE listId=OLD.listId; END').run();
   await db.prepare('DELETE FROM directory_catalog WHERE listId IN (SELECT listId FROM retention WHERE expiresOn < ?)').bind(businessDay()).run();
   if(action==='list'||action==='adminList'){
    const rows=await db.prepare('SELECT '+metadataFields+(admin?', (SELECT sha FROM books b WHERE b.id=directory_catalog.bookId) AS bodySha':'')+', (SELECT expiresOn FROM retention r WHERE r.listId=directory_catalog.listId) AS expiresOn FROM directory_catalog ORDER BY name,listId').all();
    return reply(200,{lists:admin?rows.results:rows.results.map(({listId,name,description,mode})=>({listId,name,description,mode}))});
   }
   if(listId!==undefined&&!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(listId))return reply(400);
   const rev=crypto.randomUUID();
   const name=typeof data.name==='string'?data.name.trim():'',description=typeof data.description==='string'?data.description.trim():'';
   if(['create','link','rename'].includes(action)&&(!name||name.length>80||description.length>240||typeof data.description!=='string'))return reply(400);
   if(['create','link','retention'].includes(action)&&!validExpiry(data.expiresOn))return reply(400,{reason:'expiry'});
   if(['retire','retention'].includes(action)){
     if(!listId||typeof data.revision!=='string')return reply(400);
     if(action==='retire'){
       // 직원의 본문 변경도 같은 삭제 조건 안에서 검사합니다.
       if(typeof sha!=='string'||!sha)return reply(409);
       const result=await db.prepare('DELETE FROM directory_catalog WHERE listId=? AND revision=? AND bookId IN (SELECT id FROM books WHERE sha=?)').bind(listId,data.revision,sha).run();
       return reply(result.meta.changes===1?200:409);
     }
     const result=await db.batch([
       db.prepare('UPDATE directory_catalog SET revision=? WHERE listId=? AND revision=?').bind(rev,listId,data.revision),
       db.prepare('INSERT INTO retention SELECT listId,? FROM directory_catalog WHERE listId=? AND revision=? ON CONFLICT(listId) DO UPDATE SET expiresOn=excluded.expiresOn').bind(data.expiresOn,listId,rev)
     ]);
     return reply(result[0].meta.changes===1?200:409);
   }
   if(action==='rename'){
    if(!listId||typeof data.revision!=='string')return reply(400);
    // 이름 중복, 동시 수정, 이미 사라진 명부를 서로 다른 원인으로 반환합니다.
    try{
      const result=await db.prepare('UPDATE directory_catalog SET name=?,description=?,revision=? WHERE listId=? AND revision=?').bind(name,description,rev,listId,data.revision).run();
      if(result.meta.changes===1)return reply(200);
    }catch(error){
      if(/UNIQUE constraint failed: directory_catalog\.name/i.test(String(error)+' '+String(error.cause)))return reply(409,{reason:'name_taken'});
      throw error;
    }
    const latest=await db.prepare('SELECT listId,name,description,revision FROM directory_catalog WHERE listId=?').bind(listId).first();
    return latest?reply(409,{reason:'revision_changed',latest}):reply(404,{reason:'directory_gone'});
   }
   if(typeof token!=='string'||!/^[/A-Za-z0-9+]{43}=$/.test(token))return reply(400);
   const id=await hexHash(token);
   const insertCatalog=db.prepare('INSERT INTO directory_catalog (listId,bookId,name,description,mode,revision) VALUES (?,?,?,?,?,?)');
   if(action==='rotate'){
     if(!listId||typeof sha!=='string'||typeof data.revision!=='string'||!validEnvelope(ciphertext)||
       typeof data.newToken!=='string'||!/^[/A-Za-z0-9+]{43}=$/.test(data.newToken))return reply(400);
     const nextId=await hexHash(data.newToken);
     if(nextId===id)return reply(400);
     // 기존 암호·본문 버전·목록 버전이 모두 일치할 때만 새 키로 교체합니다.
     const result=await db.batch([
       db.prepare('INSERT INTO books SELECT ?,?,? FROM books b JOIN directory_catalog c ON c.bookId=b.id WHERE b.id=? AND b.sha=? AND c.listId=? AND c.revision=?').bind(nextId,rev,ciphertext,id,sha,listId,data.revision),
       db.prepare("UPDATE directory_catalog SET bookId=?,mode='named',revision=? WHERE listId=? AND bookId=? AND revision=? AND EXISTS(SELECT 1 FROM books WHERE id=? AND sha=?)").bind(nextId,rev,listId,id,data.revision,nextId,rev),
       db.prepare('DELETE FROM books WHERE id=? AND sha=? AND EXISTS(SELECT 1 FROM directory_catalog WHERE listId=? AND revision=? AND bookId=?)').bind(id,sha,listId,rev,nextId)
     ]);
     return reply(result[0].meta.changes===1?200:409);
   }
   if(action==='link'){
    if(!await db.prepare('SELECT 1 FROM books WHERE id=?').bind(id).first())return reply(404);
    const linkedId=crypto.randomUUID();
    await db.batch([insertCatalog.bind(linkedId,id,name,description,'legacy',rev),db.prepare('INSERT INTO retention VALUES(?,?)').bind(linkedId,data.expiresOn)]);
    return reply(200);
   }
   if(action==='create'){
    if(!listId||!validEnvelope(ciphertext)||encoder.encode(ciphertext).length>maxDocument)return reply(400);
    // D1 batch는 두 INSERT를 한 트랜잭션으로 처리해 생성 실패 시 함께 롤백합니다.
    await db.batch([db.prepare('INSERT INTO books VALUES(?,?,?)').bind(id,rev,ciphertext),insertCatalog.bind(listId,id,name,description,'named',rev),db.prepare('INSERT INTO retention VALUES(?,?)').bind(listId,data.expiresOn)]);
    return reply(200,{sha:rev});
   }
   if(listId){
    if(!await db.prepare('SELECT 1 FROM directory_catalog WHERE listId=? AND bookId=?').bind(listId,id).first())return denied(404);
   }else if(await db.prepare("SELECT 1 FROM directory_catalog WHERE bookId=? AND mode='named'").bind(id).first())return reply(404);
   // 자동입력 직전에 현재 암호와 저장 버전을 확인합니다.
   if(action==='check'){
    const row=await db.prepare('SELECT sha FROM books WHERE id=?').bind(id).first();
    if(!row)return denied(404);
    return reply(row.sha===sha?200:409);
   }
   if(action==='open'){
    const row=await db.prepare('SELECT sha,ciphertext FROM books WHERE id=?').bind(id).first();
    return row?reply(200,row):denied(404);
   }
   if(typeof sha!=='string')return reply(400);
   if(!validEnvelope(ciphertext)||encoder.encode(ciphertext).length>maxDocument)return reply(413);
   const result=await db.prepare('UPDATE books SET sha=?,ciphertext=? WHERE id=? AND sha=?').bind(rev,ciphertext,id,sha).run();
   return result.meta.changes===1?reply(200,{sha:rev}):reply(409);
  }catch(e){
   if(/UNIQUE constraint failed/i.test(String(e)+' '+String(e.cause)))return reply(409);
   return reply(e instanceof RangeError?413:e instanceof SyntaxError?400:503);
  }
 }
};