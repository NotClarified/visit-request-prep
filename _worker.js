// Pages의 정적 파일은 그대로 제공하고 명부 요청만 D1에서 처리합니다.
const encoder=new TextEncoder();
const maxDocument=700000;
function reply(status,data={}){
 return Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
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
export default {
 async fetch(request,env){
  if(new URL(request.url).pathname!=='/directory')return env.ASSETS.fetch(request);
  if(request.method!=='POST'||request.headers.get('Origin')!=='https://visit-request-prep.pages.dev'||request.headers.get('Content-Type')!=='application/json')return reply(403);
  const db=env.DB;
  if(!db)return reply(503);
  try{
   const data=await readBody(request);
   if(!data||typeof data!=='object')return reply(400);
   const {action,token,ciphertext,sha,listId,adminPassword,staffPassword}=data;
   const admin=['adminList','create','link','rename'].includes(action);
   if(!admin&&!['list','open','update'].includes(action))return reply(400);
   const minute=Math.floor(Date.now()/60000),ip=await hexHash(minute+':'+request.headers.get('CF-Connecting-IP'));
   await db.prepare('CREATE TABLE IF NOT EXISTS limits (ip TEXT PRIMARY KEY, minute INTEGER, hits INTEGER)').run();
   await db.prepare('DELETE FROM limits WHERE minute < ?').bind(minute-1).run();
   const count=await db.prepare('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(ip) DO UPDATE SET hits=hits+1 RETURNING hits').bind(ip,minute).first();
   if(count.hits>60)return reply(429);
   if(admin||action==='list'||listId!==undefined){
    const secret=admin?env.DIRECTORY_ADMIN_PASSWORD:env.STAFF_LIST_PASSWORD;
    if(!secret)return reply(503,{reason:'role_unconfigured'});
    if(!await authorized(admin?adminPassword:staffPassword,secret))return reply(401);
   }
   await db.prepare('CREATE TABLE IF NOT EXISTS books (id TEXT PRIMARY KEY, sha TEXT NOT NULL, ciphertext TEXT NOT NULL)').run();
   // 표시용 식별자와 기존 books 키를 분리합니다. 암호나 방문자 이름은 목록에 넣지 않습니다.
   await db.prepare("CREATE TABLE IF NOT EXISTS directory_catalog (listId TEXT PRIMARY KEY, bookId TEXT UNIQUE NOT NULL REFERENCES books(id), name TEXT UNIQUE NOT NULL, description TEXT NOT NULL, mode TEXT NOT NULL, revision TEXT NOT NULL)").run();
   if(action==='list'||action==='adminList'){
    const rows=await db.prepare('SELECT '+metadataFields+' FROM directory_catalog ORDER BY name,listId').all();
    return reply(200,{lists:rows.results});
   }
   if(listId!==undefined&&!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(listId))return reply(400);
   const rev=crypto.randomUUID();
   const name=typeof data.name==='string'?data.name.trim():'',description=typeof data.description==='string'?data.description.trim():'';
   if(admin&&(!name||name.length>80||description.length>240||typeof data.description!=='string'))return reply(400);
   if(action==='rename'){
    if(!listId||typeof data.revision!=='string')return reply(400);
    const result=await db.prepare('UPDATE directory_catalog SET name=?,description=?,revision=? WHERE listId=? AND revision=?').bind(name,description,rev,listId,data.revision).run();
    return reply(result.meta.changes===1?200:409);
   }
   if(typeof token!=='string'||!/^[/A-Za-z0-9+]{43}=$/.test(token))return reply(400);
   const id=await hexHash(token);
   const insertCatalog=db.prepare('INSERT INTO directory_catalog (listId,bookId,name,description,mode,revision) VALUES (?,?,?,?,?,?)');
   if(action==='link'){
    if(!await db.prepare('SELECT 1 FROM books WHERE id=?').bind(id).first())return reply(404);
    await insertCatalog.bind(crypto.randomUUID(),id,name,description,'legacy',rev).run();
    return reply(200);
   }
   if(action==='create'){
    if(!listId||!validEnvelope(ciphertext)||encoder.encode(ciphertext).length>maxDocument)return reply(400);
    // D1 batch는 두 INSERT를 한 트랜잭션으로 처리해 생성 실패 시 함께 롤백합니다.
    await db.batch([db.prepare('INSERT INTO books VALUES(?,?,?)').bind(id,rev,ciphertext),insertCatalog.bind(listId,id,name,description,'named',rev)]);
    return reply(200,{sha:rev});
   }
   if(listId){
    if(!await db.prepare('SELECT 1 FROM directory_catalog WHERE listId=? AND bookId=?').bind(listId,id).first())return reply(404);
   }else if(await db.prepare("SELECT 1 FROM directory_catalog WHERE bookId=? AND mode='named'").bind(id).first())return reply(404);
   if(action==='open'){
    const row=await db.prepare('SELECT sha,ciphertext FROM books WHERE id=?').bind(id).first();
    return row?reply(200,row):reply(404);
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