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
export default {
 async fetch(request,env){
  if(new URL(request.url).pathname!=='/directory') return env.ASSETS.fetch(request);
  if(request.method!=='POST'||request.headers.get('Origin')!=='https://visit-request-prep.pages.dev'||request.headers.get('Content-Type')!=='application/json') return reply(403);
  if(!env.DB) return reply(503);
  try{
   const {action,token,ciphertext,sha}=await readBody(request);
   if(typeof token!=='string'||!/^[/A-Za-z0-9+]{43}=$/.test(token)||!['open','create','update'].includes(action))return reply(400);
   // 인증값 자체를 DB에 보관하지 않습니다.
   const hash=async value=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',encoder.encode(value))),n=>n.toString(16).padStart(2,'0')).join('');
   const id=await hash(token),db=env.DB;
   await db.prepare('CREATE TABLE IF NOT EXISTS books (id TEXT PRIMARY KEY, sha TEXT NOT NULL, ciphertext TEXT NOT NULL)').run();
   // IP별 분당 요청 수를 제한하고 오래된 집계는 제거합니다.
   const minute=Math.floor(Date.now()/60000),ip=await hash(minute+':'+request.headers.get('CF-Connecting-IP'));
   await db.prepare('CREATE TABLE IF NOT EXISTS limits (ip TEXT PRIMARY KEY, minute INTEGER, hits INTEGER)').run();
   await db.prepare('DELETE FROM limits WHERE minute < ?').bind(minute-1).run();
   const count=await db.prepare('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(ip) DO UPDATE SET hits=hits+1 RETURNING hits').bind(ip,minute).first();
   if(count.hits>60)return reply(429);
   if(action==='open'){
    const row=await db.prepare('SELECT sha,ciphertext FROM books WHERE id=?').bind(id).first();
    return row?reply(200,row):reply(404);
   }
   if(!validEnvelope(ciphertext)||encoder.encode(ciphertext).length>maxDocument)return reply(413);
   const next=crypto.randomUUID();
   // 하나의 SQL 문으로 중복 생성과 동시 수정 충돌을 방지합니다.
   if(action==='update'&&typeof sha!=='string')return reply(400);
   const result=action==='create'
    ?await db.prepare('INSERT OR IGNORE INTO books VALUES(?,?,?)').bind(id,next,ciphertext).run()
    :await db.prepare('UPDATE books SET sha=?,ciphertext=? WHERE id=? AND sha=?').bind(next,ciphertext,id,sha).run();
   return result.meta.changes===1?reply(200,{sha:next}):reply(409);
  }catch(e){return reply(e instanceof RangeError?413:e instanceof SyntaxError?400:503);}
 }
};
