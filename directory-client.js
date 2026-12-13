const encoder = new TextEncoder();
const decoder = new TextDecoder();
const rounds = 600000;

async function credential(secret,scope="") {
 const material=await crypto.subtle.importKey('raw',encoder.encode(secret),'PBKDF2',false,['deriveBits']);
 return encoded(new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:encoder.encode(scope?'visit-request-prep/directory/v2/'+scope:'visit-request-prep/directory/v1'),iterations:rounds},material,256)));
}
function encoded(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function decoded(value) {
  if (typeof value !== 'string') throw new Error('명부 파일 형식을 확인하세요.');
  return Uint8Array.from(atob(value), value => value.charCodeAt(0));
}
async function derive(secret,salt) {
  const material = await crypto.subtle.importKey('raw',encoder.encode(secret),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:rounds},material,
    {name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function encrypt(directoryData, secretKey, salt) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({name:'AES-GCM',iv},secretKey,encoder.encode(JSON.stringify(directoryData)));
  return JSON.stringify({format:'visit-directory',version:1,salt:encoded(salt),iv:encoded(iv),data:encoded(new Uint8Array(cipher))});
}
async function decrypt(fileText,secret) {
  const envelope = JSON.parse(fileText);
  if (envelope.format !== 'visit-directory' || envelope.version !== 1) throw new Error('지원하는 명부 파일이 아닙니다.');
  const salt = decoded(envelope.salt), iv = decoded(envelope.iv), bytes = decoded(envelope.data);
  if (salt.length !== 16 || iv.length !== 12) throw new Error('명부 파일 형식을 확인하세요.');
  const secretKey = await derive(secret,salt);
  const plain = await crypto.subtle.decrypt({name:'AES-GCM',iv},secretKey,bytes)
    .catch(() => { throw new Error('암호가 다르거나 명부 파일이 손상됐습니다.'); });
  const data = JSON.parse(decoder.decode(plain));
  if (!Array.isArray(data.hosts) || !Array.isArray(data.guests) ||
      data.hosts.some(h => !h || typeof h.id !== 'string' || typeof h.site !== 'string') ||
      data.guests.some(g => !g || typeof g.id !== 'string' || !Array.isArray(g.items))) {
    throw new Error('명부 데이터 형식을 확인하세요.');
  }
  return {data, key:secretKey, salt};
}

// 목록·명부·관리 요청의 오류를 직원이 조치할 수 있는 문구로 바꿉니다.
async function requestDirectory(action,token,extra={}) {
 const response=await fetch('/directory',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,token,...extra}),credentials:'omit',redirect:'error',cache:'no-store'}).catch(()=>{throw Error('서버에 연결할 수 없습니다. 네트워크를 확인하세요.');});
 const result=await response.json().catch(()=>({}));
 if(!response.ok){const messages={400:'이름·설명 또는 입력 형식을 확인하세요.',401:'관리자 암호를 확인하세요.',403:'운영 방문신청 사이트에서 다시 열어 주세요.',404:'선택한 명부와 암호가 일치하는지 확인하세요.',409:action==='update'?'다른 직원이 먼저 저장했습니다. 수정 내용을 보관하고 다시 여세요.':'같은 이름 또는 이미 연결된 명부입니다. 목록을 새로 열고 확인하세요.',413:'명부 용량이 너무 큽니다.',429:'요청이 많습니다. '+(Number(response.headers.get('Retry-After'))||60)+'초 뒤 다시 시도하세요.'};throw Error(result.reason==='expiry'?'회사 기준에 맞는 오늘 이후 보관일을 입력하세요.':result.reason==='role_unconfigured'?'운영 관리자가 Cloudflare에 접근 암호를 설정해야 합니다.':messages[response.status]||'서버 응답을 확인할 수 없습니다.');}
 return result;
}
