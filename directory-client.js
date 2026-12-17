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

// 저장 응답이 유실되면 서버에서 같은 암호문을 읽은 경우에만 저장 완료로 표시합니다.
class DirectoryResponseUnknown extends Error {}
async function saveDirectory(action,token,body){
 try{return await requestDirectory(action,token,body);}
 catch(error){
   if(!(error instanceof DirectoryResponseUnknown))throw error;
   try{
     const record=await requestDirectory('open',token,body.listId?{listId:body.listId}:{});
     if(record.ciphertext===body.ciphertext)return record;
   }catch{}
   throw error;
 }
}
// 목록·명부·관리 요청의 오류를 직원이 조치할 수 있는 문구로 바꿉니다.
async function requestDirectory(action,token,extra={},signal) {
 const response=await fetch('/directory',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,token,...extra}),signal,credentials:'omit',redirect:'error',cache:'no-store'}).catch(()=>{throw new DirectoryResponseUnknown('서버 응답을 받지 못했습니다. 편집 내용을 보관하고 네트워크를 확인하세요.');});
 const result=await response.json().catch(()=>null);
 if(!response.ok){const messages={400:'이름·설명 또는 입력 형식을 확인하세요.',401:'관리자 암호를 확인하세요.',403:'운영 방문신청 사이트에서 다시 열어 주세요.',404:action==='check'?'실행 전 명부 확인에 실패했습니다 (404). 명부 목록을 새로 확인하고, 사용할 명부를 다시 열어 주세요. 저장하지 않은 편집 내용이 있으면 먼저 보관하세요.':'선택한 명부와 암호가 일치하는지 확인하세요.',409:action==='retire'?'명부가 변경되어 폐기하지 않았습니다. 최신 내용을 확인하고 다시 결정하세요.':action==='check'?'열어 둔 뒤 명부가 변경됐습니다. 수정 내용을 보관하고 명부를 다시 여세요.':action==='update'?'다른 직원이 먼저 저장했습니다. 수정 내용을 보관하고 다시 여세요.':'같은 이름 또는 이미 연결된 명부입니다. 목록을 새로 열고 확인하세요.',413:'명부 용량이 너무 큽니다.',429:'요청이 많습니다. '+(Number(response.headers.get('Retry-After'))||60)+'초 뒤 다시 시도하세요.'};const reasons={name_taken:'같은 이름의 명부가 있습니다. 다른 이름을 입력하세요.',revision_changed:'다른 관리자가 먼저 변경했습니다. 내 초안과 최신 저장값을 비교한 후 다시 저장하세요.',directory_gone:'명부가 폐기되었거나 보관기간이 끝났습니다. 초안을 복사할 수 있습니다.'};
 const error=new Error(reasons[result?.reason]||(result?.reason==='expiry'?'회사 기준에 맞는 오늘 이후 보관일을 입력하세요.':result?.reason==='role_unconfigured'?'운영 관리자가 Cloudflare에 접근 암호를 설정해야 합니다.':messages[response.status]||'서버 응답을 확인할 수 없습니다.'));
 error.status=response.status;error.reason=result?.reason;error.latest=result?.latest;throw error;}
 // 작업별 성공 증거가 없으면 화면을 저장 완료로 바꾸지 않습니다.
 const valid=action==='list'||action==='adminList'?Array.isArray(result?.lists):
   ['open','create','update'].includes(action)?typeof result?.sha==='string'&&result.sha.length>0&&(action!=='open'||typeof result.ciphertext==='string'&&result.ciphertext.length>0):result?.ok===true;
 if(!valid)throw new DirectoryResponseUnknown('서버의 처리 결과를 확인할 수 없습니다. 이 화면의 편집 내용을 보관하고 다른 탭에서 명부 상태를 확인하세요.');
 return result;
}

// 한국 날짜가 바뀌면 목록을 다시 받습니다. 절전 후 복귀한 탭도 확인합니다.
function onBusinessDayChange(refresh){
 const day=86400000;
 const now=()=>Date.now()+9*3600000;
 let last=Math.floor(now()/day),timer;
 function check(){
   clearTimeout(timer);
   const current=Math.floor(now()/day);
   if(current!==last){last=current;refresh();}
   timer=setTimeout(check,day-now()%day+500);
 }
 document.addEventListener('visibilitychange',check);
 window.addEventListener('pageshow',check);
 check();
}
