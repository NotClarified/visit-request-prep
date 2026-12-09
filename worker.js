// GitHub의 지정된 암호화 명부만 갱신합니다. 요청과 비밀값은 기록하지 않습니다.
const origin = 'https://visit-request-prep.pages.dev';
const file = 'https://api.github.com/repos/NotClarified/visit-request-prep/contents/directory.enc.json';
const maxDocument = 700000;
const encoder = new TextEncoder();

function reply(status, data) {
  return new Response(data === null ? null : JSON.stringify(data), {
    status,
    headers: {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Cache-Control': 'no-store',
      'Content-Type': 'application/json; charset=utf-8',
      Vary: 'Origin'
    }
  });
}

async function samePassword(input, expected) {
  const digests = await Promise.all([input, expected].map(value =>
    crypto.subtle.digest('SHA-256', encoder.encode(value))));
  const [a, b] = digests.map(value => new Uint8Array(value));
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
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
function base64(bytes) {
  const parts = [];
  for (let offset = 0; offset < bytes.length; offset += 8192) {
    parts.push(String.fromCharCode(...bytes.subarray(offset, offset + 8192)));
  }
  return btoa(parts.join(''));
}

export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname !== '/directory') return reply(404,{error:'route'});
    if (request.headers.get('Origin') !== origin) return reply(403,{error:'origin'});
    if (request.method === 'OPTIONS') return reply(204,null);
    if (request.method !== 'POST') return reply(405,{error:'method'});
    if (request.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
      return reply(415,{error:'content_type'});
    }
    if (!env.GITHUB_TOKEN || !env.DIRECTORY_PASSWORD) return reply(503,{error:'setup'});
    try {
      const payload = await readBody(request);
      if (!payload || typeof payload.password !== 'string' || payload.password.length > 1024) return reply(400,{error:'request'});
      if (!(await samePassword(payload.password,env.DIRECTORY_PASSWORD))) return reply(401,{error:'password'});
      if ((payload.sha !== null && (typeof payload.sha !== 'string' || !/^[a-f0-9]{40}$/.test(payload.sha))) ||
          !validEnvelope(payload.ciphertext)) return reply(400,{error:'format'});
      const bytes = encoder.encode(payload.ciphertext);
      if (bytes.length > maxDocument) return reply(413,{error:'size'});

      const headers = {
        Accept:'application/vnd.github+json', 'Content-Type':'application/json',
        Authorization:'Bearer ' + env.GITHUB_TOKEN, 'User-Agent':'visit-request-directory'
      };
      // 파일 SHA를 두 번 확인합니다. 마지막 경쟁 조건은 GitHub의 SHA 검사로 막습니다.
      const record = await fetch(file + '?ref=main',{headers,redirect:'error'});
      if (!record.ok && record.status !== 404) return reply(502,{error:'github'});
      const current = record.ok ? await record.json() : null;
      if (current && (current.type !== 'file' || typeof current.sha !== 'string')) return reply(502,{error:'github'});
      if ((current?.sha ?? null) !== payload.sha) return reply(409,{error:'conflict'});
      const commit = {
        message:'공용 방문신청 암호화 명부 ' + (current ? '갱신' : '생성') +
          '\n\n직원이 저장한 암호화 명부를 반영합니다.',
        branch:'main', content:base64(bytes), ...(current ? {sha:current.sha} : {})
      };
      const result = await fetch(file,{method:'PUT',headers,body:JSON.stringify(commit),redirect:'error'});
      if (result.status === 409 || result.status === 422) return reply(409,{error:'conflict'});
      if (!result.ok) return reply(502,{error:'github'});
      const saved = await result.json();
      if (typeof saved.content?.sha !== 'string') return reply(502,{error:'github'});
      return reply(200,{sha:saved.content.sha});
    } catch (error) {
      if (error instanceof RangeError) return reply(413,{error:'size'});
      if (error instanceof SyntaxError) return reply(400,{error:'request'});
      return reply(502,{error:'network'});
    }
  }
};
