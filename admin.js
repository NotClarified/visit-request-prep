'use strict';
const el=id=>document.getElementById(id);
const register=el('register'),edit=el('edit');
let adminPassword='',lists=[],busy=false;
let editBase=null,editGone=false;
let preview=null,previewGeneration=0,previewTimer;
const retireChannel=typeof BroadcastChannel==='function'?new BroadcastChannel('visit-directory-retired'):null;
function editingDraft(){
 return editBase&&(editGone||edit.elements.name.value!==editBase.name||edit.elements.description.value!==editBase.description||!el('editComparison').hidden);
}
// 메타데이터만 사용하며 관리자 권한만으로 방문객을 열 수 없습니다.
function showSelected(){
 const current=lists.find(b=>b.listId===edit.elements.book.value);
 editBase=current||null;editGone=false;
 el('editComparison').textContent='';el('editComparison').hidden=true;
 edit.querySelector('button').disabled=!current;edit.querySelector('button').textContent='변경 저장';
 edit.elements.name.value=current?.name||'';edit.elements.description.value=current?.description||'';
}
async function refresh(secret,preferred){
 const result=await requestDirectory('adminList',undefined,{adminPassword:secret});
 const preserve=editingDraft(),existing=register.elements.existing.value;
 const editId=preserve?editBase.listId:(preferred||edit.elements.book.value);
 lists=result.lists;edit.elements.book.replaceChildren(...lists.map(b=>new Option(b.name,b.listId)));
 if(preserve&&!lists.some(b=>b.listId===editId)){
   markEditGone();
   edit.elements.book.add(new Option(editBase.name+' (사용 종료)',editId));
 }
 if([...edit.elements.book.options].some(o=>o.value===editId))edit.elements.book.value=editId;
 register.elements.existing.replaceChildren(new Option('명부를 선택하세요',''),...lists.map(b=>new Option(b.name,b.listId)),new Option('아직 목록에 없는 기존 명부','legacy-unlisted'));
 if([...register.elements.existing.options].some(o=>o.value===existing))register.elements.existing.value=existing;
 if(preview){
   const entry=lists.find(b=>b.listId===preview.listId);
   if(!entry||entry.bodySha!==preview.sha)clearPreview();
   else el('loadedTitle').textContent=entry.name;
 }
 const manage=el('maintenance').elements.book,previousId=manage.value;
 manage.replaceChildren(...lists.map(b=>new Option(b.name,b.listId)));
 if(lists.some(b=>b.listId===(preferred||previousId)))manage.value=preferred||previousId;
 showLegacyExpiry();showMaintenance();
 if(!preserve)showSelected();
}
function handle(form,fn){
 form.addEventListener('submit',async e=>{
  e.preventDefault();if(busy)return;busy=true;el('notice').textContent='처리 중…';
  el('login').inert=true;el('manage').inert=true;
  try{el('notice').textContent=await fn();}catch(err){el('notice').textContent=err.message;}
  finally{busy=false;el('login').inert=false;el('manage').inert=false;}
  if(form===el('copyForm'))el('notice').scrollIntoView({block:'center'});
 });
}
handle(el('auth'),async()=>{
 const secret=el('admin').value;el('admin').value='';
 await refresh(secret);adminPassword=secret;el('login').hidden=true;el('manage').hidden=false;
 return '관리자 화면을 열었습니다.';
});
// 모드에 따라 사용하지 않는 입력란은 검증에서도 제외합니다.
function clearPreview(){
 closeCopy();previewGeneration++;preview=null;clearTimeout(previewTimer);
 el('loadedBook').hidden=true;el('loadedTitle').textContent='';el('loadedCounts').textContent='';
 el('loadedGuests').replaceChildren();
}
// 다른 PC의 폐기·만료도 열린 미리보기에 반영합니다. 상태를 확인할 수 없으면 화면을 지웁니다.
async function verifyPreview(){
 const shown=preview;
 if(!shown||shown.checking)return;
 clearTimeout(previewTimer);shown.checking=true;
 try{await requestDirectory('check',shown.token,{listId:shown.listId,sha:shown.sha},AbortSignal.timeout(4000));}
 catch{if(preview===shown){clearPreview();el('notice').textContent='명부 상태가 변경됐거나 확인할 수 없어 미리보기를 닫았습니다.';}}
 finally{shown.checking=false;if(preview===shown)previewTimer=setTimeout(verifyPreview,3000);}
}
function invalidateRetired(id){
 if(preview?.listId===id||register.elements.existing.value===id)clearPreview();
}
if(retireChannel)retireChannel.onmessage=e=>invalidateRetired(e.data);
window.addEventListener('pagehide',clearPreview);
window.addEventListener('offline',clearPreview);
document.addEventListener('visibilitychange',()=>{if(document.hidden&&el('copyArea').hidden)clearPreview();else void verifyPreview();});
window.addEventListener('focus',verifyPreview);
register.elements.mode.onchange=()=>{
 const loading=register.elements.mode.value==='link';
 el('newFields').hidden=loading;register.elements.expires.disabled=loading;register.elements.name.disabled=loading;register.elements.description.disabled=loading;
 el('existingChoice').hidden=!loading;register.elements.existing.disabled=!loading;
 register.elements.secret.value='';el('registerButton').textContent=loading?'명부 불러오기':'명부 생성';clearPreview();showLegacyExpiry();
};
function showLegacyExpiry(){
 const needed=register.elements.mode.value==='link'&&register.elements.existing.value==='legacy-unlisted';
 el('legacyExpiry').hidden=!needed;register.elements.legacyExpires.disabled=!needed;
}
register.elements.existing.onchange=()=>{clearPreview();showLegacyExpiry();};
handle(register,async()=>{
 const fields=register.elements,secret=fields.secret.value;
 if(fields.mode.value==='link'){
  clearPreview();
  const generation=previewGeneration;
  const current=lists.find(b=>b.listId===fields.existing.value);
  if(!current&&fields.existing.value!=='legacy-unlisted')throw Error('명부를 선택하세요.');
  const token=await credential(secret,current?.mode==='named'?current.listId:'');
  const record=await requestDirectory('open',token,current?{listId:current.listId}:{});
  const {data}=await decrypt(record.ciphertext,secret);
  let name=current?.name;
  if(!current){
   name='기존 명부 '+crypto.randomUUID().slice(0,8);
   await requestDirectory('link',token,{adminPassword,name,expiresOn:fields.legacyExpires.value,description:'기존 명부에서 연결'});
   await refresh(adminPassword);fields.existing.value=lists.find(b=>b.name===name).listId;
  }
  const listId=fields.existing.value;
  // 해독 중 닫기·폐기 통지를 받았거나 다른 PC가 이미 폐기한 결과는 표시하지 않습니다.
  await requestDirectory('check',token,{listId,sha:record.sha});
  fields.secret.value='';
  if(generation!==previewGeneration)return '미리보기가 닫혔습니다. 다시 불러오세요.';
  preview={listId,sha:record.sha,token,data};previewTimer=setTimeout(verifyPreview,3000);
  el('loadedTitle').textContent=name;
  el('loadedCounts').textContent='피방문자 '+data.hosts.length+'명 · 방문객 '+data.guests.length+'명';
  const rows=data.guests.map(g=>{const li=document.createElement('li');li.textContent=[g.person,g.birth,g.note].filter(Boolean).join(' / ');return li;});
  el('loadedGuests').replaceChildren(...rows);el('loadedBook').hidden=false;
  return current?'명부를 불러왔습니다.':'기존 명부를 연결하고 불러왔습니다. 이름과 설명 수정에서 표시 이름을 바꿀 수 있습니다.';
 }
 const name=fields.name.value.trim(),description=fields.description.value.trim();
 if(!name||!description)throw Error('명부 이름과 설명을 입력하세요.');
 const listId=crypto.randomUUID(),salt=crypto.getRandomValues(new Uint8Array(16));
 const token=await credential(secret,listId);
 const ciphertext=await encrypt({hosts:[],guests:[],included:[],application:{}},await derive(secret,salt),salt);
 await saveDirectory('create',token,{listId,name,description,expiresOn:fields.expires.value,ciphertext,adminPassword});
 register.reset();register.elements.mode.onchange();await refresh(adminPassword,listId);return '새 명부를 생성했습니다.';
});
function markEditGone(){
 editGone=true;edit.querySelector('button').disabled=true;
 el('editComparison').hidden=false;
 el('editComparison').textContent='이 명부는 폐기되었거나 보관기간이 끝났습니다. 입력 중이던 이름과 설명은 복사할 수 있습니다.';
}
edit.elements.book.onchange=()=>{
 if(editingDraft()&&!confirm('작성 중인 이름과 설명을 버리고 전환할까요?')){edit.elements.book.value=editBase.listId;return;}
 showSelected();
};
handle(edit,async()=>{
 const current=editBase;
 if(!current||editGone)throw Error('저장할 명부를 선택하세요.');
 try{await requestDirectory('rename',undefined,{adminPassword,listId:current.listId,revision:current.revision,name:edit.elements.name.value,description:edit.elements.description.value});}
 catch(error){
   // 같은 명부의 최신 버전만 명시적 재저장의 기준으로 삼고 편집란은 보존합니다.
   const latest=error.latest;
   if(error.reason==='revision_changed'&&latest?.listId===current.listId&&latest.revision){
     editBase={...current,...latest};
     lists=lists.map(b=>b.listId===current.listId?{...b,...latest}:b);
     el('editComparison').hidden=false;
     el('editComparison').textContent='최신 저장 이름 · '+latest.name+'\n최신 저장 설명 · '+latest.description;
     edit.querySelector('button').textContent='초안으로 다시 저장';
   }
   if(error.reason==='directory_gone'){invalidateRetired(current.listId);markEditGone();}
   throw error;
 }
 editBase=null;await refresh(adminPassword,current.listId);return '이름과 설명을 저장했습니다.';
});
el('logout').onclick=()=>{
 // 관리 정보를 먼저 지우고 직원용 준비 화면으로 이동합니다.
 clearPreview();adminPassword='';lists=[];editBase=null;
 el('manage').hidden=true;el('login').hidden=false;
 for(const form of document.forms)form.reset();
 location.replace('./');
};

const management=el('maintenance');
function showMaintenance(){
 const f=management.elements,current=lists.find(b=>b.listId===f.book.value);
 const rotate=f.action.value==='rotate',setExpiry=f.action.value==='retention';
 el('rotateFields').hidden=!rotate;el('expiryField').hidden=!setExpiry;
 for(const box of [f.oldSecret,f.nextSecret,f.verify]){box.disabled=!rotate;box.value='';}
 f.expiry.disabled=!setExpiry;f.expiry.required=setExpiry;f.expiry.value=current?.expiresOn||'';
 el('maintenanceHint').textContent=current?'현재 보관 마지막 날 · '+(current.expiresOn||'미지정')+
   (f.action.value==='retire'?' · 폐기하면 직원 목록과 서버 명부에서 제거됩니다.':''):'관리할 명부가 없습니다.';
 management.querySelector('button').disabled=!current;
}
management.elements.book.onchange=management.elements.action.onchange=showMaintenance;
handle(management,async()=>{
 const f=management.elements,current=lists.find(b=>b.listId===f.book.value);
 if(!current)throw Error('명부를 선택하세요.');
 const meta={listId:current.listId,revision:current.revision,adminPassword};
 if(f.action.value==='rotate'){
   const old=f.oldSecret.value,next=f.nextSecret.value;
   if(!next||next!==f.verify.value||old===next)throw Error('현재 암호와 다른 새 암호를 두 번 동일하게 입력하세요.');
   const token=await credential(old,current.mode==='named'?current.listId:'');
   const record=await requestDirectory('open',token,{listId:current.listId});
   const {data}=await decrypt(record.ciphertext,old);
   const salt=crypto.getRandomValues(new Uint8Array(16));
   const encrypted=await encrypt(data,await derive(next,salt),salt);
   await requestDirectory('rotate',token,{...meta,sha:record.sha,ciphertext:encrypted,newToken:await credential(next,current.listId)});
 }else if(f.action.value==='retention'){
   if(!f.expiry.value)throw Error('회사 기준에 맞는 마지막 보관일을 입력하세요.');
   await requestDirectory('retention',undefined,{...meta,expiresOn:f.expiry.value});
 }else{
   if(!confirm('「'+current.name+'」 명부와 저장된 방문객을 영구 폐기할까요?'))return '폐기를 취소했습니다.';
   try{await requestDirectory('retire',undefined,{...meta,sha:current.bodySha});}
   catch(error){await refresh(adminPassword,current.listId);throw error;}
   invalidateRetired(current.listId);retireChannel?.postMessage(current.listId);
 }
 clearPreview();await refresh(adminPassword,current.listId);return '명부에 변경 사항을 적용했습니다.';
});

// 복사본은 현재 탭의 메모리에서만 편집하고 원본 저장 권한을 넘기지 않습니다.
function closeCopy(){
 el('copyFrame').replaceChildren();
 el('copyForm').reset();
 el('copyArea').hidden=true;
 el('copyStart').hidden=false;
 el('loadedGuests').hidden=false;
 register.inert=false;
}
el('copyCancel').onclick=()=>{if(confirm('작성 중인 복사본을 닫을까요?'))closeCopy();};
el('copyStart').onclick=()=>{
 const source=preview;
 if(!source||busy)return;
 const frame=document.createElement('iframe');
 frame.title='복사본의 신청 정보와 방문객 편집';
 frame.style.cssText='width:100%;height:65vh;border:0';
 frame.onload=()=>{
   if(source!==preview||!frame.isConnected)return;
   frame.contentWindow.loadCopyDraft(source.data);
   el('copyForm').querySelector('button').disabled=false;
 };
 el('copyForm').querySelector('button').disabled=true;
 el('copyForm').elements.description.value=lists.find(x=>x.listId===source.listId)?.description||'';
 register.inert=true;
 el('copyStart').hidden=true;el('loadedGuests').hidden=true;el('copyArea').hidden=false;
 frame.src='/';el('copyFrame').replaceChildren(frame);
};
handle(el('copyForm'),async()=>{
 const source=preview,fields=el('copyForm').elements;
 if(!source)throw Error('원본 명부를 다시 불러오세요.');
 const data=el('copyFrame').firstElementChild.contentWindow.readCopyDraft();
 const name=fields.name.value.trim(),description=fields.description.value.trim();
 if(!name||!description)throw Error('새 명부 이름과 설명을 입력하세요.');
 const secret=fields.secret.value,listId=crypto.randomUUID();
 const salt=crypto.getRandomValues(new Uint8Array(16));
 const token=await credential(secret,listId);
 const ciphertext=await encrypt(data,await derive(secret,salt),salt);
 await requestDirectory('check',source.token,{listId:source.listId,sha:source.sha});
 if(source!==preview)throw Error('원본 명부 상태를 다시 확인하세요.');
 await saveDirectory('create',token,{listId,name,description,expiresOn:fields.expires.value,ciphertext,adminPassword});
 clearPreview();
 try{await refresh(adminPassword,listId);}catch{return '새 명부가 저장되었습니다. 목록을 다시 열어 주세요.';}
 return '✓ 새 명부 「'+name+'」가 저장되었습니다.';
});
onBusinessDayChange(()=>{if(adminPassword)refresh(adminPassword).catch(()=>{el('notice').textContent='보관일 확인을 위해 목록을 새로 열어 주세요.';});});
