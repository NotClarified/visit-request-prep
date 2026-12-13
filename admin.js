'use strict';
const el=id=>document.getElementById(id);
const register=el('register'),edit=el('edit');
let adminPassword='',lists=[],busy=false;
// 메타데이터만 사용하며 관리자 권한만으로 방문객을 열 수 없습니다.
function showSelected(){
 const current=lists.find(b=>b.listId===edit.elements.book.value);
 edit.elements.name.value=current?.name||'';edit.elements.description.value=current?.description||'';
}
async function refresh(secret,preferred){
 const result=await requestDirectory('adminList',undefined,{adminPassword:secret});
 lists=result.lists;edit.elements.book.replaceChildren(...lists.map(b=>new Option(b.name,b.listId)));
 if(lists.some(b=>b.listId===preferred))edit.elements.book.value=preferred;
 register.elements.existing.replaceChildren(new Option('명부를 선택하세요',''),...lists.map(b=>new Option(b.name,b.listId)),new Option('아직 목록에 없는 기존 명부','legacy-unlisted'));
 const manage=el('maintenance').elements.book,previousId=manage.value;
 manage.replaceChildren(...lists.map(b=>new Option(b.name,b.listId)));
 if(lists.some(b=>b.listId===(preferred||previousId)))manage.value=preferred||previousId;
 showLegacyExpiry();showMaintenance();
 showSelected();edit.querySelector('button').disabled=!lists.length;
}
function handle(form,fn){
 form.addEventListener('submit',async e=>{
  e.preventDefault();if(busy)return;busy=true;el('notice').textContent='처리 중…';
  el('login').inert=true;el('manage').inert=true;
  try{el('notice').textContent=await fn();}catch(err){el('notice').textContent=err.message;}
  finally{busy=false;el('login').inert=false;el('manage').inert=false;}
 });
}
handle(el('auth'),async()=>{
 const secret=el('admin').value;el('admin').value='';
 await refresh(secret);adminPassword=secret;el('login').hidden=true;el('manage').hidden=false;
 return '관리자 화면을 열었습니다.';
});
// 모드에 따라 사용하지 않는 입력란은 검증에서도 제외합니다.
function clearPreview(){el('loadedBook').hidden=true;el('loadedGuests').replaceChildren();}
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
  fields.secret.value='';el('loadedTitle').textContent=name;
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
edit.elements.book.onchange=showSelected;
handle(edit,async()=>{
 const current=lists.find(b=>b.listId===edit.elements.book.value);
 if(!current)throw Error('등록된 명부를 선택하세요.');
 try{await requestDirectory('rename',undefined,{adminPassword,listId:current.listId,revision:current.revision,name:edit.elements.name.value,description:edit.elements.description.value});}
 catch(error){await refresh(adminPassword,current.listId);throw error;}
 await refresh(adminPassword,current.listId);return '이름과 설명을 저장했습니다.';
});
el('logout').onclick=()=>location.reload();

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
 }
 clearPreview();await refresh(adminPassword,current.listId);return '명부에 변경 사항을 적용했습니다.';
});
