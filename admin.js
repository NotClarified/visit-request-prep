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
register.elements.mode.onchange=()=>{el('registerButton').textContent=register.elements.mode.value==='link'?'기존 명부 연결':'명부 생성';};
handle(register,async()=>{
 const fields=register.elements,action=fields.mode.value,secret=fields.secret.value;
 const data={name:fields.name.value.trim(),description:fields.description.value.trim(),adminPassword};
 if(!data.name||!data.description)throw Error('명부 이름과 설명을 입력하세요.');
 let token;
 if(action==='create'){
  data.listId=crypto.randomUUID();
  const salt=crypto.getRandomValues(new Uint8Array(16));
  token=await credential(secret,data.listId);
  data.ciphertext=await encrypt({hosts:[],guests:[],included:[],application:{}},await derive(secret,salt),salt);
 }else token=await credential(secret);
 await requestDirectory(action,token,data);register.reset();register.elements.mode.onchange();
 await refresh(adminPassword,data.listId);return action==='create'?'새 명부를 생성했습니다.':'기존 명부를 목록에 연결했습니다.';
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
