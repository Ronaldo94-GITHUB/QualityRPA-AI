"use strict";
// Isolated zero-trust pilot browser acceptance. All accounts and records are synthetic.
const fs=require("node:fs"), os=require("node:os"), path=require("node:path");
const crypto=require("node:crypto");
const {spawn}=require("node:child_process");
const assert=require("node:assert/strict");
const {PipeCDP}=require("./portal_real_browser_cdp.js");
const P="/api/v3/seguranca/";
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function allowedIdentityRequest(base,target,method){
  try{
    const origin=new URL(base),u=new URL(target);
    if(origin.protocol!=="http:"||origin.hostname!=="127.0.0.1"||!origin.port||
       u.origin!==origin.origin||u.username||u.password||u.search) return false;
    if(method==="GET") return ["/seguranca",P+"perfil",P+"modulos"].includes(u.pathname);
    if(method==="POST") return ["login","registros/criar","registros/consultar","registros/enviar","registros/revisar","revogar-sessoes","logout"].map(x=>P+x).includes(u.pathname);
    return false;
  }catch{return false;}
}
function totp(seedHex,step){
  if(!/^[a-f0-9]{40,128}$/.test(seedHex)||!Number.isSafeInteger(step)||step<0) throw Error("TOTP_INPUT_INVALID");
  const message=Buffer.alloc(8);message.writeBigUInt64BE(BigInt(step));
  const digest=crypto.createHmac("sha1",Buffer.from(seedHex,"hex")).update(message).digest();
  const offset=digest[digest.length-1]&15;
  return String((digest.readUInt32BE(offset)&0x7fffffff)%1000000).padStart(6,"0");
}
function currentStep(){return Math.floor(Date.now()/30000);}
async function waitFor(check,label){
  const end=Date.now()+12000;
  while(Date.now()<end){
    try{if(await check()) return;}catch(e){if(!["CDP_COMMAND_FAILED","DOM_EVALUATION_FAILED"].includes(e.message))throw e;}
    await sleep(100);
  }
  throw Error(label);
}
async function newPage(cdp,base,blocked,errors){
  const {browserContextId}=await cdp.send("Target.createBrowserContext");
  const {targetId}=await cdp.send("Target.createTarget",{url:"about:blank",browserContextId});
  const {sessionId}=await cdp.send("Target.attachToTarget",{targetId,flatten:true});
  const send=(m,p)=>cdp.send(m,p,sessionId);
  const statuses=[];
  cdp.on("Runtime.exceptionThrown",(_,sid)=>{if(sid===sessionId)errors.push("PAGE_EXCEPTION");});
  cdp.on("Network.responseReceived",(e,sid)=>{
    if(sid===sessionId){const u=new URL(e.response.url);if(u.origin===base)statuses.push([u.pathname,e.response.status]);}
  });
  cdp.on("Fetch.requestPaused",(e,sid)=>{
    if(sid!==sessionId)return;
    const allowed=allowedIdentityRequest(base,e.request.url,e.request.method);
    if(!allowed){let favicon=false;try{const u=new URL(e.request.url);favicon=u.origin===base&&u.pathname==="/favicon.ico"&&!u.search;}catch{}if(!favicon)blocked.push("OUT_OF_SCOPE_REQUEST");}
    send(allowed?"Fetch.continueRequest":"Fetch.failRequest",allowed?{requestId:e.requestId}:{requestId:e.requestId,errorReason:"BlockedByClient"}).catch(()=>errors.push("INTERCEPTION_FAILURE"));
  });
  for(const method of ["Page.enable","Runtime.enable","Network.enable"])await send(method);
  await send("Network.setCacheDisabled",{cacheDisabled:true});
  await send("Fetch.enable",{patterns:[{urlPattern:"*",requestStage:"Request"}]});
  await send("Emulation.setDeviceMetricsOverride",{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
  async function value(expression){
    const r=await send("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
    if(r.exceptionDetails)throw Error("DOM_EVALUATION_FAILED");return r.result.value;
  }
  const wait=(expression,label)=>waitFor(async()=>Boolean(await value(expression)),label);
  const check=async(expression,label)=>{if(await value(expression)!==true)throw Error(label);};
  const fill=(id,v)=>value("(()=>{const e=document.getElementById("+JSON.stringify(id)+"); e.value="+JSON.stringify(v)+";e.dispatchEvent(new Event('input',{bubbles:true}));return true})()");
  const click=id=>value("document.getElementById("+JSON.stringify(id)+").click();true");
  await send("Page.navigate",{url:base+"/seguranca"});
  await wait("location.pathname==='/seguranca' && document.readyState!=='loading' && !!document.getElementById('login')","IDENTITY_PAGE_NOT_READY");
  await check("document.getElementById('code').dataset.factor==='codigo_totp' && document.getElementById('workspace').hidden","MFA_FORM_REQUIRED");
  return {browserContextId,value,wait,check,fill,click,statuses};
}
async function fillLogin(page,identity,code){
  await page.fill("tenant",identity.tenant);await page.fill("user",identity.user);
  await page.fill("password",identity.password);await page.fill("code",code);
  await page.click("enter");
}
async function successfulLogin(page,identity,code){
  await fillLogin(page,identity,code);
  await page.wait("!document.getElementById('workspace').hidden && !document.getElementById('enter').disabled","MFA_LOGIN_NOT_READY");
  const p=await page.value("JSON.parse(document.getElementById('profile').textContent)");
  if(p.empresa_demo!==identity.tenant||p.usuario_demo!==identity.user||p.mfa_verified!==true||
     p.rbac_verified!==true||p.tenant_verified!==true||p.acesso_dados_operacionais!==false)throw Error("IDENTITY_PROFILE_CONTRACT");
  await page.check("document.getElementById('module-select').options.length===1 && document.getElementById('module-select').value==='estoque'","MODULE_SCOPE_INVALID");
  await page.check("document.getElementById('password').value==='' && document.getElementById('code').value==='' && localStorage.length===0 && sessionStorage.length===0 && document.cookie===''","IDENTITY_STORAGE_NOT_EMPTY");
}
const records="JSON.parse(document.getElementById('rbac-result').textContent).registros";
const waitRecord=(page,status)=>page.wait("!document.getElementById('enter').disabled && "+records+".some(x=>x.status==="+JSON.stringify(status)+")","RECORD_STATE_NOT_READY");
async function callStatus(page,endpoint,body){
  const expression="(async()=>{try{await api("+JSON.stringify(endpoint)+",'POST',"+JSON.stringify(body)+");return '200';}catch(e){return e.message;}})()";
  return page.value(expression);
}
async function verify(cdp,base,identities){
  const version=await cdp.send("Browser.getVersion");
  assert.match(version.product,/^(Chrome|Chromium|HeadlessChrome)\/[0-9.]+$/);
  console.log("BROWSER_PRODUCT="+version.product);
  const blocked=[],errors=[],pages=[];
  try{
    for(let i=0;i<4;i++)pages.push(await newPage(cdp,base,blocked,errors));
    const [analyst,replay,manager,reader]=pages;
    const [a,m,o]=identities;
    const elapsed=Date.now()%30000;
    if(elapsed>20000)await sleep(30000-elapsed+200);
    const step=currentStep(),code=totp(a.seed,step);
    await successfulLogin(analyst,a,code);
    await fillLogin(replay,a,code);
    await replay.wait("document.getElementById('workspace').hidden && !document.getElementById('enter').disabled && document.getElementById('status').textContent.includes('Não foi possível autenticar')","MFA_REPLAY_NOT_DENIED");
    if(currentStep()!==step||!replay.statuses.some(([p,s])=>p===P+"login"&&s===401))throw Error("MFA_REPLAY_EVIDENCE_INVALID");
    console.log("BROWSER_MFA_REPLAY_DENIED=PASS");
    await analyst.check("!document.getElementById('rbac-create').disabled && document.getElementById('rbac-approve').disabled","ANALYST_CONTROL_SCOPE");
    await analyst.click("rbac-create");await waitRecord(analyst,"rascunho");
    const id=await analyst.value(records+".find(x=>x.status==='rascunho').id");
    if(typeof id!=="string"||!id)throw Error("MISSING_SYNTHETIC_RECORD");
    await analyst.click("rbac-submit");await waitRecord(analyst,"enviado");
    await analyst.check("document.getElementById('rbac-approve').disabled","SELF_APPROVAL_CONTROL_ENABLED");
    if(await callStatus(analyst,"registros/revisar",{modulo:"estoque",registro:id,decisao:"validado_demo"})!=="403")throw Error("SELF_APPROVAL_NOT_DENIED");
    if(await callStatus(analyst,"registros/consultar",{modulo:"compras"})!=="403")throw Error("OTHER_MODULE_NOT_DENIED");
    await successfulLogin(reader,o,totp(o.seed,currentStep()));
    await reader.check("document.getElementById('rbac-create').disabled","READER_WRITE_CONTROL_ENABLED");
    await reader.click("rbac-list");
    await reader.wait("!document.getElementById('enter').disabled && "+records+".length===0","CROSS_TENANT_RECORD_VISIBLE");
    if(await callStatus(reader,"registros/criar",{modulo:"estoque"})!=="403")throw Error("READER_WRITE_NOT_DENIED");
    console.log("BROWSER_RBAC_AND_TENANT_BOUNDARIES=PASS");
    await successfulLogin(manager,m,totp(m.seed,currentStep()));
    await manager.click("rbac-list");await waitRecord(manager,"enviado");
    if(await manager.value(records+".find(x=>x.status==='enviado').id")!==id)throw Error("MANAGER_RECORD_MISMATCH");
    await manager.check("!document.getElementById('rbac-approve').disabled","MANAGER_CONTROL_DENIED");
    await manager.click("rbac-approve");await waitRecord(manager,"validado_demo");
    console.log("BROWSER_SEPARATION_OF_DUTIES=PASS");
    const old=await analyst.value("token");
    if(typeof old!=="string"||old.length<16)throw Error("SYNTHETIC_BEARER_MISSING");
    await analyst.click("revoke");
    await analyst.wait("document.getElementById('workspace').hidden && document.getElementById('status').textContent.includes('Sessão revogada pelo servidor')","BROWSER_REVOCATION_NOT_CONFIRMED");
    const oldStatus=await analyst.value("(async()=>{const r=await fetch("+JSON.stringify(P+"perfil")+",{headers:{Authorization:'Bearer '+"+JSON.stringify(old)+"},cache:'no-store',credentials:'omit',redirect:'error'});return r.status})()");
    if(oldStatus!==401)throw Error("REVOKED_BEARER_ACCEPTED");
    await analyst.check("token===null && document.getElementById('profile').textContent==='' && document.getElementById('password').value==='' && document.getElementById('code').value==='' && localStorage.length===0 && sessionStorage.length===0 && document.cookie===''","BROWSER_REVOCATION_STATE");
    console.log("BROWSER_MFA_RBAC_REVOCATION=PASS");
    for(const page of [manager,reader]){
      await page.click("logout");
      await page.wait("document.getElementById('workspace').hidden && document.getElementById('status').textContent.includes('Sessão revogada pelo servidor')","BROWSER_LOGOUT_NOT_CONFIRMED");
      await page.check("token===null && localStorage.length===0 && sessionStorage.length===0 && document.cookie===''","BROWSER_LOGOUT_STORAGE");
    }
    assert.deepEqual(blocked,[]);assert.deepEqual(errors,[]);
    console.log("B19G_REAL_AUTHENTICATED_BROWSER=PASS");
  }finally{for(const page of pages){try{await cdp.send("Target.disposeBrowserContext",{browserContextId:page.browserContextId});}catch{}}}
}
async function main(){
  let input="";for await(const chunk of process.stdin){input+=chunk;if(input.length>8192)throw Error("INPUT_LIMIT");}
  const {base,identities}=JSON.parse(input),u=new URL(base),executable=process.argv[2];
  if(u.protocol!=="http:"||u.hostname!=="127.0.0.1"||!u.port||base!==u.origin||
     !Array.isArray(identities)||identities.length!==3||!executable||!path.isAbsolute(executable)||
     identities.some(i=>!/^DEMO-[A-Z0-9-]+$/.test(i.tenant)||!/^DEMO-[A-Z0-9-]+$/.test(i.user)||typeof i.password!=="string"||! /^[a-f0-9]{40,128}$/.test(i.seed)))throw Error("LAB_INPUT_INVALID");
  const profile=fs.mkdtempSync(path.join(os.tmpdir(),"qualityrpa-auth-cdp-"));
  let child,cdp;
  try{
    child=spawn(executable,["--headless=new","--remote-debugging-pipe","--user-data-dir="+profile,"--disable-background-networking","--disable-component-update","--disable-default-apps","--disable-sync","--no-first-run","--no-default-browser-check","--disable-dev-shm-usage","--no-proxy-server","about:blank"],{stdio:["ignore","ignore","ignore","pipe","pipe"],env:{PATH:process.env.PATH||"/usr/bin:/bin",HOME:profile,TMPDIR:profile,LANG:"C.UTF-8"}});
    cdp=new PipeCDP(child);await verify(cdp,base,identities);
  }finally{
    if(child&&child.exitCode===null&&child.signalCode===null){
      if(cdp){try{await cdp.send("Browser.close");}catch{}}
      for(let i=0;i<30&&child.exitCode===null&&child.signalCode===null;i++)await sleep(100);
      if(child.exitCode===null&&child.signalCode===null){child.kill("SIGKILL");await sleep(250);}
    }
    fs.rmSync(profile,{recursive:true,force:true,maxRetries:3});
  }
}
module.exports={allowedIdentityRequest,totp};
if(require.main===module)main().catch(error=>{
  // Only fixed category text, never CDP expressions, tokens, seeds or passwords.
  const safe=/^[A-Z][A-Z0-9_]{1,80}$/.test(error.message||"")?error.message:"CONTROL_OR_IO_FAILED";
  console.error("B19G_REAL_AUTHENTICATED_BROWSER=FAIL_CLOSED");console.error("BROWSER_FAILURE_CATEGORY="+safe);process.exitCode=1;
});
