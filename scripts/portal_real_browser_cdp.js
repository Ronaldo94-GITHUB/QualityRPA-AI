"use strict";
// Real Chromium CDP via private inherited pipes. No HTTP fixtures or extra packages.
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const {spawn} = require("node:child_process");
const {StringDecoder} = require("node:string_decoder");
const assert = require("node:assert/strict");
const SUMMARY = "/api/v3/gestao/resumo";
const sleep = ms => new Promise(r => setTimeout(r, ms));

function allowedRequest(base, target, method) {
  try {
    const origin = new URL(base), url = new URL(target);
    if (origin.protocol !== "http:" || origin.hostname !== "127.0.0.1" || !origin.port ||
        method !== "GET" || url.origin !== origin.origin || url.username || url.password) return false;
    if (url.pathname === SUMMARY) {
      const keys = [...url.searchParams.keys()];
      return new Set(keys).size === keys.length && keys.includes("data_referencia") &&
          keys.every(x => x === "data_referencia" || x === "equipamento");
    }
    return ["/central", "/dashboard"].includes(url.pathname) && !url.search;
  } catch { return false; }
}

class PipeCDP {
  constructor(child) {
    this.child = child;
    this.id = 0;
    this.pending = new Map();
    this.handlers = new Map();
    let buffer = "";
    const decoder = new StringDecoder("utf8");
    const fail = () => {
      for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(Error("BROWSER_PIPE_CLOSED")); }
      this.pending.clear();
    };
    child.once("exit", fail);
    child.once("error", fail);
    child.stdio[4].on("error", fail);
    child.stdio[4].on("end", fail);
    child.stdio[3].on("error", fail);
    child.stdio[4].on("data", chunk => {
      buffer += decoder.write(chunk);
      if (buffer.length > 8 * 1024 * 1024) { fail(); child.kill(); return; }
      let at;
      while ((at = buffer.indexOf("\0")) !== -1) {
        const raw = buffer.slice(0, at); buffer = buffer.slice(at + 1);
        if (!raw) continue;
        let message;
        try { message = JSON.parse(raw); } catch { fail(); child.kill(); return; }
        if (message.id) {
          const p = this.pending.get(message.id);
          if (!p) continue;
          this.pending.delete(message.id); clearTimeout(p.timer);
          if (message.error) p.reject(Error("CDP_COMMAND_FAILED"));
          else p.resolve(message.result || {});
        } else {
          for (const fn of this.handlers.get(message.method) || []) fn(message.params, message.sessionId);
        }
      }
    });
  }
  on(event, handler) {
    if (!this.handlers.has(event)) this.handlers.set(event, []);
    this.handlers.get(event).push(handler);
  }
  send(method, params = {}, sessionId) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      if (this.child.exitCode !== null || !this.child.stdio[3].writable) return reject(Error("BROWSER_PIPE_CLOSED"));
      const timer = setTimeout(() => { this.pending.delete(id); reject(Error("CDP_TIMEOUT")); }, 12000);
      this.pending.set(id, {resolve, reject, timer});
      const message = {id, method, params};
      if (sessionId) message.sessionId = sessionId;
      this.child.stdio[3].write(JSON.stringify(message) + "\0");
    });
  }
}

async function until(fn, label) {
  const deadline = Date.now() + 12000;
  while (Date.now() < deadline) {
    if (await fn()) return;
    await sleep(100);
  }
  throw Error(label);
}

async function verify(cdp, base, key) {
  const version = await cdp.send("Browser.getVersion");
  assert.match(version.product, /^(Chrome|Chromium|HeadlessChrome)\/[0-9.]+$/);
  console.log("BROWSER_PRODUCT=" + version.product);
  const {targetId} = await cdp.send("Target.createTarget", {url:"about:blank"});
  const {sessionId} = await cdp.send("Target.attachToTarget", {targetId,flatten:true});
  const send = (method,params) => cdp.send(method,params,sessionId);
  const errors=[], blocked=[], summaryStatuses=[];
  cdp.on("Runtime.exceptionThrown", (_, sid) => {if(sid===sessionId) errors.push("PAGE_EXCEPTION");});
  cdp.on("Network.responseReceived", (e,sid) => {
    if(sid===sessionId && new URL(e.response.url).pathname===SUMMARY) summaryStatuses.push(e.response.status);
  });
  cdp.on("Fetch.requestPaused", (e,sid) => {
    if(sid!==sessionId) return;
    const authorized=allowedRequest(base,e.request.url,e.request.method) && !e.request.url.includes(key);
    if (!authorized) {
      let favicon=false;
      try { const u=new URL(e.request.url); favicon=u.origin===base && u.pathname==="/favicon.ico" && !u.search; } catch {}
      if(!favicon) blocked.push("OUT_OF_SCOPE_REQUEST");
    }
    send(authorized?"Fetch.continueRequest":"Fetch.failRequest",
      authorized?{requestId:e.requestId}:{requestId:e.requestId,errorReason:"BlockedByClient"})
      .catch(()=>errors.push("INTERCEPTION_FAILURE"));
  });
  await send("Page.enable");
  await send("Runtime.enable");
  await send("Network.enable");
  await send("Network.setCacheDisabled",{cacheDisabled:true});
  await send("Fetch.enable",{patterns:[{urlPattern:"*",requestStage:"Request"}]});
  await send("Emulation.setDeviceMetricsOverride",{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
  async function value(expression) {
    const r=await send("Runtime.evaluate",{expression,returnByValue:true,awaitPromise:true});
    if(r.exceptionDetails) throw Error("BROWSER_EVALUATION_FAILED");
    return r.result.value;
  }
  async function check(expression,label) { assert.equal(await value(expression),true,label); }
  async function waitDOM(expression,label) {
    await until(async()=>{try{return Boolean(await value(expression));}catch(e){
      if(e.message==="CDP_COMMAND_FAILED" || e.message==="BROWSER_EVALUATION_FAILED") return false;
      throw e;
    }},label);
  }
  await send("Page.navigate",{url:base+"/central"});
  await waitDOM("location.pathname==='/central' && document.readyState!=='loading' && !!document.querySelector('#sources')","PORTAL_NOT_READY");
  await check("document.querySelectorAll('.module').length===28 && document.documentElement.scrollWidth<=innerWidth","CATALOGUE_DESKTOP");
  await check("document.querySelector('#sources').textContent==='—' && document.querySelector('#key').value===''","INITIAL_STATE");
  await value("(()=>{const e=document.querySelector('#search');e.value='manutencao';e.dispatchEvent(new Event('input',{bubbles:true}));return true})()");
  await check("[...document.querySelectorAll('.module')].filter(x=>!x.hidden && !x.closest('.module-group').hidden).length<28","SEARCH_FILTER");
  const fill=(selector,v)=>"(()=>{const e=document.querySelector("+JSON.stringify(selector)+"); e.value="+JSON.stringify(v)+"; e.dispatchEvent(new Event('input',{bubbles:true}));return true})()";
  await value(fill("#search",""));
  await value(fill("#date","2026-12-29"));
  await value(fill("#equipment","DEMO-M1"));
  await value(fill("#key",key));
  await value("document.querySelector('#refresh').click(); true");
  await waitDOM("document.querySelector('#sources').textContent==='19/19' && document.querySelector('#oee').textContent==='81,25%'","REAL_METRICS_NOT_READY");
  await check("document.querySelector('#sla').textContent==='100%' && document.querySelector('#skills').textContent==='50%'","REAL_METRICS");
  assert(summaryStatuses.includes(200),"MISSING_REAL_200");
  await value(fill("#key","invalid"));
  await value("document.querySelector('#refresh').click(); true");
  await waitDOM("document.querySelector('#status').textContent.includes('Chave local incorreta') && document.querySelector('#sources').textContent==='—'","INVALID_KEY_NOT_DENIED");
  assert(summaryStatuses.includes(401),"MISSING_REAL_401");
  await check("document.querySelector('#oee').textContent==='—' && localStorage.length===0 && sessionStorage.length===0 && document.cookie===''", "STALE_OR_PERSISTED_STATE");
  await value("document.querySelector('header a[href=\"/dashboard\"]').click(); true");
  await waitDOM("location.pathname==='/dashboard' && document.readyState!=='loading' && !!document.querySelector('nav a[href=\"/central\"]')","DASHBOARD_NOT_READY");
  await check("document.querySelector('#key').value==='' && document.querySelector('#overview h2').textContent==='Visão geral industrial'","DASHBOARD_NAVIGATION");
  await value("document.querySelector('nav a[href=\"/central\"]').click(); true");
  await waitDOM("location.pathname==='/central' && document.readyState!=='loading' && !!document.querySelector('#search')","RETURN_NOT_READY");
  await send("Emulation.setDeviceMetricsOverride",{width:390,height:844,deviceScaleFactor:1,mobile:true});
  await check("document.querySelector('#key').value==='' && document.querySelectorAll('.module').length===28 && document.documentElement.scrollWidth<=innerWidth","MOBILE_LAYOUT");
  assert.deepEqual(blocked,[]);
  assert.deepEqual(errors,[]);
  console.log("PORTAL_REAL_BROWSER_CDP=PASS");
  console.log("PORTAL_REAL_BACKEND_CDP=PASS");
  console.log("PORTAL_READ_ONLY_NETWORK_BOUNDARY=PASS");
}

async function main(){
  let input="";
  for await (const chunk of process.stdin) {input+=chunk; if(input.length>4096) throw Error("INPUT_LIMIT");}
  const {base,key}=JSON.parse(input);
  const u=new URL(base);
  if(u.protocol!=="http:"||u.hostname!=="127.0.0.1"||!u.port||base!==u.origin||typeof key!=="string"||key.length<32) throw Error("INVALID_LAB_INPUT");
  const executable=process.argv[2];
  if(!executable||!path.isAbsolute(executable)) throw Error("BROWSER_PATH_REQUIRED");
  const profile=fs.mkdtempSync(path.join(os.tmpdir(),"qualityrpa-cdp-"));
  const env={PATH:process.env.PATH||"/usr/bin:/bin",HOME:profile,TMPDIR:profile,LANG:"C.UTF-8"};
  let child, cdp;
  try{
    child=spawn(executable,["--headless=new","--remote-debugging-pipe","--user-data-dir="+profile,
      "--disable-background-networking","--disable-component-update","--disable-default-apps",
      "--disable-sync","--no-first-run","--no-default-browser-check","--disable-dev-shm-usage","--no-proxy-server","about:blank"],
      {stdio:["ignore","ignore","ignore","pipe","pipe"],env});
    cdp=new PipeCDP(child);
    await verify(cdp,base,key);
  } finally {
    if(child && child.exitCode===null && child.signalCode===null) {
      if(cdp) {try{await cdp.send("Browser.close");}catch{}}
      for(let i=0;i<30 && child.exitCode===null && child.signalCode===null;i++) await sleep(100);
      if(child.exitCode===null && child.signalCode===null) {child.kill("SIGKILL"); await sleep(250);}
    }
    fs.rmSync(profile,{recursive:true,force:true,maxRetries:3});
  }
}

module.exports={allowedRequest,PipeCDP};
if(require.main===module) main().catch(error=>{const safe=new Set(["BROWSER_PIPE_CLOSED","CDP_COMMAND_FAILED","CDP_TIMEOUT","PORTAL_NOT_READY","REAL_METRICS_NOT_READY","INVALID_KEY_NOT_DENIED","DASHBOARD_NOT_READY","RETURN_NOT_READY","BROWSER_EVALUATION_FAILED","INVALID_LAB_INPUT","BROWSER_PATH_REQUIRED"]);console.error("REAL_BROWSER_CDP=FAIL_CLOSED");console.error("BROWSER_FAILURE_CATEGORY="+(safe.has(error.message)?error.message:"CONTROL_OR_IO_FAILED"));process.exitCode=1;});
