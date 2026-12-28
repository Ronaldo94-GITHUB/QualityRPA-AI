/* Exercise the actual portal script using a minimal DOM and synthetic fetch.
   Run: node scripts/portal_frontend_smoke.js
   This does not replace browser rendering or the real HTTP smoke test. */
"use strict";
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");
const html = fs.readFileSync(path.join(__dirname, "../app/portal.html"), "utf8");
const script = html.match(/<script>([\s\S]+?)<\/script>/)[1];
function element(text="", value=""){
  return {textContent:text,value,hidden:false,disabled:false,events:{},
    addEventListener(type,fn){this.events[type]=fn;}};
}
const ids = Object.fromEntries(Array.from(html.matchAll(/id="([^"]+)"/g),m=>[m[1],element()]));
const groups = [
  {...element(),dataset:{group:"g1"},cards:[element("Produção OEE"),element("Manutenção PCM")]},
  {...element(),dataset:{group:"g2"},cards:[element("Estoque"),element("Compras")]},
];
for(const group of groups)group.querySelectorAll=()=>group.cards;
const win = element();
const report = {
  modo:"simulacao_local",somente_leitura:true,acao_autorizada:false,fontes_disponiveis:4,fontes_total:19,
  capturado_em:"2026-12-28T12:00:00Z",
  modulos:{
    industrial:{status:"disponivel",indicadores:{ultimo_oee_pct:81.25}},
    estoque:{status:"disponivel",indicadores:{abaixo_minimo:0}},
    ordens_servico:{status:"arquivo_ausente",indicadores:{}},
    administrativo:{status:"disponivel",indicadores:{sla_pct:null}},
    competencias:{status:"disponivel",indicadores:{competencias_cobertura_pct:50}}
  }
};
let nextResponse = async()=>({ok:true,json:async()=>report});
const requests=[];
const ctx={
  document:{getElementById:id=>ids[id],querySelectorAll:()=>groups},
  window:win,URLSearchParams,AbortController,Intl,Date,
  fetch:(url,options)=>{requests.push({url,options});return nextResponse();}
};
vm.runInNewContext(script,ctx);
const submit=()=>ids.snapshot.events.submit({preventDefault(){}});
const input=(id,value)=>{ids[id].value=value;ids[id].events.input();};
(async()=>{
  input("search","manutencao");
  assert.equal(groups[0].cards[1].hidden,false);
  assert.equal(groups[0].cards[0].hidden,true);
  assert.equal(groups[1].hidden,true);
  input("search","zzzz");assert.equal(ids.empty.hidden,false);
  input("search","");ids.area.value="g2";ids.area.events.change();
  assert.equal(groups[0].hidden,true);assert.equal(groups[1].hidden,false);
  input("key","synthetic-local-test");
  await submit();
  assert.equal(ids.sources.textContent,"4/19");
  assert.equal(ids.stock.textContent,"0");
  assert.equal(ids.orders.textContent,"—");
  assert.equal(ids["orders-note"].textContent,"Fonte indisponível");
  assert.equal(ids["sla-note"].textContent,"Sem dados para o indicador");
  assert.equal(ids.skills.textContent,"50%");
  assert.equal(ids["oee-note"].textContent,"Informe um equipamento");
  input("equipment","DEMO-M1");
  assert.equal(ids.sources.textContent,"—");
  await submit();assert.equal(ids.oee.textContent,"81,25%");
  assert.equal(requests.at(-1).options.method,"GET");
  assert.equal(requests.at(-1).options.headers["X-API-Key"],"synthetic-local-test");
  assert.equal(requests.at(-1).options.credentials,"omit");
  assert.equal(requests.at(-1).options.redirect,"error");
  assert(!requests.at(-1).url.includes("synthetic-local-test"));
  nextResponse=async()=>({ok:false,status:401});
  await submit();assert.match(ids.status.textContent,/Chave local incorreta/);
  assert.equal(ids.oee.textContent,"—");
  nextResponse=async()=>{throw Error("network")};
  await submit();assert.match(ids.status.textContent,/Não foi possível/);
  nextResponse=async()=>({ok:false,status:503});
  await submit();assert.match(ids.status.textContent,/indisponível/);
  nextResponse=async()=>({ok:true,json:async()=>({...report,acao_autorizada:true})});
  await submit();assert.equal(ids.sources.textContent,"—");
  // Late responses must not restore stale values after filters change.
  let resolve;
  nextResponse=()=>new Promise(r=>{resolve=r;});
  const pending=submit();
  input("equipment","DEMO-M2");
  assert.equal(requests.at(-1).options.signal.aborted,true);
  resolve({ok:true,json:async()=>report});await pending;
  assert.equal(ids.oee.textContent,"—");assert.equal(ids.refresh.disabled,false);
  win.events.pagehide();assert.equal(ids.key.value,"");
  console.log("PORTAL_FRONTEND_FIXTURES=PASS");
  console.log("PORTAL_STALE_RESPONSE_DENIAL=PASS");
})().catch(error=>{console.error(error);process.exitCode=1;});
