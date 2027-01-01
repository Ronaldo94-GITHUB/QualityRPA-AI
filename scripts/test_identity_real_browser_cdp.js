"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {allowedIdentityRequest,totp}=require("./identity_real_browser_cdp.js");
const B="http://127.0.0.1:43210",P="/api/v3/seguranca/";
test("exact same origin synthetic identity operations",()=>{
  for(const p of ["/seguranca",P+"perfil",P+"modulos"])assert(allowedIdentityRequest(B,B+p,"GET"));
  for(const p of ["login","registros/consultar","registros/criar","registros/enviar","registros/revisar","revogar-sessoes","logout"])assert(allowedIdentityRequest(B,B+P+p,"POST"));
});
test("reject external origins, production operations, unexpected methods and query",()=>{
  for(const [url,method] of [[B+"/central","GET"],[B+"/api/v3/estoque/materiais","GET"],[B+P+"login","GET"],[B+P+"perfil","POST"],[B+P+"login?key=x","POST"],["http://localhost:43210/seguranca","GET"],["https://example.invalid/seguranca","GET"],[B+P+"registros/criar","DELETE"]])assert.equal(allowedIdentityRequest(B,url,method),false);
});
test("TOTP standard deterministic synthetic vector",()=>{
  const seed=Buffer.from("12345678901234567890","ascii").toString("hex");
  assert.equal(totp(seed,1),"287082");
  assert.equal(totp(seed,37037036),"081804");
});
test("invalid TOTP inputs rejected",()=>{
  assert.throws(()=>totp("bad",1),/TOTP_INPUT_INVALID/);
  assert.throws(()=>totp("00".repeat(20),-1),/TOTP_INPUT_INVALID/);
});
