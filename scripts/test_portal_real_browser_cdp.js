"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {allowedRequest}=require("./portal_real_browser_cdp.js");
const base="http://127.0.0.1:43210";
test("exact local read-only routes",()=>{
  for(const suffix of ["/central","/dashboard","/api/v3/gestao/resumo?data_referencia=2026-12-29","/api/v3/gestao/resumo?data_referencia=2026-12-29&equipamento=DEMO-M1"])
    assert(allowedRequest(base,base+suffix,"GET"));
});
test("other methods and external origins denied",()=>{
  for(const url of ["https://example.invalid/central","http://localhost:43210/central","http://127.0.0.1:43211/central",base+"/api/v3/estoque/materiais",base+"/central?key=x"])
    assert.equal(allowedRequest(base,url,"GET"),false);
  for(const verb of ["POST","PUT","DELETE","PATCH","HEAD"]) assert.equal(allowedRequest(base,base+"/central",verb),false);
});
test("summary rejects unknown and duplicate fields",()=>{
  for(const q of ["","?key=x","?data_referencia=2026-12-29&key=x","?data_referencia=a&data_referencia=b"]) assert.equal(allowedRequest(base,base+"/api/v3/gestao/resumo"+q,"GET"),false);
});
test("malformed and non-loopback base denied",()=>{
  assert.equal(allowedRequest("https://example.invalid","https://example.invalid/central","GET"),false);
  assert.equal(allowedRequest(base,"invalid","GET"),false);
});

test("private pipe frames commands and handles split replies",async()=>{
  const {PassThrough}=require("node:stream");
  const {EventEmitter}=require("node:events");
  const {PipeCDP}=require("./portal_real_browser_cdp.js");
  const child=new EventEmitter();
  child.exitCode=null;
  child.stdio=[null,null,null,new PassThrough(),new PassThrough()];
  child.kill=()=>{};
  const cdp=new PipeCDP(child);
  let sent="";
  child.stdio[3].on("data", b=>{sent+=b.toString();});
  const response=cdp.send("Test.method",{x:1},"session");
  assert(sent.endsWith("\0"));
  const message=JSON.parse(sent.slice(0,-1));
  assert.equal(message.sessionId,"session");
  assert.equal(message.method,"Test.method");
  const reply=JSON.stringify({id:message.id,result:{value:"válido"}})+"\0";
  const bytes=Buffer.from(reply);
  const split=bytes.indexOf(Buffer.from("á"))+1;
  child.stdio[4].write(bytes.subarray(0,split));
  child.stdio[4].write(bytes.subarray(split));
  assert.deepEqual(await response,{value:"válido"});
});
test("private pipe fails closed on process exit",async()=>{
  const {PassThrough}=require("node:stream");
  const {EventEmitter}=require("node:events");
  const {PipeCDP}=require("./portal_real_browser_cdp.js");
  const child=new EventEmitter();
  child.exitCode=null;
  child.stdio=[null,null,null,new PassThrough(),new PassThrough()];
  child.kill=()=>{};
  const cdp=new PipeCDP(child);
  const response=cdp.send("Test.method");
  child.exitCode=1;
  child.emit("exit",1);
  await assert.rejects(response,/BROWSER_PIPE_CLOSED/);
});
