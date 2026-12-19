// SPDX-License-Identifier: MIT
// New data-only copies; no project module, decoder or proof is imported.
import fs from "node:fs";
import crypto from "node:crypto";
const ROOT="/tmp/heptakernel-8180-f12-pre-atomic-proof-r-01";
const KROOT="/tmp/heptakernel-8180-f12-suffix-decode-k-02/inputs";
const need=(x,m)=>{if(!x)throw Error(m);};
const ident=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex")});
const same=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);
function read(p,pin){
 const fd=fs.openSync(p,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{const a=fs.fstatSync(fd,{bigint:true});need(a.isFile()&&a.size<=4194304n,"bounded regular data input");const b=fs.readFileSync(fd),z=fs.fstatSync(fd,{bigint:true});need(a.dev===z.dev&&a.ino===z.ino&&a.size===z.size&&a.mtimeNs===z.mtimeNs&&a.ctimeNs===z.ctimeNs&&BigInt(b.length)===a.size,"stable complete read");const id=ident(b);if(pin)need(same(id,pin),"exact whole identity "+p);return{bytes:b,id};}finally{fs.closeSync(fd);}
}
let stage="spec";const copied=[];
try{
 const spec=JSON.parse(read(ROOT+"/inputs-spec.json").bytes),sources={source:KROOT+"/stack-source.hepta",object:KROOT+"/stack-object.data",prefix:KROOT+"/prefix-decoded-report.json",abi:KROOT+"/prior-callsite-report.json"};
 need(Object.keys(spec).length===21,"21 fixed roles");
 const held=Object.entries(sources).map(([role,p])=>({role,source:p,...read(p,spec[role])}));
 stage="new data copies";
 for(const h of held){need(spec[h.role].path.startsWith(ROOT+"/inputs/"),"owned new destination");const fd=fs.openSync(spec[h.role].path,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);try{fs.writeFileSync(fd,h.bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}need(read(spec[h.role].path,spec[h.role]).bytes.equals(h.bytes),"whole copy readback");copied.push({role:h.role,source:h.source,destination:spec[h.role].path,...h.id});}
 stage="all input reads";
 const inputs={};for(const[role,pin]of Object.entries(spec)){const b=read(pin.path,pin);fs.chmodSync(pin.path,0o600);need(read(pin.path,pin).bytes.equals(b.bytes),"second complete read");inputs[role]={path:pin.path,...b.id,mode:"0600",whole_equal:true};}
 const observer=read(ROOT+"/observe-f12-pre-atomic-once.mjs");need(observer.id.git_blob==="4717903655ee9823e6758738176a8eb7890d6c0d","fixed new observer");
 need(!fs.existsSync(ROOT+"/data-01"),"proof output still absent");
 const result={schema:"heptakernel.ready-f12-pre-atomic-input-preparation.v1",status:"FIXED_DATA_INPUTS_PREPARED",copy_sources_all_verified_before_copy:true,copied,inputs,observer:observer.id,proof_calls:0,decoder_calls:0,compiler_calls:0,target_calls:0};
 const body=Buffer.from(JSON.stringify(result,null,2)+"\n");fs.writeFileSync(ROOT+"/preparation.json",body,{flag:"wx",mode:0o600});need(read(ROOT+"/preparation.json").bytes.equals(body),"preparation full readback");
 process.stdout.write(JSON.stringify({status:result.status,inputs:Object.keys(inputs).length,bytes:Object.values(inputs).reduce((n,r)=>n+r.bytes,0),report:ident(body),observer:observer.id,proof_calls:0})+"\n");
}catch(e){const f={status:"DATA_PREPARATION_FAILED",stage,error:String(e.stack),copied,proof_calls:0};try{fs.writeFileSync(ROOT+"/preparation-failure.json",JSON.stringify(f,null,2)+"\n",{flag:"wx",mode:0o600});}catch(x){f.retention_error=String(x.stack);}process.stderr.write(JSON.stringify(f,null,2)+"\n");process.exitCode=1;}
