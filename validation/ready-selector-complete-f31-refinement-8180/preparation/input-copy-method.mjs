// SPDX-License-Identifier: MIT
// New fixed input custody only. No imported project module or proof invocation.
import fs from "node:fs";
import crypto from "node:crypto";
const BASE="/tmp/heptakernel-8180-full-f31-proof-r-01";
const id=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex")});
const need=(x,m)=>{if(!x)throw Error(m);};
const stat=s=>Object.fromEntries(["dev","ino","size","mode","mtimeNs","ctimeNs"].map(k=>[k,s[k].toString()]));
function read(p){
 const fd=fs.openSync(p,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{const a=fs.fstatSync(fd,{bigint:true});need(a.isFile()&&a.size<=4194304n,"regular bounded input");const b=fs.readFileSync(fd),z=fs.fstatSync(fd,{bigint:true});need(JSON.stringify(stat(a))===JSON.stringify(stat(z))&&JSON.stringify(stat(a))===JSON.stringify(stat(fs.lstatSync(p,{bigint:true})))&&b.length===Number(a.size),"stable whole read");return {bytes:b,identity:id(b),stat:stat(a)};}finally{fs.closeSync(fd);}
}
const requestPath=BASE+"/input-copy-request.json",request=read(requestPath),plan=JSON.parse(request.bytes.toString("utf8")),rows=[];
try{
 need(plan.schema==="heptakernel.full-f31-input-data-copy.v1"&&plan.rows.length===21&&new Set(plan.rows.map(r=>r.role)).size===21,"fixed data input inventory");
 for(const row of plan.rows){
  need(row.path.startsWith(BASE+"/")&&row.git_blob.length===40,"owned destination");
  const original=read(row.from||row.path);need(original.identity.git_blob===row.git_blob&&(row.bytes===undefined||original.identity.bytes===row.bytes),"whole original Git identity "+row.role);
  if(row.from){const fd=fs.openSync(row.path,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);try{fs.writeFileSync(fd,original.bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}}
  else if(row.role!=="checker")fs.chmodSync(row.path,0o600);
  const copied=read(row.path),back=read(row.from||row.path);need(copied.bytes.equals(original.bytes)&&back.bytes.equals(original.bytes),"whole data copy and reread");
  rows.push({...row,...copied.identity,mode:Number(fs.lstatSync(row.path).mode&0o777).toString(8),stat:copied.stat,copy_or_existing_whole_equal:true,original_whole_postread_equal:true});
 }
 const result={schema:"heptakernel.full-f31-input-data-copy-result.v1",status:"FIXED_DATA_INPUTS_PREPARED",request:{path:requestPath,...request.identity},method:id(read(BASE+"/prepare-input-data.mjs").bytes),inputs:rows,proof_invocations:0,decoder_invocations:0,compiler_calls:0,target_execution:0};
 const raw=Buffer.from(JSON.stringify(result,null,2)+"\n");fs.writeFileSync(BASE+"/input-copy-result.json",raw,{flag:"wx",mode:0o600});need(fs.readFileSync(BASE+"/input-copy-result.json").equals(raw),"complete receipt readback");
 process.stdout.write(JSON.stringify({status:result.status,inputs:rows.length,bytes:rows.reduce((n,r)=>n+r.bytes,0),result:id(raw),proof_invocations:0})+"\n");
}catch(e){process.stderr.write(String(e.stack)+"\n");process.exitCode=1;}
