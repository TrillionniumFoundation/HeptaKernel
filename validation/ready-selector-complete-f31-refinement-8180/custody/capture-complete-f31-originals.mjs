// SPDX-License-Identifier: MIT
// New custody of saved files only. No project method or object is imported.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import zlib from "node:zlib";
const ROOT="/tmp/heptakernel-8180-full-f31-proof-r-01";
const OUT="/tmp/heptakernel-8180-full-f31-custody-r-01/data-01";
const NAMES=["data-01/failure.json","data-02/full-f31-proof-result.json","input-copy-request.json","input-copy-result.json","input-copy.stderr","input-copy.stdout","inputs/abi-executions.json","inputs/abi-report.json","inputs/abi-source.mjs.txt","inputs/abi.stdout","inputs/decode-prefixes.py.txt","inputs/decode-suffix.py.txt","inputs/helper-checker.mjs.txt","inputs/helper-executions.json","inputs/helper-observer.mjs.txt","inputs/helper-report.json","inputs/helper.stdout","inputs/original-empty.stderr","inputs/prefix-decoded-report.json","inputs/prefix-executions.json","inputs/prefix.stdout","inputs/stack-object.data","inputs/stack-source.hepta","inputs/suffix-decoded-report.json","inputs/suffix-executions.json","inputs/suffix.stdout","observe-complete-f31-once.mjs","observe-complete-f31-v2-once.mjs","original-executions.json","prepare-input-data.mjs","proof-01-original-execution.json","proof-01.stderr","proof-01.stdout","proof-02.stderr","proof-02.stdout","prove-complete-f31-v2.mjs","prove-complete-f31.mjs","revised-first-data-recipe.json","source-revision.json"].sort();
const need=(b,s)=>{if(!b)throw Error(s);};
const id=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update("blob "+b.length+"\0").update(b).digest("hex")});
const same=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);
const stat=s=>Object.fromEntries(["dev","ino","mode","size","mtimeNs","ctimeNs","nlink"].map(k=>[k,s[k].toString()]));
function read(name){
 need(/^[a-zA-Z0-9._/-]+$/.test(name)&&!name.startsWith("/")&&!name.split("/").some(x=>x===".."||x==="."||x===""),"safe relative member");
 const file=path.join(ROOT,name);let p="/";
 for(const c of file.split("/").filter(Boolean)){p=path.join(p,c);need(!fs.lstatSync(p).isSymbolicLink(),"no symlink");}
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{const before=fs.fstatSync(fd,{bigint:true});need(before.isFile()&&before.size>=0n&&before.size<=16777216n,"regular bounded input");
 const bytes=fs.readFileSync(fd),after=fs.fstatSync(fd,{bigint:true}),named=fs.lstatSync(file,{bigint:true});
 need(bytes.length===Number(before.size)&&JSON.stringify(stat(before))===JSON.stringify(stat(after))&&JSON.stringify(stat(before))===JSON.stringify(stat(named)),"stable complete member read");
 return {name,bytes,identity:id(bytes),state:stat(before),original_mode:Number(before.mode&0o777n).toString(8).padStart(4,"0")};
 }finally{fs.closeSync(fd);}
}
function put(name,bytes){const f=path.join(OUT,name);fs.writeFileSync(f,bytes,{flag:"wx",mode:0o600});need(fs.readFileSync(f).equals(bytes)&&((fs.statSync(f).mode&0o777)===0o600),"complete output readback");return {path:name,...id(bytes)};}
function octal(n,width){const s=n.toString(8);need(s.length<width,"octal field range");return s.padStart(width-1,"0")+"\0";}
fs.mkdirSync(OUT,{mode:0o700});const files=NAMES.map(read);
const report=files.find(x=>x.name==="data-02/full-f31-proof-result.json");
need(same(report.identity,{bytes:4908144,sha256:"70207b15e7f0494dad2761b9d726514e8c15b58154a766151b9650b0083b4062",git_blob:"65e5bfdeeba1a6ced8c4911daa83ca8c6545cc05"}),"fixed unique original result");
need(files.find(x=>x.name==="original-executions.json").identity.git_blob==="3a66c9c156aa6b3cfcd15fcbfbc97abaf7af7904","fixed original terminal receipt");
const pieces=[];
for(const f of files){
 need(Buffer.byteLength(f.name,"ascii")<100,"short USTAR member");const h=Buffer.alloc(512);h.write(f.name,0,"ascii");
 h.write(octal(0o600,8),100,"ascii");h.write(octal(0,8),108,"ascii");h.write(octal(0,8),116,"ascii");h.write(octal(f.bytes.length,12),124,"ascii");h.write(octal(0,12),136,"ascii");h.fill(32,148,156);h[156]=48;h.write("ustar\0",257,"ascii");h.write("00",263,"ascii");
 const sum=h.reduce((n,b)=>n+b,0);h.write(sum.toString(8).padStart(6,"0")+"\0 ",148,"ascii");
 pieces.push(h,f.bytes,Buffer.alloc((512-f.bytes.length%512)%512));
}
pieces.push(Buffer.alloc(1024));const tar=Buffer.concat(pieces),gzip=zlib.gzipSync(tar,{level:9,mtime:0});
need(zlib.gunzipSync(gzip).equals(tar),"whole gzip decompression equals captured tar");
let at=0;
for(const f of files){
 const h=tar.subarray(at,at+512),name=h.subarray(0,100).toString("ascii").split("\0")[0],size=parseInt(h.subarray(124,136).toString("ascii"),8),mode=parseInt(h.subarray(100,108).toString("ascii"),8),sum=parseInt(h.subarray(148,156).toString("ascii"),8);
 const c=Buffer.from(h);c.fill(32,148,156);need(c.reduce((n,b)=>n+b,0)===sum&&name===f.name&&size===f.bytes.length&&mode===0o600&&h[156]===48,"independent saved header parse");
 at+=512;need(tar.subarray(at,at+size).equals(f.bytes),"every archived original byte equal");at+=size;
 const pad=(512-size%512)%512;need(tar.subarray(at,at+pad).every(x=>x===0),"zero member padding");at+=pad;
}
need(at+1024===tar.length&&tar.subarray(at).every(x=>x===0),"exact two final zero records");
for(const f of files){const again=read(f.name);need(again.bytes.equals(f.bytes)&&JSON.stringify(again.state)===JSON.stringify(f.state),"all original member postreads unchanged");}
const outputs=[put("original-data.tar.gz",gzip)],encoded=gzip.toString("base64"),parts=[];
for(let i=0;i<encoded.length;i+=100000){const name="original-data.tar.gz.base64.part-"+String(parts.length+1).padStart(4,"0"),bytes=Buffer.from(encoded.slice(i,i+100000)+"\n","ascii"),part=put(name,bytes);parts.push({...part,base64_characters:bytes.length-1});}
const joined=Buffer.from(parts.map(p=>fs.readFileSync(path.join(OUT,p.path),"ascii").trim()).join(""),"base64");need(joined.equals(gzip),"complete saved base64 part round trip");
const manifest={schema:"heptakernel.ready-complete-f31-data-custody.v1",status:"COMPLETE_ORIGINAL_BYTES_ARCHIVED",members:files.map(f=>({name:f.name,...f.identity,original_mode:f.original_mode,archive_mode:"0600",original_stat:f.state})),member_count:files.length,member_bytes:files.reduce((n,f)=>n+f.bytes.length,0),tar:id(tar),gzip:id(gzip),parts,all_original_members_postread_equal:true,all_archive_members_readback_equal:true,all_base64_parts_readback_equal:true,original_execution_receipt:files.find(f=>f.name==="original-executions.json").identity,original_result:report.identity,compiler_calls:0,decoder_calls:0,proof_calls:0,target_calls:0,guest_calls:0,digest_note:"git_blob denotes the exact Git content digest; binary bytes and the full result are completely recoverable from these archive parts even when not separately installed as raw Git blobs."};
const m=put("archive-manifest.json",Buffer.from(JSON.stringify(manifest,null,2)+"\n"));process.stdout.write(JSON.stringify({status:manifest.status,members:files.length,member_bytes:manifest.member_bytes,gzip:manifest.gzip,parts:parts.length,manifest:m,proof_calls:0,target_calls:0})+"\n");
