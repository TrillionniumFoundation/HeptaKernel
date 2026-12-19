// SPDX-License-Identifier: MIT
// Fresh bounded data-only observer. Never imports project/decoder/target code.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
const ROOT="/tmp/heptakernel-8180-ready-machine-map-r-01";
const OUT=path.join(ROOT,"data-02");
const FIXED={
 checker:{path:path.join(ROOT,"prove-block-relations-v6-contract.mjs"),bytes:51446,sha256:"73922c79b397bb0d5f2517401364eb5dce5243c51ee5e109920bcd1cd06b87d4",git_blob:"d97d78b9836e50188774209b9b6ef3957c18847e"},
 source:{path:"/tmp/heptakernel-8180-next-nine-stack-data-peer-01/inputs/new-source.hepta",bytes:85613,sha256:"60b55b74d0330d67d837aba12d56fc651db9f0a47efa36b9615c05b99ebb5bd5",git_blob:"d4de068775008199b30699cd89f756220d5b8f6a"},
 object:{path:"/tmp/heptakernel-8180-next-nine-stack-data-peer-01/inputs/new-object-1.data",bytes:73120,sha256:"8f2cc2c0af594f5cbaa94295727ee11fff6535a9dc777e892f02469a4f417469",git_blob:"ee8035b0ebab314f02a2bfa7f262f80721dd24bd"},
 decoder:{path:"/tmp/heptakernel-8180-helper-byte-decode-k-01/data-01/decoded-report.json",bytes:788972,sha256:"4b409049416e181d5888839ca9366cfc19d19f931ced2682621a8efecd9d53c1",git_blob:"fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a"}
};
const need=(ok,why)=>{if(!ok)throw Error(why);};
const identity=b=>({bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0")).update(b).digest("hex")});
function statIdentity(s){return Object.fromEntries(["dev","ino","mode","size","mtimeNs","ctimeNs","nlink"].map(k=>[k,s[k].toString()]));}
function noLinks(filename){
 need(path.isAbsolute(filename)&&path.normalize(filename)===filename,"absolute normalized file path");
 const parts=filename.split("/").filter(Boolean);let current="/";
 for(let i=0;i<parts.length;i++){current=path.join(current,parts[i]);const st=fs.lstatSync(current,{bigint:true});need(!st.isSymbolicLink(),"no path-component symlink");if(i+1<parts.length)need(st.isDirectory(),"directory path component");}
}
function readWhole(filename,pin=null){
 noLinks(filename);const fd=fs.openSync(filename,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{
  const before=fs.fstatSync(fd,{bigint:true});need(before.isFile()&&before.size>0n&&before.size<=1048576n,"bounded complete regular input");
  const bytes=fs.readFileSync(fd),after=fs.fstatSync(fd,{bigint:true}),named=fs.lstatSync(filename,{bigint:true});
  const st=statIdentity(before);need(JSON.stringify(st)===JSON.stringify(statIdentity(after))&&JSON.stringify(st)===JSON.stringify(statIdentity(named)),"stable named input read");
  need(bytes.length===Number(before.size),"whole input length");
  const id=identity(bytes);if(pin)for(const k of ["bytes","sha256","git_blob"])need(id[k]===pin[k],"fixed "+k+" for "+filename);
  return {path:filename,identity:id,stat:st,bytes};
 }finally{fs.closeSync(fd);}
}
function ascii(input){need(input.bytes.every(x=>x<128),"bounded ASCII text");return input.bytes.toString("ascii");}
function writeNew(filename,bytes){
 need(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=8388608,"bounded nonempty output");
 const fd=fs.openSync(filename,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
 try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
 const back=fs.readFileSync(filename),st=fs.lstatSync(filename);need(st.isFile()&&(st.mode&0o777)===0o600&&back.equals(bytes),"full output readback");
 return identity(bytes);
}
const started=process.hrtime.bigint();let stage="entry",created=false,inputs={};
try{
 need(process.platform==="linux"&&process.release.name==="node","fixed Node/Linux data runtime");
 need(process.argv.length===2&&process.execArgv.includes("--max-old-space-size=384"),"fixed bounded invocation");
 noLinks(ROOT);need(!fs.existsSync(OUT),"fresh exclusive observation directory");
 fs.mkdirSync(OUT,{mode:0o700});created=true;
 stage="whole input reads";inputs.self=readWhole(fileURLToPath(import.meta.url));
 for(const [role,pin]of Object.entries(FIXED))inputs[role]=readWhole(pin.path,pin);
 stage="new pure checker module import";
 const checker=await import("data:text/javascript;base64,"+inputs.checker.bytes.toString("base64"));
 need(typeof checker.proveBlockRelations==="function"&&typeof checker.parseLosslessIntegerJSON==="function","fixed module exports");
 const decoder=checker.parseLosslessIntegerJSON(ascii(inputs.decoder)),source=ascii(inputs.source);
 stage="complete source-object-decoder join";
 for(const role of ["object","source"])for(const k of ["bytes","sha256","git_blob"])need(decoder.inputs[role][k]===inputs[role].identity[k],"decoder source/object whole identity");
 const text=inputs.object.bytes.subarray(64,64+72470),textID=identity(text),fragment=text.subarray(70373,72371),fragmentID=identity(fragment);
 need(decoder.text_section.file_offset===64&&decoder.text_section.bytes===72470,"fixed complete text extent");
 for(const k of ["bytes","sha256","git_blob"])need(textID[k]===decoder.text_section[k]&&fragmentID[k]===decoder.interval[k],"complete text/fragment identity");
 need(decoder.interval.start===70373&&decoder.interval.middle===71924&&decoder.interval.end===72371,"two exact function intervals");
 need(Array.isArray(decoder.instructions)&&decoder.instructions.length===328,"complete instruction count");
 const instructionBytes=Buffer.concat(decoder.instructions.map(r=>{need(typeof r.raw_hex==="string"&&/^(?:[0-9a-f]{2})+$/.test(r.raw_hex),"encoded instruction bytes");return Buffer.from(r.raw_hex,"hex");}));
 need(instructionBytes.equals(fragment),"entire raw decoded byte sequence equals exact object fragment");
 stage="first static symbolic relation";
 const proof=checker.proveBlockRelations(source,decoder);
 stage="all input postreads";
 const receipts={};
 for(const [role,input]of Object.entries(inputs)){
  const current=readWhole(input.path,input.identity);
  need(current.bytes.equals(input.bytes)&&JSON.stringify(current.stat)===JSON.stringify(input.stat),"complete unchanged postread "+role);
  receipts[role]={path:input.path,...input.identity,stat:input.stat,complete_postread_equal:true};
 }
 stage="new result retention";
 const result={...proof,observer:{schema:"heptakernel.ready-helper-block-proof-observation.v1",inputs:receipts,text_identity:textID,fragment_identity:fragmentID,all_inputs_and_instruction_bytes_bound:true,complete_postreads_equal:true,requires_successful_original_process_terminal:true,runtime:{node:process.version,v8:process.versions.v8,platform:process.platform,arch:process.arch,argv:process.argv,execArgv:process.execArgv},elapsed_ns:(process.hrtime.bigint()-started).toString()}};
 const outBytes=Buffer.from(JSON.stringify(result,null,2)+"\n"),outID=writeNew(path.join(OUT,"proof-result.json"),outBytes);
 process.stdout.write(JSON.stringify({status:result.status,output:outID,instructions:result.instruction_count,bytes:result.bytes,HIA_blocks:result.HIA_blocks,CFG_edges:result.CFG_edge_count,negative_controls:result.semantic_negative_controls.length,complete_postreads_equal:true,target_execution:0})+"\n");
}catch(error){
 const failure={schema:"heptakernel.ready-helper-block-proof-observation-failure.v1",status:"NEW_STATIC_DATA_OBSERVATION_FAILED",stage,error:String(error.message),stack:String(error.stack),input_identities:Object.fromEntries(Object.entries(inputs).map(([role,x])=>[role,{path:x.path,...x.identity,stat:x.stat}])),elapsed_ns:(process.hrtime.bigint()-started).toString(),target_execution:0,requires_original_terminal:true};
 if(created){try{writeNew(path.join(OUT,"failure.json"),Buffer.from(JSON.stringify(failure,null,2)+"\n"));}catch(retention){failure.retention_error=String(retention.stack);}}
 process.stderr.write(JSON.stringify(failure,null,2)+"\n");process.exitCode=1;
}
