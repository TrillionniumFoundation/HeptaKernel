"use strict";
// Pure data evidence reconstruction. No network, subprocess, Python or native loader.
const fs=require("node:fs"), path=require("node:path"), crypto=require("node:crypto"), vm=require("node:vm");
process.umask(0o077);
const root=__dirname, out=path.join(root,"verified-output");
const entries=JSON.parse(fs.readFileSync(path.join(root,"input-identities.json"),"utf8"));
function identity(raw){
 const b=Buffer.from(raw);
 return {bytes:b.length,sha256:crypto.createHash("sha256").update(b).digest("hex"),
 git_blob:crypto.createHash("sha1").update(Buffer.from("blob "+b.length+"\0","ascii")).update(b).digest("hex")};
}
function need(ok,code){if(!ok)throw Error(code);}
const sources={};
for(const [name,git_blob,bytes,sha256] of entries){
 const raw=JSON.parse(fs.readFileSync(path.join(root,name+".input.json"),"utf8")).text;
 need(typeof raw==="string","INPUT_NOT_TEXT");
 const got=identity(Buffer.from(raw,"utf8"));
 need(got.bytes===bytes&&got.sha256===sha256&&got.git_blob===git_blob,"WHOLE_INPUT_PIN:"+name);
 sources[name]=raw;
}
need(identity([]).git_blob==="e69de29bb2d1d6434b8b29ae775ad8c2e48c5391","EMPTY_BLOB_CONTROL");
const H=Object.freeze({
 identityData:raw=>identity(raw),
 utf8Data:s=>Array.from(Buffer.from(s,"utf8")),
 encode64Data:raw=>Buffer.from(raw).toString("base64"),
 decode64Data:s=>{
  need(typeof s==="string"&&s.length%4===0&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s),"CANONICAL_BASE64_TEXT");
  const raw=Buffer.from(s,"base64");
  need(raw.toString("base64")===s,"CANONICAL_BASE64_ROUNDTRIP");
  return Array.from(raw);
 }
});
function fixedFunction(name,marker){
 const s=sources[name],at=s.indexOf(marker);need(at>=0,"PINNED_FUNCTION_ENTRY");
 return vm.runInNewContext("("+s.slice(at).trim()+")",Object.create(null),{timeout:5000});
}
const input={request_text:sources["request.json"],index_text:sources["index.json"],
 dependencies_text:sources["dependencies.json"],reader_source:sources["reader.js"],
 run_json:sources["original-run.json"],jobs_json:sources["original-jobs.json"],log:sources["full-job.log"]};
const verify=fixedFunction("verifier.js","function verifyOrdinary32ProviderReceipt(");
const receipt=verify(input,H);
need(receipt.status==="ORIGINAL_DATA_RECOVERY_VERIFIED","ORIGINAL_RECEIPT_NOT_ACCEPTED");
const request=JSON.parse(input.request_text),deps=JSON.parse(input.dependencies_text);
const exact=x=>({bytes:x.bytes,sha256:x.sha256,git_blob:x.git_blob});
const context={repository:"TrillionniumFoundation/HeptaKernel",ref:"refs/heads/codex/hia-shared-vm-8180",event:"push",
 run_id:"50423282054",run_attempt:1,head_sha:"6b30d5e2d8c32135d00bc0f27a5f6d43ce131168",
 scope:"GitHub env; ROOT joins original server run/job/head records."};
const gates=Object.fromEntries(deps.mandatory_selection.gates.map(r=>[
 "recovery/restored/"+r.archive_member,{bytes:r.bytes,sha256:r.sha256}]));
const parse=fixedFunction("reader.js","function parseOrdinary32DataReadback(");
const parsed=parse(input.log,{context,request:identity(Buffer.from(input.request_text,"utf8")),
 runner_source:exact(request.inputs.runner_source),gates},H);
need(parsed.status==="COMPLETE_SAVED_BYTES_ONLY"&&parsed.files.length===6,"SIX_COMPLETE_FILES");
const api=JSON.parse(sources["original-artifacts.json"]);
need(api.total_count===1&&Array.isArray(api.artifacts)&&api.artifacts.length===1,"SINGLE_ARTIFACT_API");
const a=api.artifacts[0];
need(a.id===17286762302&&a.size_in_bytes===542147&&
 a.digest==="sha256:b41d296e85f5169708f5d3e20caa8543c94b44ab9fc04fa0eee46467b4600ec5"&&
 a.expired===false&&a.workflow_run.id===50423282054&&
 a.workflow_run.head_sha===context.head_sha,"ORIGINAL_ARTIFACT_API_METADATA");
fs.mkdirSync(out,{mode:0o700});
const leaves=[];
function save(relative,raw){
 need(!relative.startsWith("/")&&!relative.split("/").some(p=>!p||p==="."||p===".."),"OUTPUT_RELATIVE_NAME");
 const full=path.join(out,relative);
 fs.mkdirSync(path.dirname(full),{recursive:true,mode:0o700});
 const bytes=Buffer.from(raw);fs.writeFileSync(full,bytes,{flag:"wx",mode:0o600});
 const back=fs.readFileSync(full);need(back.equals(bytes),"OUTPUT_WHOLE_READBACK");
 const row={relative_path:relative,mode:"100644",...identity(back)};leaves.push(row);return row;
}
for(const name of ["original-run.json","original-jobs.json","original-artifacts.json","full-job.log"])
 save(name,Buffer.from(sources[name],"utf8"));
const retained=[];
for(const file of parsed.files){
 const raw=Buffer.from(file.data);need(JSON.stringify(identity(raw))===JSON.stringify(exact(file)),"READER_WHOLE_FILE");
 const encoded=file.path.endsWith(".o")||file.path.endsWith(".so");
 const representation=encoded?Buffer.from(raw.toString("base64")+"\n","ascii"):raw;
 const name="readback/"+file.path+(encoded?".base64.txt":"");
 const saved=save(name,representation);
 if(encoded){
  const restored=Buffer.from(fs.readFileSync(path.join(out,name),"ascii").trimEnd(),"base64");
  need(restored.equals(raw)&&JSON.stringify(identity(restored))===JSON.stringify(exact(file)),"BASE64_DATA_FULL_EQUIVALENCE");
 }
 retained.push({original_relative_path:file.path,original_copy_mode:384,original_identity:exact(file),
 representation:encoded?"canonical-base64-text-with-final-newline":"exact-original-file-bytes",
 retained_file:saved,complete_decoded_bytes_equal_original:true,loaded_or_executed:false});
}
save("receipt.json",Buffer.from(JSON.stringify(receipt,null,2)+"\n","utf8"));
const transport={...parsed,files:retained};
save("readback-index.json",Buffer.from(JSON.stringify(transport,null,2)+"\n","utf8"));
const observation={schema:"heptakernel.ordinary32-provider-original-independent-observation.v1",
 status:"ORIGINAL_DATA_RECOVERY_VERIFIED",original:receipt.original,
 pre_environment_reset:{V8_verifier_acceptances:1,V8_reader_invocations:2,
  purpose:"Independent original server/log join, then retention of six files. Store loss interrupted package finalization."},
 post_environment_reset:{runtime:process.version,JavaScript_verifier_acceptances:1,JavaScript_reader_invocations:2,
  purpose:"Reconstruct the lost review state from the same already saved immutable raw blobs and preserve both gates as base64 data.",
  source_identity_enforced_before_function_evaluation:true,stdlib_hash_backend:"Node built-in crypto SHA256/SHA1",
  original_CI_jobs_rerun:0,Python_runs:0,HIA_or_compiler_runs:0,archive_decompressions:0,
  ZIP_downloads:0,gate_loads:0,native_calls:0,guest_calls:0},
 accepted_original_reports:{ci:receipt.evidence.ci_report,recovery:receipt.evidence.recovery_report},
 transferred_original_files:retained,protocol_frames:parsed.protocol_frames,raw_readback_bytes:parsed.raw_bytes,
 source_inputs:entries.map(([name,git_blob,bytes,sha256])=>({name,bytes,sha256,git_blob})),
 artifact_API:{response:identity(Buffer.from(sources["original-artifacts.json"],"utf8")),
  id:a.id,name:a.name,bytes:a.size_in_bytes,reported_digest:a.digest,expired:a.expired,
  ZIP_downloaded:false,ZIP_whole_bytes_verified_here:false,ZIP_members_examined_here:false},
 capability_boundary:"The connector rejects raw binary Git reads as non-UTF8. Gate payloads are therefore retained as reversible text, with complete decoded-byte equivalence; no binary load was attempted.",
 original_provider_payloads_transferred_here:0,original_provider_payloads_recorded_by_successful_wrapper:31,
 original_33_copies_independently_reread_by_original_wrapper:true,
 qualification:receipt.qualification,full_linux_rewrite_complete:false,paused_native_path_resumed:false};
save("verification-observation.json",Buffer.from(JSON.stringify(observation,null,2)+"\n","utf8"));
fs.writeFileSync(path.join(root,"output-manifest.json"),JSON.stringify(leaves,null,2)+"\n",{flag:"wx",mode:0o600});
console.log(JSON.stringify({status:observation.status,files:leaves.length,bytes:leaves.reduce((n,r)=>n+r.bytes,0),
 original:receipt.original,readback_files:retained.map(r=>({path:r.original_relative_path,...r.original_identity,representation:r.representation})),
 output_manifest:"output-manifest.json",ZIP_downloaded:false,gate_loads:0,native_calls:0}));
