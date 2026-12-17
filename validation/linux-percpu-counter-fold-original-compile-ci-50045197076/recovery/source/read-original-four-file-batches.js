async function foldReadAndSealDataBatches(batchCount) {
 const h=Function(load("byte-helper-original"))();
 const manifest=JSON.parse(load("fold-compiler-custody-batch-text-report-raw"));
 const root="/var/tmp/heptakernel-fold-compile-recovery-50045197076-01/base64-data-parts/";
 const peerRepo="TrillionniumFoundation/HeptaKernel";
 async function sealPending() {
  const next=load("fold-compiler-custody-text-transport-next");
  const pending=load("fold-compiler-custody-text-transport-pending")||"";
  if(!pending || (next%8!==0 && next!==manifest.parts.length))return;
  const parts=load("fold-compiler-custody-final-archive-parts")||[];
  const bytes=h.base64decode(pending),original=h.identityBytes(bytes),raw=pending+"\n",transport=h.identityBytes(h.utf8(raw));
  const offset=parts.length?parts[parts.length-1].end_offset:0;
  h.requireOk(offset+bytes.length===manifest.parts[next-1].end_offset,"complete contiguous Git part");
  const c=await tools.mcp__codex_apps__github_create_blob({repository_full_name:peerRepo,encoding:"utf-8",content:raw});
  h.requireOk(c.structuredContent?.sha===transport.git_blob,"Git part creation");
  const b=await tools.mcp__codex_apps__github_fetch_blob({repository_full_name:peerRepo,blob_sha:transport.git_blob});
  h.requireOk(b.structuredContent?.content===raw,"Git part complete readback");
  const row={index:parts.length,offset,end_offset:offset+bytes.length,original_bytes:original,transport,repo_path:"validation/linux-percpu-counter-fold-original-compile-ci-50045197076/archive-parts/part-"+String(parts.length).padStart(6,"0")+".b64",encoding:"strict base64 plus one LF",full_remote_readback:true,source_version:manifest.source_version};
  store("fold-compiler-custody-archive-part-raw:"+row.index,raw);
  parts.push(row);store("fold-compiler-custody-final-archive-parts",parts);store("fold-compiler-custody-text-transport-pending","");
  notify({sealed_part:row.index,git_blob:transport.git_blob,original_bytes_so_far:row.end_offset,total_original_bytes:manifest.original.bytes});
 }
 await sealPending();
 for(let turn=0;turn<batchCount;turn++){
  const next=load("fold-compiler-custody-text-transport-next");if(next>=manifest.parts.length)break;
  const wanted=manifest.parts.slice(next,next+4);
  const response=await tools.mcp__codex_apps__h_read_multiple_files({host:"ai395",paths:wanted.map(x=>root+x.path),max_file_bytes:65536,max_response_bytes:262144});
  const original=response.content?.find(x=>x.type==="text")?.text;
  if(response.isError||!original) {
   const failure={next_index:next,read_only_request:true,response};
   const failures=load("fold-compiler-custody-text-read-errors")||[];failures.push(failure);store("fold-compiler-custody-text-read-errors",failures);
   return {stopped_at:next,error:"host read failed; cursor preserved",response};
  }
  const x=response.structuredContent||JSON.parse(original);
  h.requireOk(!x.truncated&&x.files.length===wanted.length,"whole read batch");
  let pending=load("fold-compiler-custody-text-transport-pending")||"";
  const rows=load("fold-compiler-custody-text-transport-readbacks")||[];
  for(let i=0;i<wanted.length;i++){
   const f=x.files[i],p=wanted[i];
   h.requireOk(f.path===root+p.path&&f.eof&&f.size===p.transport.bytes&&f.sha256===p.transport.sha256,"fixed complete text member");
   const tid=h.identityBytes(h.utf8(f.text));
   for(const k of ["bytes","sha256","git_blob"])h.requireOk(tid[k]===p.transport[k],"whole transport "+p.index);
   const bytes=h.base64decode(f.text),bid=h.identityBytes(bytes);
   for(const k of ["bytes","sha256","git_blob"])h.requireOk(bid[k]===p.original_bytes[k],"original segment "+p.index);
   rows.push({index:p.index,source_path:f.path,version:f.version,transport:tid,original_bytes:bid,offset:p.offset,end_offset:p.end_offset,complete_original_file_read:true});
   pending+=f.text;
  }
  store("fold-compiler-custody-text-transport-pending",pending);
  store("fold-compiler-custody-text-transport-readbacks",rows);
  store("fold-compiler-custody-text-transport-next",next+wanted.length);
  await sealPending();
 }
 const parts=load("fold-compiler-custody-final-archive-parts")||[];
 return {small_parts_read:load("fold-compiler-custody-text-transport-next"),small_parts_total:manifest.parts.length,Git_parts:parts.length,Git_original_bytes:parts.length?parts[parts.length-1].end_offset:0,total_original_bytes:manifest.original.bytes};
}
