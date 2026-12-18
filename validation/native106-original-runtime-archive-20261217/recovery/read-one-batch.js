return (async()=>{
 const pages=load('archive_recovery:manifest_object').artifacts['originals.tar.xz'].pages;
 const start=load('archive_recovery:pages_read');if(start>=pages.length)throw Error('already complete');
 const batch=pages.slice(start,start+3);
 const r=await tools.mcp__codex_apps__h_read_multiple_files({host:'desktop',max_file_bytes:65536,max_response_bytes:262144,paths:batch.map(p=>p.path)});
 const raw=(r.content||[]).filter(x=>x.type==='text').map(x=>x.text).join('\n');
 const saved=await tools.mcp__codex_apps__github_create_blob({repository_full_name:'TrillionniumFoundation/HeptaKernel',encoding:'utf-8',content:raw});
 if(saved.isError)throw Error('raw Git retention failed '+JSON.stringify(saved));
 const sha=saved.structuredContent.sha;store('archive_recovery:latest_response',{start,sha,raw});
 notify({batch_start:start,raw_response_git_blob:sha,raw_characters:raw.length,is_error:!!r.isError});
 if(r.isError){
  const failures=load('archive_recovery:failures')||[];failures.push({start,sha,raw});store('archive_recovery:failures',failures);
  text({failed_at:start,raw_git_blob:sha,raw});return;
 }
 const out=JSON.parse(raw),h=new Function(load('archive_recovery:byte_helpers_source'))(),checks=[];
 if(out.truncated!==false||out.encoding!=='utf-8'||out.files.length!==batch.length)throw Error('bad response shape saved '+sha);
 for(let i=0;i<batch.length;i++){
  const f=out.files[i],p=batch[i];
  if(f.path!==p.path||f.size!==p.base64_identity.bytes||f.sha256!==p.base64_identity.sha256||f.eof!==true)throw Error('response page identity '+start);
  const encoded=h.ascii(f.text),decoded=h.decode64(f.text),encoded_sha=h.sha256(encoded),decoded_sha=h.sha256(decoded);
  if(encoded.length!==p.base64_identity.bytes||encoded_sha!==p.base64_identity.sha256||decoded.length!==p.bytes||decoded_sha!==p.sha256)throw Error('actual byte digest mismatch '+start);
  checks.push({path:f.path,offset:p.offset,bytes:decoded.length,sha256:decoded_sha,base64_bytes:encoded.length,base64_sha256:encoded_sha,version:f.version});
 }
 const reread=await tools.mcp__codex_apps__github_fetch_blob({repository_full_name:'TrillionniumFoundation/HeptaKernel',blob_sha:sha});
 if(reread.isError||reread.structuredContent.content!==raw)throw Error('Git raw readback mismatch '+sha);
 store('archive_recovery:page_batch_'+start+'_raw',raw);
 const successes=load('archive_recovery:success_blobs')||[];successes.push({start,end:start+batch.length,sha,characters:raw.length,checks});
 store('archive_recovery:success_blobs',successes);store('archive_recovery:pages_read',start+batch.length);
 const progress={schema:'heptakernel.archive-pages-durable-recovery.v1',status:'VERIFIED_PARTIAL',complete_archive_received:false,original_archive_bytes:6144632,original_archive_sha256:'22709f8e73825d1f1676a574de7ccfb44e679fdd58a0c9a2cd65d9af70f15a07',prefix36_base64_blob:'9c168014e099258a20085efd1ab5ea8f6b107194',prefix36_bytes:1728000,manifest_git_blob:'515b6dcef3c8a252d17890f7a8ef44c50825776e',received_pages:start+batch.length,total_pages:129,original_response_blobs:successes,read_failures:load('archive_recovery:failures')||[],new_native_guest_linux_executions:0};
 const result=await tools.mcp__codex_apps__github_create_blob({repository_full_name:'TrillionniumFoundation/HeptaKernel',encoding:'utf-8',content:JSON.stringify(progress,null,2)+'\n'});
 if(result.isError)throw Error('progress retention failed');
 store('archive_recovery:latest_progress',progress);store('archive_recovery:latest_progress_blob',result.structuredContent.sha);
 text({completed_pages:start+batch.length,total:129,original_raw_git_blob:sha,actual_encoded_and_decoded_sha256_match:true,git_readback_equal:true,progress_git_blob:result.structuredContent.sha});
})();