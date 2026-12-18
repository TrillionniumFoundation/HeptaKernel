return (async()=>{
 const repo='TrillionniumFoundation/HeptaKernel';
 const get=async sha=>{const value=input_sources[sha];if(typeof value!=='string')throw Error('missing retained input '+sha);return value;};
 const started=Date.now(),progressRaw=await get(progress_sha),progress=JSON.parse(progressRaw);
 if(progress.schema!=='heptakernel.archive-pages-durable-recovery.v1'||progress.received_pages!==129||progress.total_pages!==129)throw Error('incomplete immutable transfer receipt');
 if(progress.manifest_git_blob!=='515b6dcef3c8a252d17890f7a8ef44c50825776e'||progress.prefix36_base64_blob!=='9c168014e099258a20085efd1ab5ea8f6b107194')throw Error('input identity changed');
 const first=await Promise.all([get(progress.manifest_git_blob),get(progress.prefix36_base64_blob),get('93fa83204977b2ac34a38c25852d7c6ab2a056ea')]);
 const [manifestRaw,prefix64,helperSource]=first,h=new Function(helperSource)();
 if(h.ascii(manifestRaw).length!==121851||h.sha256(h.ascii(manifestRaw))!=='62432834285f36a4f2b43abea86cb2904bc3ab229116d927d2fc17b863f077ba')throw Error('manifest bytes changed');
 const manifest=JSON.parse(manifestRaw),artifact=manifest.artifacts['originals.tar.xz'],pages=artifact.pages;
 if(pages.length!==129||artifact.identity.bytes!==6144632||artifact.identity.sha256!=='22709f8e73825d1f1676a574de7ccfb44e679fdd58a0c9a2cd65d9af70f15a07'||artifact.identity.git_blob_sha1!=='9b1e2c45e349903915dd88ecd54f9f66e9eb9823')throw Error('original identity changed');
 const prefix=h.decode64(prefix64);
 if(prefix.length!==1728000||prefix64.length!==2304000||h.sha256(prefix)!=='1007b735b39e2d31d09b0450d2a6a0291a614c9cb40dee4434d2eaeb9f15af5c')throw Error('prefix bytes changed');
 const encodedPages=new Array(129),checks=[],responseChecks=[];let position=0;
 const accept=(index,encoded,provenance)=>{
  const p=pages[index],e=h.ascii(encoded),b=h.decode64(encoded);
  if(p.offset!==position||b.length!==p.bytes||e.length!==p.base64_identity.bytes||h.sha256(e)!==p.base64_identity.sha256||h.sha256(b)!==p.sha256)throw Error('page byte mismatch '+index);
  if(encodedPages[index]!==undefined)throw Error('duplicate page');
  encodedPages[index]=encoded;checks.push({index,offset:p.offset,bytes:p.bytes,sha256:p.sha256,base64_sha256:p.base64_identity.sha256,...provenance});position+=b.length;
 };
 for(let i=0;i<36;i++)accept(i,prefix64.slice(i*64000,(i+1)*64000),{source_kind:'preserved_prefix_bytes',source_git_blob:progress.prefix36_base64_blob});
 let expectedStart=36;
 const rows=progress.original_response_blobs;
 for(let offset=0;offset<rows.length;offset+=4){
  const selected=rows.slice(offset,offset+4),read=await Promise.all(selected.map(row=>get(row.sha)));
  for(let k=0;k<selected.length;k++){
   const row=selected[k],raw=read[k],out=JSON.parse(raw);
   if(row.start!==expectedStart||row.end<=row.start||row.end-row.start>3||raw.length!==row.characters)throw Error('response order or length');
   if(out.truncated!==false||out.encoding!=='utf-8'||out.atomic_snapshot!==false||out.snapshot_scope!=='independent_file'||out.files.length!==row.end-row.start)throw Error('response shape');
   for(let j=0;j<out.files.length;j++){
    const f=out.files[j],index=row.start+j,p=pages[index];
    if(f.path!==p.path||f.eof!==true||f.size!==p.base64_identity.bytes||f.sha256!==p.base64_identity.sha256||typeof f.version!=='string')throw Error('response file identity');
    accept(index,f.text,{source_kind:'original_h_response',source_git_blob:row.sha,original_file_version:f.version});
   }
   responseChecks.push({start:row.start,end:row.end,git_blob_sha1:row.sha,bytes:h.ascii(raw).length,sha256:h.sha256(h.ascii(raw))});expectedStart=row.end;
  }
 }
 if(expectedStart!==129||checks.length!==129||position!==6144632||encodedPages.some(x=>typeof x!=='string'))throw Error('incomplete original bytes');
 const encoded=encodedPages.join(''),decoded=h.decode64(encoded),digest=h.sha256(decoded);
 if(decoded.length!==6144632||digest!=='22709f8e73825d1f1676a574de7ccfb44e679fdd58a0c9a2cd65d9af70f15a07')throw Error('whole archive mismatch');
 const report={schema:'heptakernel.original106-complete-retained-byte-join.v1',status:'COMPLETE_BYTES_VERIFIED',
  archive:{bytes:decoded.length,sha256:digest,expected_git_blob_sha1:'9b1e2c45e349903915dd88ecd54f9f66e9eb9823',binary_git_uploaded:false},
  base64:{bytes:encoded.length,sha256:h.sha256(h.ascii(encoded))},
  source_progress:{git_blob_sha1:progress_sha,bytes:h.ascii(progressRaw).length,sha256:h.sha256(h.ascii(progressRaw))},
  manifest:{git_blob_sha1:progress.manifest_git_blob,bytes:121851,sha256:'62432834285f36a4f2b43abea86cb2904bc3ab229116d927d2fc17b863f077ba'},
  byte_verifier_source_git_blob:'93fa83204977b2ac34a38c25852d7c6ab2a056ea',
  all_inputs_fetched_again_from_git_in_this_run:false,all_archive_piece_bytes_previously_git_read_back_equal:true,input_mode:'retained original response bytes with completed per-batch Git readbacks',all_129_encoded_and_decoded_page_sha256_recomputed:true,
  exact_contiguous_offsets_and_no_duplicate_pages:true,complete_archive_sha256_recomputed:true,
  response_checks:responseChecks,page_checks:checks,retained_read_failures:progress.read_failures,
  original_archive_execution_report_git_blob:'920bd177e203b07c64d6ccab292e9737955733ad',
  original_archive_roundtrip_report_git_blob:'eb44da21662969ee284c210a183e2c8382a4b82e',
  independent_xz_reopen_in_this_v8_run:false,original_archive_was_reopened_on_source_host:true,
  native_runtime_or_guest_qualification_changed:false,new_native_guest_linux_executions:0,duration_seconds:(Date.now()-started)/1000};
 store('archive_recovery:complete_base64',encoded);store('archive_recovery:complete_byte_join',report);
 text({status:report.status,bytes:decoded.length,sha256:digest,pages:checks.length,response_blobs:responseChecks.length,duration_seconds:report.duration_seconds,binary_git_uploaded:false});
 return report;
})();