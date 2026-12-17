async function verifyRemoteOriginalTraceParts(){
 const utilSource=load("recovered:byte-utils");
 const u=new Function(utilSource+"\nreturn {utf8Data,decode64Data,encode64Data,identityData};")();
 if(u.identityData(u.utf8Data(utilSource)).git_blob!=="8cdd750096410928facad2c5b9c70dba5d21f880")throw Error("Byte helper source identity differs");
 const source=load("zip-recovery-02:source-gzip-complete-readback");
 const parts=load("zip-recovery-02:trace-parts");
 if(!source||parts.length!==22||source.distinct_verified_chunks!==131)throw Error("Incomplete fixed source ledger");
 const all=new Uint8Array(source.observed.bytes),rows=[];
 let offset=0;
 for(let at=0;at<parts.length;at+=4){
  const batch=parts.slice(at,at+4);
  const replies=await Promise.allSettled(batch.map(p=>tools.mcp__codex_apps__github_fetch_blob({repository_full_name:"TrillionniumFoundation/HeptaKernel",blob_sha:p.transport.git_blob})));
  for(let i=0;i<batch.length;i++){
   const p=batch[i],reply=replies[i];
   if(reply.status!=="fulfilled")throw Error("Part Git read failed: "+p.index+" "+String(reply.reason));
   const raw=reply.value.structuredContent?.content;
   if(typeof raw!=="string"||raw.indexOf("\n")!==raw.length-1)throw Error("Strict single-LF transport differs");
   const transport=u.identityData(u.utf8Data(raw));
   for(const k of ["bytes","sha256","git_blob"])if(transport[k]!==p.transport[k])throw Error("Complete remote transport identity differs");
   const encoded=raw.slice(0,-1),bytes=new Uint8Array(p.original_compressed_bytes.bytes);
   let n=0;
   for(let j=0;j<encoded.length;j+=4096){const decoded=u.decode64Data(encoded.slice(j,j+4096));bytes.set(decoded,n);n+=decoded.length;}
   const binary=u.identityData(bytes);
   for(const k of ["bytes","sha256","git_blob"])if(binary[k]!==p.original_compressed_bytes[k])throw Error("Original compressed part identity differs");
   if(n!==bytes.length||u.encode64Data(bytes)!==encoded||p.index!==rows.length||p.offset!==offset||p.end_offset!==offset+bytes.length||p.source_version!==source.source_version)throw Error("Original part ordering, bounds, encoding or source version differs");
   all.set(bytes,offset);offset+=bytes.length;
   rows.push({index:p.index,offset:p.offset,end_offset:p.end_offset,transport,original_compressed_bytes:binary,full_remote_text_readback:true,strict_base64_roundtrip:true});
   store("zip-recovery-02:remote-reassembly-progress",rows);
  }
  text({remote_parts_checked:rows.length,original_compressed_bytes_reconstructed:offset});
 }
 const whole=u.identityData(all);
 for(const k of ["bytes","sha256","git_blob"])if(whole[k]!==source.observed[k]||whole[k]!==source.expected[k])throw Error("Whole original gzip reconstruction differs");
 if(offset!==8539241)throw Error("Whole original size differs");
 const result={schema:"heptakernel.anon-union-original-gzip-git-transport-readback.v1",status:"COMPLETE_ORIGINAL_GZIP_GIT_TRANSPORT_READBACK_PASS",original_gzip:whole,verified_remote_transport_parts:rows,part_count:rows.length,complete_remote_reconstruction:true,original_source_readback:source,whole_original_binary_git_blob_created:false,all_transport_part_git_blobs_created_and_read_back:true,original_gzip_recompressed:false,original_JSON_or_trace_rows_reserialized:false,gzip_decompressed_in_this_reassembly:false,original_reviewer_or_source_model_executed:false,artifact_code_executed:false,original_CI_failure_relabelled:false};
 store("zip-recovery-02:trace-remote-final-readback",result);
 return{status:result.status,original_gzip:whole,parts:rows.length};
}
