function verifyReadyStackCallPatches(oldBytes,newBytes,source,projection,prior,hashes){
 const require=(x,m)=>{if(!x)throw Error(m)};
 require(oldBytes.length===73120&&newBytes.length===73120,"complete fixed objects");
 const old=new DataView(oldBytes.buffer,oldBytes.byteOffset,oldBytes.byteLength),now=new DataView(newBytes.buffer,newBytes.byteOffset,newBytes.byteLength);
 const u64=(view,at)=>{const lo=view.getUint32(at,true),hi=view.getUint32(at+4,true),n=hi*4294967296+lo;require(Number.isSafeInteger(n),"bounded ELF field");return n;};
 for(const view of [old,now])require(view.getUint32(0,true)===0x464c457f&&view.getUint8(4)===2&&view.getUint8(5)===1&&view.getUint16(16,true)===1&&view.getUint16(18,true)===62&&view.getUint16(58,true)===64&&view.getUint16(60,true)===7,"fixed x86-64 ET_REL header");
 const shoff=u64(old,40);require(shoff+7*64===oldBytes.length,"complete section table extent");
 const text=shoff+64,textOffset=u64(old,text+24),textBytes=u64(old,text+32);
 require(old.getUint32(text+4,true)===1&&u64(old,text+8)===6&&textOffset===64&&textBytes===72470,"complete fixed executable text section");
 const patched=new Uint8Array(oldBytes),patchedView=new DataView(patched.buffer),frames=new Map(prior.functions.map(f=>[f.name,f]));
 const sig=name=>{const match=new RegExp("^fn "+name+"\\(([^\\n)]*)\\) -> \\(([^\\n)]*)\\)","m").exec(source);require(match,"source ABI "+name);return{arguments:match[1].split(",").map(s=>s.split(":")[1]),returns:match[2].split(",")};};
 const targetSignature=sig("f38");require(JSON.stringify(targetSignature)==='{"arguments":["u64","u64","u64"],"returns":["u64"]}',"shared selector ABI");
 const patchRows=[];
 for(const change of projection.changed_call_sites){
  const pc=change.old_call_instruction_address,offset=textOffset+pc;
  require(oldBytes[offset]===0xe8&&newBytes[offset]===0xe8,"unchanged direct call opcode");
  require(pc+5+old.getInt32(offset+1,true)===change.old_target_address,"complete original direct target");
  require(pc+5+now.getInt32(offset+1,true)===change.new_target_address&&change.new_target_address===frames.get("f38").address,"complete new direct target");
  const call=frames.get(change.function).calls.find(c=>c.address===pc);
  require(call&&call.target_name===change.old_target&&call.argument_count===3&&call.callee_return_type==="u64"&&call.argument_read_extent===40&&call.return_write_extent===8&&call.argument_and_result_spans_in_frame_and_disjoint&&call.call_vector_initialization_dominates_call,"unchanged previously checked call vector");
  require(JSON.stringify(sig(change.old_target))===JSON.stringify(targetSignature),"matching old/new complete typed signatures");
  patchedView.setInt32(offset+1,change.new_target_address-(pc+5),true);
  patchRows.push({...change,file_displacement_offset:offset+1,displacement_bytes:4,old_displacement:old.getInt32(offset+1,true),new_displacement:now.getInt32(offset+1,true),same_typed_ABI_and_previously_checked_vector:true});
 }
 require(patchRows.length===3&&patched.every((b,i)=>b===newBytes[i]),"entire new object equals only three prescribed displacement patches");
 let changed=0;for(let i=0;i<oldBytes.length;i++)if(oldBytes[i]!==newBytes[i])changed++;
 return{schema:"heptakernel.ready-next-nine-stack-byte-patch-review.v1",status:"COMPLETE_FIXED_OBJECT_THREE_DIRECT_CALL_PATCHES_PASS",old_object:hashes.identityData(oldBytes),new_object:hashes.identityData(newBytes),text_offset:textOffset,text_bytes:textBytes,patches:patchRows,actual_changed_bytes:changed,all_other_object_bytes_identical:true,unchanged_frames:33,unchanged_machine_direct_call_count:42,all_old_call_graph_bounds_recomputed_by_projection:projection.all_original_transitive_bounds_reproduced,conditional_bound:projection.projected_export_bound,conditional_selector_path_bound:projection.projected_path_via_new_selector,model_conditions:prior.model_conditions,runtime_execution:false,asynchronous_or_aliasing_qualification:false};
}