function prepareTaskSlotIndependentRawReplay(T,I,bindings){
 "use strict";
 const M=eval("("+T.math+")")(I),spec=JSON.parse(T.spec),P=eval(T.projector);
 const envelope=JSON.parse(T.actual_report_capsule),B={};
 for(const slot of envelope.private_slots){const value=bindings[slot.marker];M.need(typeof value==="string"&&I.utf8(value).length===slot.bytes&&I.sha256(value)===slot.sha256,"complete actual report private binding");B[slot.marker]=value;}
 const raw=P(envelope.projection,B,"restore",I).text;
 M.need(I.gitBlob(raw)===envelope.original_identity.git_blob&&I.sha256(raw)===envelope.original_identity.sha256&&I.utf8(raw).length===envelope.original_identity.bytes,"complete actual report capsule restored exactly");
 const captured=JSON.parse(raw),material=Object.fromEntries(["driver","vm","subject","conformance","case_part0","case_part1","case_part2"].map(k=>[k,T[k]]));
 const reader=eval("("+T.reader+")")(I,M,material,spec),framer=eval("("+T.framer+")"),makeStream=eval("("+T.stream+")"),makeGzip=eval("("+T.gzip_callback+")");
 const jm={exports:{}};new Function("module","exports",T.jssha)(jm,jm.exports);
 const pm={exports:{}};new Function("module","exports",T.pako)(pm,pm.exports);
 const stream=makeStream(I,M,reader,spec,captured.body_text,jm.exports,framer),files=[];
 let decoder=null,phase=0,broken=false,done=false;
 const run=f=>{M.need(!broken&&!done,"live complete raw archive data replay");try{return f();}catch(e){broken=true;throw e;}};
 return{
  begin:function(name,originalCompressedIdentity){return run(()=>{
   M.need(decoder===null&&phase<3&&name===spec.raw_files[phase].name,"original semantic stream order");
   M.shape(originalCompressedIdentity,["bytes","sha256","git_blob"],"actual opaque whole compressed identity; computed whole may bind actual parts");
   M.need(Number.isSafeInteger(originalCompressedIdentity.bytes)&&originalCompressedIdentity.bytes>=18&&/^[0-9a-f]{64}$/.test(originalCompressedIdentity.sha256)&&/^[0-9a-f]{40}$/.test(originalCompressedIdentity.git_blob),"complete original compressed byte identity");
   const pin=spec.raw_files[phase],expected={compressed:{...originalCompressedIdentity},raw:{bytes:pin.bytes,sha256:pin.sha256,git_blob:pin.git_blob,newline_count:pin.rows,ends_with_newline:true}};
   stream.begin(name);decoder=makeGzip(pm.exports,jm.exports,expected,(chunk,offset)=>stream.push(chunk,offset));
   return{name,compressed:{...originalCompressedIdentity},raw:expected.raw};
  });},
  push:function(opaqueBytes,originalOffset){return run(()=>{M.need(decoder!==null,"one current gzip stream");return decoder.push(opaqueBytes,originalOffset);});},
  end:function(){return run(()=>{
   M.need(decoder!==null,"one current gzip stream");const byteResult=decoder.finish(),semanticFile=stream.end();
   files.push({name:spec.raw_files[phase].name,complete_gzip_byte_result:byteResult,complete_raw_identity:semanticFile});decoder=null;phase++;return files[files.length-1];
  });},
  finish:function(){return run(()=>{
   M.need(decoder===null&&phase===3,"all three complete opaque gzip streams");const semantic=stream.finish();done=true;
   return{schema:"heptakernel.task-slot-r2-complete-archive-and-independent-data.v1",status:"PASS_COMPLETE_BYTES_AND_BOUNDED_DATA_SEMANTICS",files,independent_data_result:semantic,compressed_capture_provenance:"Must separately bind actual fixed-version original pages and actual CREATE ACKs; no whole CREATE implied by computed whole identity.",scope:reader.scope,H_calls:0,producer_starts:0,project_or_VM_execution:0};
  });}
 };
}
