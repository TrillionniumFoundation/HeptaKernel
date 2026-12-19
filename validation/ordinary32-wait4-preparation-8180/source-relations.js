function verifyOrdinary32PreparationSources(original, emitter, preparer, dependency, metadataHex, H) {
  const checks=[];
  const need=(ok,name)=>{if(!ok) throw Error(name); checks.push(name);};
  const id=s=>H.identityData(H.utf8Data(s));
  need(id(original).git_blob==="8b466524c0346981b10e721d7d4ce69a27fbafaf","complete preserved original harness");
  const start=original.indexOf("        for variant in ('populated','empty-first'):");
  const end=original.indexOf("        trace.close()",start);
  need(start>=0&&end>start,"complete original case-body boundaries");
  const old=original.slice(start,end);
  const transformed=old.split("\n").map(line=>line.startsWith("    ")?line.slice(4):line).join("\n");
  const marker="    # BEGIN exact original main-case body with one indentation level removed.\n";
  const finish="    # END exact original main-case body.\n";
  const a=emitter.indexOf(marker),b=emitter.indexOf(finish,a);
  need(a>=0&&b>a&&emitter.indexOf(marker,a+1)===-1&&emitter.indexOf(finish,b+1)===-1,"unique emitter body boundaries");
  need(emitter.slice(a+marker.length,b)===transformed,"whole case body differs only by one indentation level");
  need(transformed.split("\n").map((line,index,lines)=>index===lines.length-1&&line===""?line:"    "+line).join("\n")===old,
       "inverse indentation recovers every original body byte");
  const originalWords=original.slice(original.indexOf("def words("),original.indexOf("\n\ndef captured("));
  need(emitter.includes(originalWords),"complete words function retained");
  const originalCaptured=original.slice(original.indexOf("def captured("),original.indexOf("\n\ndef main("));
  const nestedCaptured=originalCaptured.split("\n").map(line=>line ? "    "+line : line).join("\n");
  need(emitter.includes(nestedCaptured),"complete captured function retained under one scope");
  need(emitter.includes("rng = random.Random(0x4652414d45)"),"original deterministic RNG seed retained");
  for(const call of ["qualify_process(execute,rng,report,captured)","qualify_frame_fstat(execute,rng,report,captured)",
      "qualify_frame_path_stat(execute,rng,report,captured)","qualify_frame_newfstatat(execute,rng,report,captured)"])
    need(transformed.split(call).length===2,"exact retained helper invocation: "+call);
  need(preparer.includes('"status": "PREPARED_NOT_ADMITTED"') || preparer.includes('status="PREPARED_NOT_ADMITTED"'),
       "data preparation status stays unadmitted");
  need(emitter.includes('BINDING_STATUS = "MODELS_NOT_BOUND"')&&emitter.includes('"status": "MODEL_ONLY_EXPECTATIONS"'),
       "model source binding and output qualification remain explicit");
  for(const [name,source,imports] of [
    ["preparer",preparer,["from __future__ import annotations","import argparse","import hashlib","import json","import os",
      "from pathlib import Path, PurePosixPath","import re","import stat","import struct","import sys"]],
    ["emitter",emitter,["from __future__ import annotations","import hashlib","import random","import struct"]]]) {
    const actual=source.split("\n").filter(line=>/^(?:from|import) /.test(line));
    need(JSON.stringify(actual)===JSON.stringify(imports),name+" exact standard-library-only imports");
    need(!/\b(?:Popen|CDLL|PyDLL|cffi|subprocess|os\.system|os\.exec\w*|__import__)\s*\(/.test(source),
         name+" has no native/process loading call syntax");
  }
  const order=Array.from({length:32},(_,i)=>i).filter(i=>i!==26);
  need(JSON.stringify(dependency.mandatory_selection.providers.map(row=>row.index))===JSON.stringify(order),"31 fixed original object indices");
  for(const [index,digest] of [
    [29,"0d11cb3f017fac9907f0ea80262c8bd485a2bf50eaf9fc1dbefad68226e0d283"],
    [31,"54b66119a893daf23f74eed527a13e07f79bf5275d952f4fec8175de216ca104"]]) {
    need(dependency.mandatory_selection.providers.find(row=>row.index===index).sha256===digest,"old graph provider "+index+" retained");
  }
  need(/^[0-9a-f]+\n$/.test(metadataHex),"canonical whole candidate metadata hex");
  const raw=Uint8Array.from(metadataHex.trim().match(/../g),part=>parseInt(part,16));
  need(raw.length===1952,"whole candidate metadata1952");
  const dv=new DataView(raw.buffer),n=at=>Number(dv.getBigUint64(at,true));
  need(String.fromCharCode(...raw.slice(0,8))==="HIALVW01"&&n(8)===1&&n(16)===6&&n(24)===320,"candidate metadata header");
  const decoded=[];
  for(let i=0;i<6;i++) {
    const at=32+320*i,arity=n(at+16),length=n(at+8);
    decoded.push({kind:n(at),name:String.fromCharCode(...raw.slice(at+168,at+168+length)),
      parameters:Array.from({length:arity},(_,j)=>n(at+40+8*j)),result:n(at+24),effects:n(at+32),
      symbol:n(at+296),calls:n(at+304),contract:n(at+312)});
  }
  const expected=[
    [2,"native_vfs_resident_bridge",[6,7,7],1,0],
    [2,"native_vfs_frame_bridge",[7,7,7],3,0],
    [1,"native_vfs_open_packet",[6,6,7],3,2],
    [1,"native_vfs_user_stage_in",[6,7],3,1],
    [1,"native_linux_vfs_dispatch",[7,7,7],1,2],
    [1,"native_vfs_user_stage_out",[6,7],3,1],
  ];
  decoded.forEach((row,i)=>{
    const [kind,name,parameters,result,calls]=expected[i];
    need(JSON.stringify(row)===JSON.stringify({kind,name,parameters,result,effects:14,symbol:i+2,calls,contract:1}),
         "complete canonical candidate record "+i);
  });
  need(dependency.scope.original_31_metadata_records+decoded.length===68,"31provider62 plus candidate6 records");
  need(dependency.scope.original_31_rel32_calls+decoded.reduce((sum,row)=>sum+row.calls,0)===42,"31provider36 plus candidate6 calls");
  return {schema:"heptakernel.ordinary32-preparation-source-relations.v1",status:"SOURCE_RELATIONS_PASS",
    checks,check_count:checks.length,identities:{original:id(original),emitter:id(emitter),preparer:id(preparer),metadata_hex:id(metadataHex)},
    preserved_body:{original:id(old),transformed:id(transformed)},candidate_records:decoded,
    actions:{python_parse_or_execution:0,model_execution:0,archive_decode:0,object_member_parse:0,compiler:0,linker:0,gate:0,native:0,guest:0},
    limitations:["Source byte relations, import spellings and already saved metadata only.",
      "This method does not validate Python syntax or execute the Python ELF parser/preparer/model emitter.",
      "No candidate machine object or31 restored provider object was observed by this method."]};
}
