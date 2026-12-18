function checkScalarFiveSavedData(i, identity, binaryIdentity) {
  "use strict";
  const need=(v,m)=>{if(!v)throw Error(m);};
  const J=s=>JSON.parse(s),json=x=>JSON.stringify(x,null,2)+"\n";
  const same=(a,b,m)=>need(JSON.stringify(a)===JSON.stringify(b),m);
  function ident(a,b,m){for(const k of ["bytes","sha256","git_blob"])if(k in b)need(a[k]===b[k],m+":"+k);}
  function replaceOnce(s,a,b,m){const p=s.indexOf(a);need(a.length&&p>=0&&s.indexOf(a,p+1)<0,m);return s.slice(0,p)+b+s.slice(p+a.length);}
  function wholeContext(parent,candidate,relation,count,label){
    const r=J(relation);ident(identity(parent),r.parent,label+" parent");ident(identity(candidate),r.candidate,label+" candidate");
    need(r.contexts.length===count,label+" count");
    let f=parent,b=candidate;
    for(let n=0;n<count;n++)f=replaceOnce(f,r.contexts[n].before,r.contexts[n].after,label+" forward "+n);
    for(let n=count-1;n>=0;n--)b=replaceOnce(b,r.contexts[n].after,r.contexts[n].before,label+" inverse "+n);
    need(f===candidate&&b===parent,label+" whole forward/inverse");return count;
  }
  wholeContext(i.parent_builder,i.builder,i.builder_relation,2,"builder");
  wholeContext(i.parent_fixture,i.fixture,i.fixture_relation,10,"fixture");
  const m=J(i.manifest),p=J(i.parent_manifest),mr=J(i.manifest_relation);
  ident(identity(i.manifest),mr.candidate,"manifest candidate");ident(identity(i.parent_manifest),mr.parent,"manifest parent");
  same(m.components.map(x=>x.id),["generic-qualified","bit-scan","reciprocal","swab","int-pow"],"component order");
  same(m.components.slice(0,3),p.components,"whole original three rows");
  const inverse=J(i.manifest);inverse.components.splice(3,2);inverse.scope=mr.scope_before;
  need(json(inverse)===i.parent_manifest,"whole manifest inverse");
  const forward=J(i.parent_manifest);forward.components.push(...mr.appended_components);forward.scope=mr.scope_after;
  need(json(forward)===i.manifest,"whole manifest forward");
  need(m.components.every(x=>(!x.imports||x.imports.length===0)&&(!x.expected_relocations||x.expected_relocations.length===0)),"no dependency edges");
  const input=J(i.source_inputs);need(input.files.length===15&&Object.keys(i.runtime).length===15,"fifteen fixture/runtime roles");
  for(const r of input.files)ident(identity(i.runtime[r.role]),r,"entire input "+r.role);
  need(input.total_bytes===input.files.reduce((n,r)=>n+r.bytes,0),"source byte accounting");
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  function decode(s){
    need(s.endsWith("\n")&&s.indexOf("\n")===s.length-1,"base64 final LF");
    const t=s.slice(0,-1);need(t.length%4===0&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(t),"canonical base64 characters");
    const a=[];for(let p=0;p<t.length;p+=4){const x=[...t.slice(p,p+4)].map(c=>c==="="?0:alphabet.indexOf(c));a.push((x[0]<<2)|(x[1]>>4));if(t[p+2]!=="=")a.push(((x[1]&15)<<4)|(x[2]>>2));if(t[p+3]!=="=")a.push(((x[2]&3)<<6)|x[3]);}
    let encoded="";for(let p=0;p<a.length;p+=3){const x=a[p],y=a[p+1]||0,z=a[p+2]||0;encoded+=alphabet[x>>2]+alphabet[((x&3)<<4)|(y>>4)]+(p+1<a.length?alphabet[((y&15)<<2)|(z>>6)]:"=")+(p+2<a.length?alphabet[z&63]:"=");}
    need(encoded+"\n"===s,"every base64 byte round trip");return Uint8Array.from(a);
  }
  const ascii=s=>Uint8Array.from(s,c=>c.charCodeAt(0));
  function metadata(exports){
    const a=Array.from(ascii("HIALVW01"));const q=n=>{n=BigInt(n);for(let b=0;b<8;b++){a.push(Number(n&255n));n>>=8n;}};
    q(1);q(exports.length);q(320);
    exports.forEach((e,index)=>{q(2);q(e.name.length);q(e.parameters.length);q(e.result);q(e.effects);
      for(let n=0;n<16;n++)q(e.parameters[n]||0);
      for(let n=0;n<128;n++)a.push(n<e.name.length?e.name.charCodeAt(n):0);
      q(index+2);q(e.call_sites);q(1);
    });return Uint8Array.from(a);
  }
  function object(row,content,abiText,spans) {
    const raw=decode(content),dv=new DataView(raw.buffer);
    const q=o=>{const n=dv.getBigUint64(o,true);need(n<=BigInt(Number.MAX_SAFE_INTEGER),"safe section integer");return Number(n);};
    const sh=q(40),textStart=q(sh+64+24),textSize=q(sh+64+32);
    need(textStart===64&&textSize===row.expected_text.bytes&&textStart+textSize<=raw.length,"text extraction bounds");
    const text=raw.slice(textStart,textStart+textSize),meta=metadata(row.exports),abi=J(abiText);
    ident(binaryIdentity(raw),row.expected_object,"complete saved object");ident(binaryIdentity(text),row.expected_text,"complete saved text");ident(binaryIdentity(meta),row.expected_metadata,"independent metadata identity");
    same(abi.exports.map(e=>e.name),row.exports.map(e=>e.name),"ABI export order");
    abi.exports.forEach((e,index)=>{
      const params=e.parameter_codes||e.parameters.map(p=>p.type_code),result=e.result_code||e.result_type_code;
      same(params,row.exports[index].parameters,"ABI parameter codes");
      need(result===row.exports[index].result&&e.effect_mask===row.exports[index].effects&&e.contract===1&&e.metadata_calls===0,"ABI result/effect/calls");
      need((e.metadata_symbol_index||e.symbol_index)===index+2,"ABI symbol order");
    });
    const align=(n,a)=>Math.ceil(n/a)*a;
    const str=ascii("\0"+row.exports.map(e=>e.name+"\0").join(""));
    const names=ascii("\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0.hia.abi\0");
    const symOff=align(64+text.length,8),symSize=(2+row.exports.length)*24,strOff=symOff+symSize,namesOff=strOff+str.length;
    const stackOff=namesOff+names.length,relaOff=align(stackOff,8),metaOff=relaOff,shoff=align(metaOff+meta.length,8),size=shoff+512;
    need(size===raw.length,"complete reconstructed file extent");
    const expected=new Uint8Array(size),v=new DataView(expected.buffer);
    const put16=(o,n)=>v.setUint16(o,n,true),put32=(o,n)=>v.setUint32(o,n,true),put64=(o,n)=>v.setBigUint64(o,BigInt(n),true);
    expected.set([127,69,76,70,2,1,1],0);put16(16,1);put16(18,62);put32(20,1);put64(40,shoff);put16(52,64);put16(58,64);put16(60,8);put16(62,4);
    expected.set(text,64);expected.set(str,strOff);expected.set(names,namesOff);expected.set(meta,metaOff);
    expected[symOff+24+4]=3;put16(symOff+24+6,1);
    let nameIndex=1;
    spans.forEach((span,n)=>{
      const o=symOff+(n+2)*24;need(span.name===row.exports[n].name&&span.offset+span.bytes<=text.length,"historical symbol span");
      put32(o,nameIndex);nameIndex+=span.name.length+1;expected[o+4]=18;put16(o+6,1);put64(o+8,span.offset);put64(o+16,span.bytes);
    });
    const sections=[
      [0,0,0,0,0,0,0,0,0,0],
      [1,1,6,0,64,text.length,0,0,16,0],
      [7,2,0,0,symOff,symSize,3,2,8,24],
      [15,3,0,0,strOff,str.length,0,0,1,0],
      [23,3,0,0,namesOff,names.length,0,0,1,0],
      [33,1,0,0,stackOff,0,0,0,1,0],
      [49,4,0,0,relaOff,0,2,1,8,24],
      [60,1,0,0,metaOff,meta.length,0,0,8,0]
    ];
    sections.forEach((s,n)=>{const o=shoff+n*64;put32(o,s[0]);put32(o+4,s[1]);for(let k=2;k<6;k++)put64(o+8+(k-2)*8,s[k]);put32(o+40,s[6]);put32(o+44,s[7]);put64(o+48,s[8]);put64(o+56,s[9]);});
    need(raw.every((b,n)=>b===expected[n]),"every object byte including headers, padding, string tables, symbols, text and metadata");
    return {id:row.id,object:binaryIdentity(raw),text:binaryIdentity(text),metadata:binaryIdentity(meta),exports:spans,imports:0,relocations:0,whole_ELF_frame_reconstructed:true,all_metadata_bytes_reconstructed:true};
  }
  const objects=[
    object(m.components[3],i.runtime.swab_object_base64,i.runtime.swab_abi,[{name:"__swab32",offset:1358,bytes:53},{name:"__swab64",offset:1411,bytes:49}]),
    object(m.components[4],i.runtime.pow_object_base64,i.runtime.pow_abi,[{name:"int_pow",offset:927,bytes:61}])
  ];
  const req=J(i.request),oldReq=J(i.parent_request),rr=J(i.request_relation);
  ident(identity(i.request),rr.candidate,"request candidate");ident(identity(i.parent_request),rr.parent,"request parent");
  function fieldTransform(start,reverse){const o=J(start);for(const c of rr.changes){const p=reverse?c.before_present:c.after_present;if(p)o[c.key]=reverse?c.before:c.after;else delete o[c.key];}return json(Object.fromEntries((reverse?rr.parent_key_order:rr.candidate_key_order).map(k=>[k,o[k]])));}
  need(fieldTransform(i.request,true)===i.parent_request&&fieldTransform(i.parent_request,false)===i.request,"whole field request forward/inverse");
  same(req.per_child_limits,oldReq.per_child_limits,"unchanged direct child limits");same(req.general_product_bounds,oldReq.general_product_bounds,"unchanged product10/20 caps");
  same(req.requested,["swab","int-pow"],"only new requested pair");same(req.resolved,req.requested,"only new resolved pair");
  for(const [k,s] of [["builder",i.builder],["main_manifest",i.runtime.core_manifest],["supplemental_manifest",i.manifest],["make_module",i.runtime.make_module],["fixture",i.fixture],["source_inputs",i.source_inputs]])ident(identity(s),req[k],"request binding "+k);
  need(req.requests.length===2&&req.host_observation.observed===false&&!Object.hasOwn(req,"compiler_current_identity"),"two planned commands, no false current host observation");
  req.requests.forEach(r=>{need(r.argv.join(" ")===r.cmd&&r.argv.every(a=>/^[A-Za-z0-9_./,=:+-]+$/.test(a)),"exact safe argv");same(r.tool_arguments,{cmd:r.cmd,workdir:r.cwd,shell:"/usr/bin/bash",login:false,yield_time_ms:1000,max_output_tokens:10000},"exact tool arguments");});
  const [a,b]=req.requests;
  need(a.planned_cases===12&&a.expected_acceptances===8&&a.expected_rejections===4&&a.planned_Popen_attempts===0&&a.planned_HIA_compiler_calls===0,"fixture planned limits");
  need(b.argv.includes("HIA_LIBRARY_COMPONENTS=swab,int-pow")&&b.argv.includes("HIA_LIBRARY_MANIFEST="+req.task_root+"/repo/compatibility/hia-scalar-library-components.json")&&b.planned_HIA_compiler_calls===4,"explicit pair-only ordinary Make");
  need(req.selected_request_bounds.HIA_compiler_calls===4&&req.selected_generic_calls===0&&req.selected_previous_scalar_calls===0&&!req.all_primary_ten_execution_requested&&!req.supplemental_all_execution_requested,"no unrequested ordinary component invocation");
  for(const k of ["actual_candidate_Python_calls","actual_HIA_compiler_calls","actual_GCC_calls","actual_linker_calls","actual_native_entries","actual_guest_entries","ref_updates"])need(req[k]===0,"source phase zero "+k);
  const positives=Array.from(i.fixture.matchAll(/^\s+positive\("([^"]+)"/gm),m=>m[1]),negatives=Array.from(i.fixture.matchAll(/^\s+negative\("([^"]+)"/gm),m=>m[1]);
  need(positives.length===8&&negatives.length===4&&new Set([...positives,...negatives]).size===12,"static complete fixture cases");
  need(i.fixture.indexOf("subprocess.Popen = forbidden_popen")<i.fixture.indexOf("spec.loader.exec_module(module)")&&i.fixture.includes('check(report["Popen_attempts"] == 0'),"Popen denied before candidate import and checked");
  const totals={object_bytes:objects.reduce((n,r)=>n+r.object.bytes,0),text_bytes:objects.reduce((n,r)=>n+r.text.bytes,0),metadata_bytes:objects.reduce((n,r)=>n+r.metadata.bytes,0),exports:objects.reduce((n,r)=>n+r.exports.length,0)};
  same(totals,{object_bytes:4968,text_bytes:2448,metadata_bytes:1024,exports:3},"new selected totals");
  return {schema:"hia-scalar-five-source-saved-data-check-v1",status:"PASS_SOURCE_RELATIONS_AND_COMPLETE_SAVED_BYTES",
    manifest:identity(i.manifest),fixture:identity(i.fixture),request:identity(i.request),builder:identity(i.builder),
    relation_checks:{builder_contexts:2,fixture_contexts:10,whole_forward_inverse:true,manifest_original_three_rows_unchanged:true,request_changed_fields:rr.changes.length},
    runtime_input_files:input.files.length,runtime_input_bytes:input.total_bytes,objects,totals,
    fixture_static_cases:{accepted:positives,rejected:negatives,observed_fixture_runs:0},
    scope:"Pure V8 saved-data checks only. The candidate builder/fixture is not imported, parsed by Python or executed. Complete existing object bytes are read as data, never mapped or executed. Current physical admission remains separate.",
    actual_HIA_compiler_calls:0,actual_GCC_calls:0,actual_native_entries:0,actual_guest_entries:0,refs_moved:0};
}
