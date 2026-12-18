function auditSupplementalScalarSavedData(i, identity, binaryIdentity) {
  "use strict";
  const need=(v,m)=>{if(!v)throw Error(m);};
  const json=s=>JSON.parse(s);
  const stable=x=>JSON.stringify(x&&typeof x==="object"?(Array.isArray(x)?x.map(y=>JSON.parse(stable(y))):Object.fromEntries(Object.keys(x).sort().map(k=>[k,JSON.parse(stable(x[k]))]))):x);
  const equal=(a,b,m)=>need(stable(a)===stable(b),m);
  const textJSON=x=>JSON.stringify(x,null,2)+"\n";
  const ident=(a,b,m)=>{for(const k of ["bytes","sha256","git_blob"])if(k in b)need(a[k]===b[k],m+":"+k);};
  const manifest=json(i.manifest), parent=json(i.parent_manifest), mr=json(i.manifest_relation);
  ident(identity(i.parent_manifest),mr.base,"manifest parent");ident(identity(i.manifest),mr.result,"manifest result");
  need(manifest.components.length===3&&parent.components.length===1,"manifest component counts");
  equal(manifest.components.map(x=>x.id),["generic-qualified","bit-scan","reciprocal"],"exact component order");
  equal(manifest.components[0],parent.components[0],"old complete generic row");
  const inverse=json(i.manifest); inverse.components.splice(1,2);inverse.scope=mr.scope_before;
  need(textJSON(inverse)===i.parent_manifest,"whole manifest inverse");
  const forward=json(i.parent_manifest);forward.components.push(...mr.appended_components);forward.scope=mr.scope_after;
  need(textJSON(forward)===i.manifest,"whole manifest forward");
  const fr=json(i.fixture_relation);ident(identity(i.parent_fixture),fr.base,"fixture parent");ident(identity(i.fixture),fr.result,"fixture result");
  need(fr.contexts.length===12,"fixture context count");
  function replaceOnce(text,before,after,label){
    const at=text.indexOf(before);need(before.length>0&&at>=0&&text.indexOf(before,at+1)<0,label+" unique context");
    return text.slice(0,at)+after+text.slice(at+before.length);
  }
  let ff=i.parent_fixture;for(let n=0;n<fr.contexts.length;n++)ff=replaceOnce(ff,fr.contexts[n].before,fr.contexts[n].after,"fixture forward"+n);
  need(ff===i.fixture,"whole fixture forward");
  let fb=i.fixture;for(let n=fr.contexts.length-1;n>=0;n--)fb=replaceOnce(fb,fr.contexts[n].after,fr.contexts[n].before,"fixture reverse"+n);
  need(fb===i.parent_fixture,"whole fixture reverse");
  const request=json(i.request), rr=json(i.request_relation), oldRequest=json(i.parent_request);
  ident(identity(i.parent_request),rr.base,"request parent");ident(identity(i.request),rr.result,"request result");
  const rb=json(i.request);
  for(const c of rr.changes){
    need(Object.hasOwn(rb,c.key)===c.after_present,"request after presence "+c.key);
    if(c.after_present)equal(rb[c.key],c.after,"request after value "+c.key);
    if(c.before_present)rb[c.key]=c.before;else delete rb[c.key];
  }
  equal(Object.keys(rb).sort(),rr.base_key_order.slice().sort(),"request inverse key set");
  need(textJSON(Object.fromEntries(rr.base_key_order.map(k=>[k,rb[k]])))===i.parent_request,"whole request inverse");
  const rf=json(i.parent_request);
  for(const c of rr.changes){
    need(Object.hasOwn(rf,c.key)===c.before_present,"request before presence "+c.key);
    if(c.before_present)equal(rf[c.key],c.before,"request before value "+c.key);
    if(c.after_present)rf[c.key]=c.after;else delete rf[c.key];
  }
  need(textJSON(Object.fromEntries(Object.keys(request).map(k=>[k,rf[k]])))===i.request,"whole request forward");
  equal(request.per_child_limits,oldRequest.per_child_limits,"child limits retained");
  equal(request.general_product_bounds,oldRequest.general_product_bounds,"general caps retained");
  for(const [key,content] of [["builder",i.builder],["main_manifest",i.primary],["supplemental_manifest",i.manifest],["make_module",i.make_module],["fixture",i.fixture]])ident(identity(content),request[key],"request binding "+key);
  const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const encode=bytes=>{let s="";for(let p=0;p<bytes.length;p+=3){const a=bytes[p],b=bytes[p+1]||0,c=bytes[p+2]||0;s+=alphabet[a>>2]+alphabet[((a&3)<<4)|(b>>4)]+(p+1<bytes.length?alphabet[((b&15)<<2)|(c>>6)]:"=")+(p+2<bytes.length?alphabet[c&63]:"=");}return s+"\n";};
  function decode(raw){
    need(raw.endsWith("\n")&&!raw.endsWith("\n\n"),"base64 LF framing");const s=raw.slice(0,-1);
    need(s.length%4===0&&/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s),"base64 alphabet and padding");
    const out=[];for(let p=0;p<s.length;p+=4){const a=alphabet.indexOf(s[p]),b=alphabet.indexOf(s[p+1]),c=s[p+2]==="="?0:alphabet.indexOf(s[p+2]),d=s[p+3]==="="?0:alphabet.indexOf(s[p+3]);out.push((a<<2)|(b>>4));if(s[p+2]!=="=")out.push(((b&15)<<4)|(c>>2));if(s[p+3]!=="=")out.push(((c&3)<<6)|d);}
    need(encode(out)===raw,"whole canonical base64 round trip");return Uint8Array.from(out);
  }
  function metadata(exports){
    const a=Array.from("HIALVW01",c=>c.charCodeAt(0));
    function q(n){n=BigInt(n);for(let j=0;j<8;j++){a.push(Number(n&255n));n>>=8n;}}
    q(1);q(exports.length);q(320);
    exports.forEach((e,index)=>{
      q(2);q(e.name.length);q(e.parameters.length);q(e.result);q(e.effects);
      for(let j=0;j<16;j++)q(e.parameters[j]||0);
      for(let j=0;j<128;j++)a.push(j<e.name.length?e.name.charCodeAt(j):0);
      q(index+2);q(e.call_sites);q(1);
    });return Uint8Array.from(a);
  }
  function readObject(row, materials) {
    const a=decode(materials.b64),d=new DataView(a.buffer),u16=o=>d.getUint16(o,true),u32=o=>d.getUint32(o,true);
    const q=o=>{const x=d.getBigUint64(o,true);need(x<=BigInt(Number.MAX_SAFE_INTEGER),"safe ELF field");return Number(x);};
    const cstring=(start,end)=>{let out="";for(let p=start;p<end;p++){if(a[p]===0)return out;out+=String.fromCharCode(a[p]);}throw Error("unterminated ELF string");};
    const object=binaryIdentity(a),canon=json(materials.canonical),abi=json(materials.abi),ready=json(materials.ready),linked=json(materials.linked);
    ident(object,row.expected_object,row.id+" complete object");ident(object,canon.original_object,row.id+" canonical object");ident(object,ready.object,row.id+" native READY object");ident(object,linked.object,row.id+" linked object");
    ident(identity(materials.source),row.source,row.id+" source");need(identity(materials.source).git_blob===row.evidence.source_git_blob,"source Git pin");
    const sourceLines=materials.source.split("\n");need(row.exports.every(e=>sourceLines[1].includes(e.name)),"source export header");
    const expectedNames=row.exports.map(e=>e.name);equal(abi.exports.map(e=>e.name),expectedNames,"ABI export order");equal(canon.exports,expectedNames,"canonical export order");equal(linked.exports,expectedNames,"linked export order");
    abi.exports.forEach((e,index)=>{equal(e.params,row.exports[index].parameters,"ABI params");need(e.result===row.exports[index].result&&e.effects===8&&e.symbol_index===index+2&&e.contract===1,"ABI result/effects/symbol/contract");});
    need(a[0]===127&&String.fromCharCode(...a.slice(1,4))==="ELF"&&a[4]===2&&a[5]===1&&a[6]===1,"ELF64 LE identification");
    need(Array.from(a.slice(7,16)).every(v=>v===0),"ELF identity padding");
    need(u16(16)===1&&u16(18)===62&&u32(20)===1&&q(24)===0&&q(32)===0&&u32(48)===0&&u16(52)===64&&u16(54)===0&&u16(56)===0&&u16(58)===64&&u16(60)===8&&u16(62)===4,"complete ELF header");
    const shoff=q(40);need(shoff+512===a.length&&shoff%8===0,"section table complete file extent");
    const sections=[];for(let n=0;n<8;n++){const o=shoff+n*64;sections.push({index:n,name:u32(o),type:u32(o+4),flags:q(o+8),address:q(o+16),offset:q(o+24),bytes:q(o+32),link:u32(o+40),info:u32(o+44),align:q(o+48),entsize:q(o+56)});}
    need(Array.from(a.slice(shoff,shoff+64)).every(x=>x===0),"null section all zero");
    const expectedSectionNames=["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.abi"];
    for(const s of sections){need(s.address===0&&s.offset+s.bytes<=shoff,"section extent");need(cstring(sections[4].offset+s.name,sections[4].offset+sections[4].bytes)===expectedSectionNames[s.index],"section name "+s.index);}
    const s=sections;
    need(s[1].type===1&&s[1].flags===6&&s[1].offset===64&&s[1].align===16,"text section");
    need(s[2].type===2&&s[2].flags===0&&s[2].link===3&&s[2].info===2&&s[2].align===8&&s[2].entsize===24&&s[2].bytes===24*(2+row.exports.length),"symbol table");
    need(s[3].type===3&&s[4].type===3&&s[3].flags===0&&s[4].flags===0&&s[3].align===1&&s[4].align===1,"string tables");
    need(s[5].type===1&&s[5].flags===0&&s[5].bytes===0&&s[5].align===1,"nonexec stack");
    need(s[6].type===4&&s[6].flags===0&&s[6].bytes===0&&s[6].link===2&&s[6].info===1&&s[6].align===8&&s[6].entsize===24,"zero relocations/imports");
    need(s[7].type===1&&s[7].flags===0&&s[7].align===8&&s[7].bytes===32+320*row.exports.length,"metadata section");
    const text=a.slice(s[1].offset,s[1].offset+s[1].bytes),meta=a.slice(s[7].offset,s[7].offset+s[7].bytes),expectedMeta=metadata(row.exports);
    need(meta.length===expectedMeta.length&&meta.every((b,n)=>b===expectedMeta[n]),"every independently reconstructed metadata byte");
    const textId=binaryIdentity(text),metaId=binaryIdentity(meta);
    for(const [actual,expected,label] of [[textId,row.expected_text,"manifest text"],[textId,canon.canonical.text,"canonical text"],[textId,linked.whole_HIA_text,"linked text"],[metaId,row.expected_metadata,"manifest metadata"],[metaId,canon.canonical.metadata,"canonical metadata"],[metaId,linked.complete_metadata,"linked metadata"],[metaId,abi.metadata.expected_raw,"ABI metadata"]])ident(actual,expected,row.id+" "+label);
    need(Array.from(a.slice(s[2].offset,s[2].offset+24)).every(x=>x===0),"null symbol all bytes");
    const local=s[2].offset+24;need(u32(local)===0&&a[local+4]===3&&a[local+5]===0&&u16(local+6)===1&&q(local+8)===0&&q(local+16)===0,"local text symbol");
    const spans=[];for(let n=0;n<row.exports.length;n++){const o=s[2].offset+(n+2)*24;const name=cstring(s[3].offset+u32(o),s[3].offset+s[3].bytes);need(name===row.exports[n].name&&a[o+4]===18&&a[o+5]===0&&u16(o+6)===1,"export symbol name/type/section");const span={name,offset:q(o+8),bytes:q(o+16)};equal(span,canon.canonical.export_spans[n],"original full export span");need(span.offset+span.bytes<=text.length,"export text extent");spans.push(span);}
    need(!row.imports||row.imports.length===0,"no explicit import edges");need(!row.expected_relocations||row.expected_relocations.length===0,"no expected relocations");
    need(linked.external_relocations===0,"original linked relocation count");
    const proofBindings={canonical_record_git_blob:identity(materials.canonical).git_blob,native_ready_git_blob:identity(materials.ready).git_blob,complete_linked_bytes_git_blob:identity(materials.linked).git_blob,native_report_git_blob:identity(materials.native_report).git_blob};
    for(const [key,value] of Object.entries(proofBindings))need(row.evidence[key]===value,"original evidence pin "+key);
    return {id:row.id,source:identity(materials.source),object,text:textId,metadata:metaId,exports:spans,imports:0,relocations:0,independent_metadata_all_bytes_equal:true,prior_native_READY:identity(materials.ready),prior_native_returns:row.evidence.observed_native_returns};
  }
  const componentResults=manifest.components.slice(1).map((row,n)=>readObject(row,i.components[n]));
  const positive=Array.from(i.fixture.matchAll(/^\s+positive\("([^"]+)"/gm),m=>m[1]),negative=Array.from(i.fixture.matchAll(/^\s+negative\("([^"]+)"/gm),m=>m[1]);
  need(positive.length===8&&negative.length===4&&new Set([...positive,...negative]).size===12,"fixture twelve static cases");
  need(i.fixture.includes("subprocess.Popen = forbidden_popen")&&i.fixture.includes('report["Popen_attempts"] == 0'),"fixture subprocess blocker and count gate");
  need(i.fixture.indexOf("subprocess.Popen = forbidden_popen")<i.fixture.indexOf("spec.loader.exec_module(module)"),"fixture blocks subprocess before module import");
  equal(request.requested,["bit-scan","reciprocal"],"exact requested pair");equal(request.resolved,request.requested,"resolved exact pair");
  need(manifest.components.every(x=>!x.imports||x.imports.length===0),"entire supplemental graph has zero imports");
  need(request.requests.length===2,"two exact requests");
  for(const r of request.requests){need(r.argv.join(" ")===r.cmd&&r.argv.every(a=>/^[A-Za-z0-9_./,=:+-]+$/.test(a)),"exact shell-safe command serialization");need(r.shell==="/usr/bin/bash"&&r.login===false&&r.yield_time_ms===1000&&r.max_output_tokens===10000,"fixed tool request fields");}
  const a=request.requests[0],b=request.requests[1],root=request.task_root;
  need(a.planned_cases===12&&a.expected_acceptances===8&&a.expected_rejections===4&&a.planned_Popen_attempts===0&&a.planned_HIA_compiler_calls===0,"fixture request limits");
  equal(b.argv.slice(0,4),["/usr/bin/make","-f","tools/hia_libraries.mk","hia-libraries"],"explicit standalone Make target");
  need(b.argv.includes("HIA_LIBRARY_COMPONENTS=bit-scan,reciprocal")&&b.argv.includes("HIA_LIBRARY_MANIFEST="+root+"/repo/compatibility/hia-scalar-library-components.json"),"explicit two-entry non-primary request");
  need(b.cwd===root+"/repo"&&a.cwd===root&&b.planned_HIA_compiler_calls===4&&request.selected_request_bounds.HIA_compiler_calls===4,"fixed request scope and count");
  need(request.selected_generic_calls===0&&request.all_primary_ten_execution_requested===false&&request.supplemental_all_execution_requested===false,"no generic/all-primary/all-supplemental request");
  for(const key of ["actual_HIA_compiler_calls","actual_GCC_calls","actual_linker_calls","actual_native_entries","actual_guest_entries","ref_updates"])need(request[key]===0,"source request zero actual "+key);
  return {schema:"hia-scalar-three-independent-saved-source-review-v1",status:"PASS_SAVED_DATA_BINDING_AND_STATIC_REQUEST_REVIEW",
    relations:{whole_manifest_forward_inverse:true,original_generic_row_unchanged:true,fixture_contexts:12,whole_fixture_forward_inverse:true,request_changed_fields:rr.changes.length,whole_request_forward_inverse:true},
    manifest:identity(i.manifest),fixture:identity(i.fixture),request:identity(i.request),unchanged_builder:identity(i.builder),unchanged_primary_manifest:identity(i.primary),unchanged_make_module:identity(i.make_module),
    components:componentResults,totals:{object_bytes:componentResults.reduce((n,x)=>n+x.object.bytes,0),text_bytes:componentResults.reduce((n,x)=>n+x.text.bytes,0),metadata_bytes:componentResults.reduce((n,x)=>n+x.metadata.bytes,0),exports:componentResults.reduce((n,x)=>n+x.exports.length,0),imports:0,relocations:0},
    fixture_static_cases:{accepted:positive,rejected:negative,planned_total:12,observed_fixture_entries:0},
    request_scope:{selected:request.requested,dependency_edges:0,maximum_HIA_compiler_calls:4,generic_calls:0,primary_calls:0,planned_fixture_Popen_calls:0,GCC_calls:0,native_calls:0,guest_calls:0},
    limits:"Static source and complete saved-byte review only. Candidate builder, candidate fixture, HIA compiler, GCC, native code and guest were not invoked. Current physical admission and original future command receipts remain ROOT responsibilities.",
    new_candidate_executions:0,refs_moved:0};
}
