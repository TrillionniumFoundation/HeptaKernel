"use strict";
return function reviewSourceRelations(files, identity, utf8) {
 function need(ok,m){if(!ok)throw Error(m);}
 function sameid(a,b){return ["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);}
 function item(path){need(files[path]&&typeof files[path].raw==="string","required file "+path);return files[path];}
 function j(path){return JSON.parse(item(path).raw);}
 const base="validation/linux-bitmap-weight-source-8180/";
 const relation=j(base+"source-relation.json");
 const primary=[];
 for(const f of relation.Linux.files){
   const x=item(f.saved_path);
   need(sameid(identity(utf8(x.raw)),f),"full Linux identity "+f.path);
   primary.push({original_path:f.path,saved_path:f.saved_path,...identity(utf8(x.raw))});
 }
 const origins={
   macro:"lib/bitmap.c",provider:"lib/bitmap.c",wrapper:"include/linux/bitmap.h",
   hw:"include/linux/bitops.h",mask:"include/linux/bitmap.h",small:"include/asm-generic/bitsperlong.h"};
 const fragments=[];
 for(const [name,path] of Object.entries(origins)){
  const f=relation.complete_C_fragments[name],whole=item("tests/linux_bitmap_weight_native/reference/linux/"+path).raw;
  need(f&&sameid(identity(utf8(f.raw)),f),"fragment identity "+name);
  need(whole.split(f.raw).length===2,"exact complete original fragment "+name);
  fragments.push({name,original_path:path,...identity(utf8(f.raw))});
 }
 const preamble="/* Exact selected definitions from the fixed Linux sources; names are remapped only by the including harness. */\n";
 const selected=preamble+["mask","small","hw","macro","provider","wrapper"].map(k=>relation.complete_C_fragments[k].raw).join("");
 need(selected===relation.C_selected_header.complete_source,"complete assembled relation header");
 need(selected===item(relation.C_selected_header.path).raw,"complete selected reference header");
 need(sameid(identity(utf8(selected)),relation.C_selected_header),"selected identity");
 const inverse=relation.reader_one_identifier_inverse;
 need(item(base+"inputs/linux-find-bit-provider.hepta.in").raw.split(inverse.before).length===2,"whole old reader");
 need(inverse.before.replace(inverse.change.before,inverse.change.after)===inverse.after,"reader one identifier forward");
 need(inverse.after.replace(inverse.change.after,inverse.change.before)===inverse.before,"reader whole inverse");
 const sourceChecks=[];
 for(const [role,source] of Object.entries(relation.sources)){
  const raw=item(source.path).raw;
  need(source.complete_source===raw&&sameid(identity(utf8(raw)),source),"source complete text "+role);
  const counts={functions:(raw.match(/^fn /gm)||[]).length,blocks:(raw.match(/^block /gm)||[]).length,
   typed_instructions:(raw.match(/^  [A-Za-z_][A-Za-z_0-9]*:[A-Za-z_0-9]+ = /gm)||[]).length,
   calls:(raw.match(/ = call\(/g)||[]).length,
   buffer_load_instructions:(raw.match(/ = buffer\.load\(/g)||[]).length,
   buffer_stores:(raw.match(/buffer\.store\(/g)||[]).length,imports:(raw.match(/^import /gm)||[]).length};
  const abi=j("compatibility/linux-bitmap-weight-"+role+"-abi.json");
  need(JSON.stringify(counts)===JSON.stringify(abi.source_counts),"source counts "+role);
  need(sameid(source,abi.source)&&source.path===abi.source.path,"ABI source "+role);
  need(abi.memory_contract.maximum_required_bytes===536870912&&abi.memory_contract.maximum_read_byte_offset===536870911,"u32 domain extent");
  need(abi.C_ABI.raw_Linux_C_ABI===false&&abi.C_ABI.machine_arguments.length===3,"three-word view ABI");
  need(!abi.qualification.original_HIA_compiler_executed&&!abi.qualification.typed_link_executed&&!abi.qualification.native_executed,"source-only ABI");
  sourceChecks.push({role,source:{path:source.path,...identity(utf8(raw))},counts});
 }
 need(item(relation.sources.provider.path).raw.split(inverse.after).length===2,"whole new reader");
 function metadata(records){
  const a=new Uint8Array(32+320*records.length);
  a.set(utf8("HIALVW01"));
  function put(at,value){let n=BigInt(value);for(let i=0;i<8;i++){a[at+i]=Number(n&255n);n>>=8n;}need(n===0n,"u64 metadata");}
  put(8,1);put(16,records.length);put(24,320);
  for(let i=0;i<records.length;i++){
    const r=records[i],p=32+320*i;
    put(p,r.kind);put(p+8,r.name.length);put(p+16,2);put(p+24,3);put(p+32,10);
    put(p+40,6);put(p+48,3);a.set(utf8(r.name),p+168);
    put(p+296,r.symbol);put(p+304,r.calls);put(p+312,1);
  }return a;
 }
 const definitions={
  provider:[{kind:2,name:"__bitmap_weight",symbol:2,calls:0}],
  public:[{kind:2,name:"bitmap_weight",symbol:2,calls:0},{kind:1,name:"__bitmap_weight",symbol:3,calls:1}]};
 const metadataChecks=[];
 for(const [role,records] of Object.entries(definitions)){
  const expected=metadata(records),hex=item(base+role+"-metadata.hex").raw;
  const encoded=Array.from(expected,x=>x.toString(16).padStart(2,"0")).join("")+"\n";
  need(hex===encoded,"complete metadata including zero padding "+role);
  const abi=j("compatibility/linux-bitmap-weight-"+role+"-abi.json");
  need(sameid(identity(expected),abi.metadata.expected_raw),"metadata raw triple "+role);
  metadataChecks.push({role,records,expected:identity(expected),entire_padding_checked:true});
 }
 const masks=[];
 const all=(1n<<64n)-1n,u32mod=1n<<32n;
 for(let r=1n;r<=63n;r++){
  const hia=(1n<<r)-1n,linux=all>>((u32mod-r)&63n);
  need(hia===linux,"all legal tail masks");
  masks.push({tail_bits:Number(r),mask_hex:hia.toString(16).padStart(16,"0")});
 }
 const maximum=(1n<<32n)-1n,q=maximum/64n,r=maximum%64n,extent=8n*(q+1n);
 need(q===67108863n&&r===63n&&extent===536870912n&&8n*q+7n===536870911n,"full-domain maximum");
 return {schema:"heptakernel.bitmap-weight-source-relation-independent-observations.v1",
 status:"SOURCE_RELATION_AND_EXPECTED_METADATA_PASS",Linux:primary,fragments,
 selected_header:identity(utf8(selected)),whole_reader_inverse:true,reader_body_bytes:identity(utf8(inverse.after)).bytes,
 sources:sourceChecks,metadata:metadataChecks,all_63_tail_masks:masks,
 maximum_u32_bits:Number(maximum),maximum_full_words:Number(q),maximum_word_extent:Number(extent),
 maximum_read_byte:Number(8n*q+7n),candidate_functions_called:0,compiled_objects_checked:false};
};