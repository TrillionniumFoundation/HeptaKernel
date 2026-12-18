function reviewEtherSource(files, identityData, utf8Data) {
  function need(ok,message){if(!ok)throw Error(message);}
  function get(suffix){const hits=files.filter(x=>x.path.endsWith(suffix));need(hits.length===1,"unique file "+suffix);return hits[0].content;}
  const id=text=>identityData(utf8Data(text));
  const ref=get("/linux_ether_crc_reference.h"),c=get("/linux_ether_crc_native.c");
  const gen=get("/gen_crc32table.c"),main=get("/crc32-main.c");
  const bits=get("/include/linux/bitrev.h"),crc=get("/include/linux/crc32.h");
  const sourceRelation=JSON.parse(get("/source-relation.json"));
  const parts=[
    ["crc32init_le_generic",gen.slice(gen.indexOf("static void crc32init_le_generic("),gen.indexOf("static void crc32init_le(void)"))],
    ["crc32init_le",gen.slice(gen.indexOf("static void crc32init_le(void)"),gen.indexOf("static void crc32cinit_le(void)"))],
    ["crc32_le_base",main.slice(main.indexOf("static inline u32 __maybe_unused\ncrc32_le_base("),main.indexOf("static inline u32 __maybe_unused\ncrc32_be_base("))],
    ["__constant_bitrev32",bits.slice(bits.indexOf("#define __constant_bitrev32(x)"),bits.indexOf("#define __constant_bitrev16(x)"))]
  ].map(([name,body])=>({name,text:body.trimEnd()+"\n"}));
  const publicMacros=crc.split("\n").filter(x=>/^#define ether_crc(?:_le)?\(/.test(x)).join("\n")+"\n";
  need(ref.includes(publicMacros),"complete public macros");
  for(const p of parts)need(ref.includes(p.text),"complete original piece "+p.name);
  const identities=parts.map(p=>({name:p.name,...id(p.text)}));
  need(JSON.stringify(identities.slice(0,3).map(({name,...i})=>i))===JSON.stringify(sourceRelation.selected_complete_CRC_bodies),"CRC source relation");
  need(JSON.stringify(id(parts[3].text))===JSON.stringify(sourceRelation.complete_unsigned_bitrev_macro),"bit macro relation");
  need(JSON.stringify(id(publicMacros))===JSON.stringify(sourceRelation.complete_public_macros),"public macro relation");
  const hia=get("/linux_ether_crc.hepta.in");
  const imports=[...hia.matchAll(/^import (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\)$/gm)].map(m=>({name:m[1],parameters:m[2].split(","),result:m[3],effects:m[4].split(","),call_sites:[...hia.matchAll(new RegExp('"function":"'+m[1]+'"',"g"))].length}));
  const exports=[...hia.matchAll(/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)$/gm)].map(m=>({name:m[1],parameters:m[2].split(",").map(x=>x.split(":")[1]),result:m[3],effects:m[4].split(",")}));
  need(imports.length===2&&exports.length===2&&imports[0].call_sites===2&&imports[1].call_sites===1,"source interface");
  for(const i of imports){
    const provider=get(i.name==="native_linux_crc32_le"?"/providers/linux_crc32.hepta.in":"/providers/linux_bitrev.hepta.in");
    const sig=[...provider.matchAll(/^fn (\w+)\(([^)]*)\) -> \((\w+)\) effects\(([^)]*)\) entry\((\w+)\)$/gm)].find(m=>m[1]===i.name);
    need(sig&&JSON.stringify(sig[2].split(",").map(x=>x.split(":")[1]))===JSON.stringify(i.parameters)&&sig[3]===i.result&&sig[4]===i.effects.join(","),"provider signature");
  }
  const typedOps=(hia.match(/^  \w+:\w+ = /gm)||[]).length;
  need(typedOps===5&&(hia.match(/^block /gm)||[]).length===2&&!hia.includes("buffer.load(")&&!hia.includes("buffer.store("),"source shape");
  const bitSource=get("/providers/linux_bitrev.hepta.in");
  const bit32=bitSource.slice(bitSource.indexOf("fn native_linux_bitrev32("));
  const stages=[...bit32.matchAll(/  shift\d+:u32 = const\(\) \{"value":(\d+)\}\n  mask\d+:u32 = const\(\) \{"value":(\d+)\}/g)].map(m=>({shift:Number(m[1]),mask:BigInt(m[2])}));
  need(JSON.stringify(stages.map(s=>s.shift))==="[1,2,4,8,16]","actual HIA stage order");
  const MASK=(1n<<32n)-1n;
  for(const s of stages)need((s.mask<<BigInt(s.shift))<=MASK&&((s.mask<<BigInt(s.shift))&s.mask)===0n,"bounded disjoint stage");
  for(let bit=-1;bit<32;bit++){
    let x=bit<0?0n:1n<<BigInt(bit);
    for(const s of stages)x=((x>>BigInt(s.shift))&s.mask)|((x&s.mask)<<BigInt(s.shift));
    need(x===(bit<0?0n:1n<<BigInt(31-bit)),"actual HIA position permutation");
  }
  const arithmeticMethod=get("/review_arithmetic.js");
  const arithmetic=Function(arithmeticMethod+"\nreturn reviewEtherCRCSourceArithmetic;")()();
  need(JSON.stringify(arithmetic)===JSON.stringify(JSON.parse(get("/arithmetic-review.json"))),"complete published source-data replay");
  need(c.includes("for (size_t i = 0; i <= 64; ++i) lengths[i] = i;")&&c.includes("pattern < 4")&&c.includes("word < 65536")&&c.includes("octet < 256"),"fixture generation bounds");
  const larger=/const size_t larger\[\] = \{([^}]+)\};/.exec(c);
  need(larger,"large fixture lengths");
  const lengths=Array.from({length:65},(_,i)=>i).concat(larger[1].split(",").map(Number));
  const cohorts={length_pattern:lengths.length*4,single_byte:256,two_byte:65536,mac:6,known:1};
  const vectors=Object.values(cohorts).reduce((a,b)=>a+b,0);
  const inputPerPlacement=4*lengths.reduce((a,b)=>a+b,0)+256+65536*2+6*6+9;
  const counts={vector_cases:vectors,ordinary_calls:vectors*6,ffi_zero_calls:4,attempts:vectors*6+4,linux_reference_calls:vectors*2,polynomial_calls:vectors,input_bytes:inputPerPlacement*6,whole_buffer_factor:vectors*6};
  need(JSON.stringify(counts)===JSON.stringify(arithmetic.planned_fixture),"independent fixture totals");
  const guards=c.slice(c.indexOf("    if (vector_cases !="),c.indexOf('        fail("fixture accounting"'));
  const literals=Object.fromEntries([...guards.matchAll(/([a-z_]+) != (\d+)/g)].map(m=>[m[1],Number(m[2])]));
  const expectedGuards={vector_cases:counts.vector_cases,ordinary_calls:counts.ordinary_calls,ffi_zero_calls:4,attempts:counts.attempts,reference_calls:counts.linux_reference_calls,polynomial_calls:counts.polynomial_calls,input_bytes:counts.input_bytes};
  need(JSON.stringify(literals)===JSON.stringify(expectedGuards)&&guards.includes("whole_buffer_bytes_compared != UINT64_C(396570) * capacity"),"all fixture accounting guards");
  return {schema:"heptakernel.ether-crc-independent-source-data-review.v1",status:"SOURCE_DATA_CHECKS_PASS",reference_verbatim:identities,public_macros:id(publicMacros),imports,exports,provider_source_signatures_match:true,source_counts:{functions:2,blocks:2,typed_operations:typedOps,external_calls:3,loads:0,stores:0},predicted_metadata:{records:4,bytes:1312,external_CALL_relocations:3},actual_HIA_bitrev32_stage_order:[1,2,4,8,16],actual_HIA_bitrev32_basis_checks:33,masked_shift_width_and_disjointness_checked:true,published_arithmetic_method:id(arithmeticMethod),published_arithmetic_complete_replay:arithmetic,fixture_cohorts:cohorts,fixture_lengths:lengths,independent_fixture_counts:counts,all_C_counter_guards_match:true,whole_backing_bytes_at_capacity8192:counts.whole_buffer_factor*8192,C_dialect:"gnu11",HIA_compiler_calls:0,GCC_builds:0,native_runs:0,guest_entries:0,scope:"Pure source-data, arithmetic and signature checks. No HIA source, original C or compiled machine code is entered."};
}
