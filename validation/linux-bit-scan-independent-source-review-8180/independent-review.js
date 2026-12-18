function independentBitScanSourceReview(readyRaw, files, identityData, utf8Data) {
  function need(v,m){if(!v)throw Error(m);}
  function same(a,b){return JSON.stringify(a)===JSON.stringify(b);}
  function fixed(r){return {bytes:r.bytes,sha256:r.sha256,git_blob:r.git_blob};}
  function text(p){need(typeof files[p]==="string","missing full text "+p);return files[p];}
  const ready=JSON.parse(readyRaw),prefix="validation/linux-bit-scan-source-8180/";
  need(identityData(utf8Data(readyRaw)).git_blob==="b48e0eaf965f44f01d9b3c21d4cfc075b11690b3","frozen READY");
  need(ready.publication_leaves.length===14&&ready.total_leaf_bytes===60932,"packet dimensions");
  const materials=ready.publication_leaves.map(r=>{
    const actual=identityData(utf8Data(text(r.path)));
    need(same(actual,fixed(r)),"complete identity "+r.path);
    return {path:r.path,...actual};
  });
  need(materials.reduce((s,r)=>s+r.bytes,0)===60932,"all packet bytes");
  const hia=text("src/linux_bit_scan.hepta.in"),fixture=text("tests/linux_bit_scan_native.c"),reference=text("tests/linux_bit_scan_reference.h");
  const abi=JSON.parse(text("compatibility/linux-bit-scan-abi.json")),relation=JSON.parse(text("compatibility/linux-bit-scan-source-relation.json"));
  need(relation.whole_reference_segments.map(r=>r.text).join("")===reference,"whole reference reconstruction");
  function whole(source,offset){
    const open=source.indexOf("{",offset);need(open>=offset,"function opening");
    let depth=0;
    for(let i=open;i<source.length;i++){
      if(source[i]==="{")depth++;
      if(source[i]==="}"&&--depth===0)return source.slice(offset,i+1);
    }
    throw Error("function end");
  }
  const originals=relation.original_functions.map(r=>{
    const raw=text(prefix+"reference/linux/"+r.original.path);
    need(same(identityData(utf8Data(raw)),fixed(r.original)),"whole upstream file");
    need(whole(raw,r.original_utf8_offset)===r.complete_function,"whole upstream body");
    need(whole(reference,r.reference_utf8_offset)===r.complete_function,"whole reference body");
    need(same(identityData(utf8Data(r.complete_function)),r.identity)&&r.unchanged,"body identity");
    return {name:r.name,original:fixed(r.original),body:r.identity,original_offset:r.original_utf8_offset,reference_offset:r.reference_utf8_offset};
  });
  need(originals.length===4,"four upstream functions");
  for(const clause of [
    '_Static_assert(CHAR_BIT == 8, "eight-bit bytes");',
    '_Static_assert(sizeof(int) == sizeof(uint32_t) && sizeof(int) * CHAR_BIT == 32, "int32 width");',
    '_Static_assert(INT_MAX == 2147483647 && INT_MIN == (-2147483647 - 1), "two\'s complement int32");',
    '_Static_assert((-2 >> 1) == -1, "arithmetic signed right shift");',
    '_Static_assert(sizeof(unsigned int) * CHAR_BIT == 32 && UINT_MAX == UINT32_MAX, "unsigned int32");',
    '_Static_assert(sizeof(unsigned long) * CHAR_BIT == 64 && ULONG_MAX == UINT64_MAX, "LP64 long");',
    'memcpy(&original_word, &word, sizeof(original_word));',
    '#elif BITS_PER_LONG != 64',
    '#define __fls(word) generic___fls(word)',
    '\tif (x == 0)\n\t\treturn 0;\n\treturn __fls(x) + 1;'
  ])need(reference.includes(clause),"fixed host/zero adapter");
  const names=["native_linux_ffs","native_linux_fls","native_linux_fls64"];
  need(hia.startsWith("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports("+names.join(",")+")\n"),"source profile/order");
  const declarations=[...hia.matchAll(/^fn ([a-z0-9_]+)\(word:(u32|u64)\) -> \(u32\) effects\(trap\) entry\(start\)$/gm)];
  need(same(declarations.map(m=>[m[1],m[2]]),names.map((n,i)=>[n,i===2?"u64":"u32"])),"three whole signatures");
  need((hia.match(/^block /gm)||[]).length===12,"12 blocks");
  const ops=[...hia.matchAll(/^  [a-z0-9_]+:(?:u32|u64|bool) = ([a-z.]+)\(/gm)].map(x=>x[1]);
  need(ops.length===23&&ops.every(x=>["const","compare.eq","bit.and","int.shr.checked","int.add.wrap"].includes(x)),"23 pure operations");
  need(!hia.includes("end\n\nfn ")&&!/^imports\(/m.test(hia)&&!/\b(?:call|load|store)\(/.test(hia),"no imports/calls/memory/blank function separators");
  const metadata=new Uint8Array(992),view=new DataView(metadata.buffer);
  function q(p,v){view.setBigUint64(p,BigInt(v),true);}
  metadata.set(utf8Data("HIALVW01"),0);q(8,1);q(16,3);q(24,320);
  const exportRows=[];
  for(let i=0;i<3;i++){
    const p=32+320*i,name=names[i],param=i===2?1:3,r=abi.exports[i];
    q(p,2);q(p+8,name.length);q(p+16,1);q(p+24,3);q(p+32,8);q(p+40,param);
    metadata.set(utf8Data(name),p+168);q(p+296,2+i);q(p+304,0);q(p+312,1);
    need(r.name===name&&same(r.params,[param])&&r.result===3&&r.effects===8&&r.contract===1&&r.source_calls===0&&r.symbol_index===2+i,"export ABI");
    exportRows.push({name,parameters:[param],result:3,effects:8,symbol_index:2+i,calls:0,contract:1});
  }
  need(Array.from(metadata,v=>v.toString(16).padStart(2,"0")).join("")+"\n"===text(prefix+"expected-metadata.hex"),"entire metadata bytes");
  need(same(identityData(metadata),abi.metadata.expected_raw),"metadata identity");
  // The C text is admitted by whole identity above, and its input/fold order
  // was independently read. These fragments bind the arithmetic sequence below.
  const bindingFragments=[
    'for (uint32_t x = 0; x <= UINT32_C(65535); x++)',
    'one32(0, x);\n        one32(0, x << 16);\n        one32(0, (uint32_t)~x);',
    'one64(0, (uint64_t)x);\n        one64(0, (uint64_t)x << 16);\n        one64(0, (uint64_t)x << 32);\n        one64(0, (uint64_t)x << 48);',
    'one32(1, p); one32(1, p - UINT32_C(1)); one32(1, p + UINT32_C(1));',
    'one64(1, p); one64(1, p - UINT64_C(1)); one64(1, p + UINT64_C(1));',
    'for (unsigned int j = i; j < 32; j++)',
    'for (unsigned int j = i; j < 64; j++)',
    'for (unsigned int k = 0; k < 8192; k++)',
    'one32(3, (uint32_t)word);\n        one32(3, (uint32_t)(word >> 32));\n        one64(3, word);',
    'fold(UINT64_C(32)); fold(group); fold(word); fold(first); fold(last);',
    'fold(UINT64_C(64)); fold(group); fold(word); fold(last);',
    'fingerprint ^= word & UINT64_C(255);',
    'fingerprint *= UINT64_C(1099511628211);',
    'random_state ^= random_state << 13;',
    'random_state ^= random_state >> 7;',
    'random_state ^= random_state << 17;'
  ];
  for(const s of bindingFragments)need(fixture.includes(s),"fixture ordering binding");
  // Independent oracle: enumerate eight bit positions in each of 256 bytes.
  // Then use fixed-width base-256 decomposition, not the HIA shift loop,
  // the author's bit-length/low-bit identity, or C division-by-two algorithm.
  const firstByte=[],lastByte=[];
  for(let byte=0;byte<256;byte++){
    const positions=[];
    for(let p=1;p<=8;p++)if(Math.floor(byte/2**(p-1))%2===1)positions.push(p);
    firstByte[byte]=positions.length?Math.min(...positions):0;
    lastByte[byte]=positions.length?Math.max(...positions):0;
  }
  function oracle(input,width){
    const original=BigInt(input);need(original>=0n&&original<256n**BigInt(width),"word domain");
    let word=original,first=0,last=0,reconstructed=0n,scale=1n;
    for(let i=0;i<width;i++){
      const byte=Number(word%256n);word/=256n;
      reconstructed+=BigInt(byte)*scale;scale*=256n;
      if(byte){if(!first)first=8*i+firstByte[byte];last=8*i+lastByte[byte];}
    }
    need(word===0n&&reconstructed===original,"byte decomposition identity");
    return {first,last};
  }
  const M32=4294967295n,M64=18446744073709551615n;
  let fingerprint=14695981039346656037n,random=0x243f6a8885a308d3n;
  const g32=[0,0,0,0],g64=[0,0,0,0];
  let c32=0,c64=0,z32=0,z64=0;
  function fold(input){
    let word=BigInt(input);
    for(let i=0;i<8;i++){
      fingerprint=((fingerprint^(word%256n))*1099511628211n)&M64;word/=256n;
    }
    need(word===0n,"fold width");
  }
  function one32(g,x){const v=BigInt(x),a=oracle(v,4);[32,g,v,a.first,a.last].forEach(fold);g32[g]++;c32++;if(v===0n)z32++;}
  function one64(g,x){const v=BigInt(x),a=oracle(v,8);[64,g,v,a.last].forEach(fold);g64[g]++;c64++;if(v===0n)z64++;}
  for(let x=0n;x<65536n;x++){
    one32(0,x);one32(0,x*65536n);one32(0,M32-x);
    one64(0,x);one64(0,x*65536n);one64(0,x*4294967296n);one64(0,x*281474976710656n);
  }
  for(let i=0n;i<32n;i++){const p=2n**i;one32(1,p);one32(1,p-1n);one32(1,p+1n);}
  for(let i=0n;i<64n;i++){const p=2n**i;one64(1,p);one64(1,p-1n);one64(1,p+1n);}
  for(let i=0n;i<32n;i++)for(let j=i;j<32n;j++)one32(2,i===j?2n**i:2n**i+2n**j);
  for(let i=0n;i<64n;i++)for(let j=i;j<64n;j++)one64(2,i===j?2n**i:2n**i+2n**j);
  for(let i=0;i<8192;i++){
    random=(random^(random*8192n))&M64;random=random^(random/128n);random=(random^(random*131072n))&M64;
    one32(3,random%4294967296n);one32(3,random/4294967296n);one64(3,random);
  }
  const controls=[];
  const controlText=fixture.slice(fixture.indexOf('    } controls[] = {'),fixture.indexOf('    unsigned int rejected = 0;'));
  for(const m of controlText.matchAll(/\{ (FIRST32|LAST32|LAST64), UINT64_C\((0x[0-9a-f]+|0)\), ([0-9]+), ([0-9]+) \}/g)){
    const name=m[1],word=BigInt(m[2]),r=oracle(word,name==="LAST64"?8:4),actual=name==="FIRST32"?r.first:r.last,expected=Number(m[3]),wrong=Number(m[4]);
    need(actual===expected&&actual!==wrong,"wrong-result control");
    controls.push({operation:name,word:word.toString(16).padStart(16,"0"),expected,wrong,rejected:true});
  }
  need(controls.length===8,"8 numeric controls");
  need(same(g32,[65536*3,32*3,32*33/2,8192*2])&&same(g64,[65536*4,64*3,64*65/2,8192]),"all group equations");
  need(c32===213616&&c64===272608&&c32*2+c64===699840&&z32===3&&z64===5,"all input/result/zero counts");
  need(random===0xba114be8d6d145c5n&&fingerprint===0x37dbcd9a437710f5n,"complete ordered input fingerprint");
  const summary={schema:"heptakernel.linux-bit-scan-native.v1",status:"NATIVE_NUMERIC_PASS",u32_cases:c32,u64_cases:c64,hia_calls:c32*2+c64,linux_reference_calls:c32*2+c64,math_oracle_checks:c32*2+c64,arithmetic_negative_controls:8,u32_groups:g32,u64_groups:g64,fingerprint:fingerprint.toString(16).padStart(16,"0")};
  const stdout=JSON.stringify(summary)+"\n";
  need(stdout===text(prefix+"expected-native.stdout"),"complete expected stdout");
  const authorResult=JSON.parse(text(prefix+"arithmetic-data-result.json"));
  need(same(summary,authorResult.expected_native_summary)&&stdout===authorResult.expected_stdout,"independent expected comparison");
  return {schema:"heptakernel.linux-bit-scan-independent-source-data-review.v1",status:"INDEPENDENT_SOURCE_AND_EXPECTED_DATA_PASS",
    source_ready:identityData(utf8Data(readyRaw)),complete_packet:{leaves:14,bytes:60932,materials},
    complete_original_functions:originals,whole_reference_reconstruction:true,
    source_shape:{functions:3,blocks:12,typed_operations:23,imports:0,calls:0,memory_operations:0},
    metadata:{complete_identity:identityData(metadata),records:exportRows},
    expected_native_summary:summary,complete_expected_stdout:identityData(utf8Data(stdout)),input_cases:c32+c64,
    zero_u32_cases:z32,zero_u64_cases:z64,final_random_state:random.toString(16),numeric_negative_controls:controls,
    oracle:"Own 256-byte position table and fixed-width base-256 decomposition/reconstruction. Entire frozen C input order and FNV reproduced as data. Author JS, C and HIA bodies not invoked.",
    control_scope:"Eight deliberately wrong answers are arithmetically rejected, not executed mutant HIA. Their eight oracle evaluations are outside the 699840 expected-return count.",
    static_whole_domain:{zero_all_three:true,all_shifts_by_one:true,ffs_maximum_position:32,fls_maximum_count:32,fls64_maximum_count:64},
    compiler_calls:0,GCC_calls:0,HIA_execution:0,C_execution:0,native_entries:0,guest_entries:0,author_method_invocations:0,
    actual_object_qualification_by_this_review:null,actual_native_qualification_by_this_review:null,refs_moved:0};
}
