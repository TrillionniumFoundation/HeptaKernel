function reviewJhashFixtureExpectations(input, oracle, identity) {
  "use strict";
  const need=(v,m)=>{if(!v)throw Error(m);};
  const same=(a,b,m)=>need(JSON.stringify(a)===JSON.stringify(b),m);
  const plan=JSON.parse(input.plan), authored=JSON.parse(input.rows), contract=JSON.parse(input.contract), controls=JSON.parse(input.controls);
  const B=4294967296n,M64=(1n<<64n)-1n,FNV_OFFSET=14695981039346656037n,FNV_PRIME=1099511628211n;
  const u=x=>((x%B)+B)%B;
  const feed=(state,value,width)=>{value=BigInt(value);for(let k=0;k<width;k++){state=((state^(value%256n))*FNV_PRIME)&M64;value/=256n;}return state;};
  const hex=(x,width)=>BigInt(x).toString(16).padStart(width,"0");
  function word(pattern,index,n,seed){
    const i=BigInt(index),N=BigInt(n),S=BigInt(seed);
    if(pattern===0)return 0;
    if(pattern===1)return Number(B-1n);
    if(pattern===2)return index;
    if(pattern===3)return index%2===0?0xaaaaaaaa:0x55555555;
    if(pattern===4)return Number(2n**(i%32n));
    if(pattern===5)return Number(0xdeadbeefn^u((i+1n)*0x9e3779b9n));
    need(pattern===6,"seven fixed word recipes");
    let x=S^u((N+1n)*0x9e3779b9n)^u((i+1n)*0x85ebca6bn);
    x=x^u(x*8192n);x=x^(x/131072n);x=x^u(x*32n);
    need(x>=0n&&x<B,"xorshift u32");return Number(x);
  }
  function originalCArray(name,type){
    const pattern=new RegExp("(?:static )?const "+type+" "+name+"\\[\\] = \\{([^}]+)\\};");
    const match=input.C.match(pattern);need(match,"full C initializer "+name);
    return match[1].split(",").map(raw=>{
      let s=raw.trim(),v;
      const wrapped=s.match(/^UINT32_C\((0x[0-9a-f]+|[0-9]+)\)$/);
      if(wrapped)s=wrapped[1];
      if(s==="SIZE_MAX")v=(1n<<64n)-1n;else{need(/^(?:0x[0-9a-f]+|[0-9]+)$/.test(s),"initializer token "+s);v=BigInt(s);}
      return v<=BigInt(Number.MAX_SAFE_INTEGER)?Number(v):v.toString();
    });
  }
  same(originalCArray("lengths","uint32_t"),plan.lengths,"all C length values");
  same(originalCArray("seeds","uint32_t"),plan.seeds,"all C seeds");
  same(originalCArray("huge_lengths","uint32_t"),plan.huge_lengths,"all C huge lengths");
  same(originalCArray("huge_extents","size_t"),plan.huge_extents,"all C backed huge extents");
  same(originalCArray("ffi_short_lengths","uint32_t"),plan.ffi_short_lengths,"all C FFI short counts");
  same(originalCArray("zero_claimed","size_t").map(String),plan.ffi_zero_claimed_extents,"all C FFI zero claims");
  need(plan.lengths.length===45&&plan.seeds.length===8&&plan.patterns.length===7,"partition dimensions");
  need(new Set(plan.lengths).size===45&&plan.lengths[0]===0&&Math.max(...plan.lengths)===1023,"length partition bounds");
  need(authored.count===45*8*7&&authored.rows.length===authored.count,"exact row cardinality");
  let id=0,fingerprint=FNV_OFFSET,referenceWords=0,mixGroups=0,finals=0;
  let ordinary=0,short=0,huge=0,ffiZero=0,ffiShort=0,expectedLines="";
  const generatedRows=[];
  for(const n of plan.lengths)for(const seed of plan.seeds)for(let pattern=0;pattern<7;pattern++){
    const words=Array.from({length:n},(_,i)=>word(pattern,i,n,seed));
    let inputFP=FNV_OFFSET;for(const value of words)inputFP=feed(inputFP,value,4);
    const result=oracle(words,seed);
    const row={id,length:n,seed,pattern,hash:result.hash,input_fingerprint:hex(inputFP,16)};
    same(row,authored.rows[id],"complete numeric row "+id);
    generatedRows.push(row);
    referenceWords+=n;mixGroups+=result.mix_blocks;finals+=result.final_calls;
    need(result.mix_blocks===(n===0?0:Math.floor((n-1)/3))&&result.tail_words===(n===0?0:n%3||3)&&result.final_calls===(n===0?0:1),"mathematical prefix/tail partition");
    for(let layout=0;layout<3;layout++)for(let extra=0;extra<2;extra++){fingerprint=feed(fingerprint,result.hash,8);ordinary++;}
    if(n!==0)for(let layout=0;layout<3;layout++)for(let cut=0;cut<3;cut++){fingerprint=feed(fingerprint,B,8);short++;}
    expectedLines+="CASE "+String(id).padStart(4,"0")+" "+n+" "+hex(seed,8)+" "+pattern+" "+hex(result.hash,8)+" "+hex(inputFP,16)+"\n";
    id++;
  }
  for(const n of plan.huge_lengths)for(const seed of plan.huge_seeds)for(let layout=0;layout<3;layout++)for(const extent of plan.huge_extents){
    need(BigInt(extent)<4n*BigInt(n),"huge count always backed short");fingerprint=feed(fingerprint,B,8);huge++;
  }
  for(const seed of plan.seeds)for(const extent of plan.ffi_zero_claimed_extents){fingerprint=feed(fingerprint,u(0xdeadbeefn+BigInt(seed)),8);ffiZero++;}
  for(const n of plan.ffi_short_lengths)for(const seed of plan.huge_seeds)for(const extent of plan.ffi_short_extents){
    need(BigInt(extent)<4n*BigInt(n),"raw FFI branch short");fingerprint=feed(fingerprint,B,8);ffiShort++;
  }
  const summary={schema:"heptakernel.linux-jhash2-checked-native.v1",status:"NATIVE_REFERENCE_ORACLE_PASS",
    vectors:id,ordinary_returns:ordinary,short_returns:short,huge_short_returns:huge,ffi_zero_returns:ffiZero,ffi_short_returns:ffiShort,
    HIA_returns:ordinary+short+huge+ffiZero+ffiShort,Linux_reference_calls:id+8,bit_oracle_checks:id,negative_controls:8,
    reference_words:referenceWords,source_bytes_compared:(ordinary+short+huge)*8192,source_capacity:8192,page_size:4096,fingerprint:hex(fingerprint,16)};
  same(summary,plan.summary,"whole independent summary versus plan");
  same(summary,contract.output.summary,"whole independent summary versus contract");
  need(mixGroups===plan.mix_groups_per_reference&&finals===plan.positive_finals_per_reference,"full mix/final counts");
  const expected=expectedLines+JSON.stringify(summary)+"\n";
  need(expected===input.expected_stdout,"complete expected stdout byte stream");
  need(identity(expected).bytes===126680,"full expected stream size");
  function apply(program,state){
    function rotate(x,r){const k=2n**BigInt(32-r);return (x%k)*2n**BigInt(r)+x/k;}
    for(const [op,d,s,r] of program){const v=r===undefined?state[s]:rotate(state[s],r);state[d]=op==="add"?u(state[d]+v):op==="sub"||op==="subrot"?u(state[d]-v):state[d]^v;}
    return state;
  }
  const mix=[
    ["sub",0,2],["xorrot",0,2,4],["add",2,1],["sub",1,0],["xorrot",1,0,6],["add",0,2],
    ["sub",2,1],["xorrot",2,1,8],["add",1,0],["sub",0,2],["xorrot",0,2,16],["add",2,1],
    ["sub",1,0],["xorrot",1,0,19],["add",0,2],["sub",2,1],["xorrot",2,1,4],["add",1,0]];
  const final=[["xor",2,1],["subrot",2,1,14],["xor",0,2],["subrot",0,2,11],["xor",1,0],["subrot",1,0,25],
    ["xor",2,1],["subrot",2,1,16],["xor",0,2],["subrot",0,2,4],["xor",1,0],["subrot",1,0,14],["xor",2,1],["subrot",2,1,24]];
  const four=[0x01020304,0xa1b2c3d4,0x10203040,0xabcdef01],seed=0x13579bdf,good=oracle(four,seed).hash;
  const reverseBytes=x=>{let n=BigInt(x),out=0n;for(let k=0;k<4;k++){out=out*256n+n%256n;n/=256n;}return Number(out);};
  const wrongMixThree=Number(apply(mix,[0xdeadbeefn+12n,0xdeadbeefn+13n,0xdeadbeefn+14n])[2]);
  const negativePairs=[
    ["final-on-zero",oracle([],0).hash,Number(apply(final,[0xdeadbeefn,0xdeadbeefn,0xdeadbeefn])[2])],
    ["mix-at-three-instead-of-final-tail",oracle([0,1,2],0).hash,wrongMixThree],
    ["word-count-as-byte-count-in-initialization",good,oracle(four,seed-12).hash],
    ["ignored-seed",good,oracle(four,0).hash],
    ["big-endian-word-decoding",good,oracle(four.map(reverseBytes),seed).hash],
    ["omitted-one-word-final",oracle(four.slice(0,1),seed).hash,Number(u(0xdeadbeefn+4n+BigInt(seed)))]
  ].map(([name,correct,wrong])=>({name,correct,wrong}));
  same(negativePairs,controls.controls.slice(0,6),"all six frozen numeric negative pairs");
  need(negativePairs.every(x=>x.correct!==x.wrong),"numeric mutant distinctions");
  need(oracle([],0x21524111).hash===0&&B!==0n&&B%B===0n,"high-half corruption distinction");
  need(4n*0x40000000n===B&&(4n*0x40000000n)%B===0n&&B>4n,"resource extent wrap distinction");
  need(controls.controls.length===8&&controls.controls[6].correct==="0"&&controls.controls[6].wrong===B.toString()&&controls.controls[7].correct_required===B.toString()&&controls.controls[7].wrong_required==="0","two predicate controls");
  const adderRows=[],borrowRows=[];
  for(let x=0;x<2;x++)for(let y=0;y<2;y++)for(let c=0;c<2;c++){
    const bit=x^y^c,carry=(x&y)|((x^y)&c),borrow=((x^1)&(y|c))|(y&c);
    need(bit===(x+y+c)%2&&carry===Math.floor((x+y+c)/2),"full-adder one-bit truth table");
    need(bit===((x-y-c)%2+2)%2&&borrow===(x-y-c<0?1:0),"full-subtractor one-bit truth table");
    adderRows.push([x,y,c,bit,carry]);borrowRows.push([x,y,c,bit,borrow]);
  }
  const rotations=[4,6,8,11,14,16,19,24,25];
  for(const rotation of rotations)need(new Set(Array.from({length:32},(_,i)=>(i+rotation)%32)).size===32,"bit rotation permutation");
  let geometries=0,maxExtent=0;
  for(const n of plan.lengths){
    const extentList=[4*n,4*n+17,...(n?[0,4*n-1,2*n]:[])];
    for(const extent of extentList)for(let layout=0;layout<3;layout++){
      const offset=layout===0?0:layout===1?13:extent===0?0:8192-extent;
      need(extent<=8192-32&&offset>=0&&offset+extent<=8192,"real source view capacity");
      if(layout===2&&extent!==0)need(offset+extent===8192,"exact end at guard");
      need(Math.min(4*n,extent)<=4*n,"word-array copy bounds");
      geometries++;maxExtent=Math.max(maxExtent,extent);
    }
  }
  need(input.C.includes("uint64_t got = native_linux_jhash2_checked(view, extent, n, seed);")&&input.C.includes("if (got != want)")&&input.C.includes("need(got == want, \"FFI no-backing branch returned a different full u64\")"),"full-u64 comparisons");
  need(input.C.includes("mprotect(source_bytes, CAPACITY, PROT_READ)")&&input.C.includes("memcmp(snapshot, source_bytes, CAPACITY) == 0"),"readonly and complete capacity gate");
  need(input.C.includes("const uint32_t *words")&&!/\(const u32 \*\)|\(u32 \*\)/.test(input.C),"typed reference rather than unaligned u32 cast");
  for(const [name,count] of Object.entries({vector_id:id,ordinary_returns:ordinary,short_returns:short,huge_short_returns:huge,ffi_zero_returns:ffiZero,ffi_short_returns:ffiShort,hia_returns:summary.HIA_returns,linux_calls:summary.Linux_reference_calls,oracle_calls:id,reference_words:referenceWords}))need(input.C.includes(name+" == "+count),"frozen C count gate "+name);
  need(input.C.includes("fingerprint == UINT64_C(0x"+summary.fingerprint+")"),"C fingerprint gate");
  return{schema:"heptakernel.jhash2-independent-fixture-peer-data.v1",status:"FULL_NUMERIC_EXPECTATIONS_AND_STATIC_FIXTURE_PASS",
    original_oracle:input.oracle_identity,C_fixture:identity(input.C),fixture_plan:identity(input.plan),case_record:identity(input.rows),expected_stdout:identity(input.expected_stdout),fixture_contract:identity(input.contract),
    independent_generated_case_record:identity(JSON.stringify({schema:authored.schema,count:id,rows:generatedRows},null,2)+"\n"),
    compared_numeric_rows:id,compared_expected_stdout_bytes:identity(expected).bytes,complete_stdout_byte_equal:true,independent_summary:summary,
    zero_vectors:plan.seeds.length*plan.patterns.length,positive_vectors:id-plan.seeds.length*plan.patterns.length,mix_groups:mixGroups,positive_finals:finals,negative_pairs:negativePairs,
    negative_high_half_and_extent_controls:2,C_primitive_proof_data:{adder_rows:adderRows,borrow_rows:borrowRows,rotation_counts:rotations,checked_bit_positions:rotations.length*32},
    memory_geometry:{partition_geometries:geometries,maximum_extent:maxExtent,maximum_word_array_bytes:4092,backed_HIA_returns:ordinary+short+huge,invalid_backing_FFI_probes:ffiZero+ffiShort,all_finite_claims_inside_actual_capacity:true},
    reference_calls:{normal:id,negative_controls:8,total:id+8,normal_word_inputs:referenceWords,negative_word_inputs:20,total_word_inputs:referenceWords+20},
    boundary_qualification:"The largest fully backed valid input in this finite plan is 1,023 words. Huge count tests are backed short views. Forty-eight no-backing FFI probes remain outside the legal view domain. This result checks expected data and source; it is not a native result.",
    author_oracle_method_read_or_executed:false,candidate_HIA_C_compiler_GCC_native_guest_executions:0,refs_moved:0};
}
