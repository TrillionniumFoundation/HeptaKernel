function jhashFixtureData() {
  const M=0xffffffff, MASK64=(1n<<64n)-1n, PRIME=1099511628211n, BASIS=14695981039346656037n;
  const lengths=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23,24,25,31,32,33,47,48,49,63,64,65,95,96,97,127,128,129,191,192,193,255,256,257,511,512,513,1023];
  const seeds=[0,1,0xffffffff,0x80000000,0xdeadbeef,0x01234567,0x21524110,0x21524111];
  const hugeLengths=[0x3fffffff,0x40000000,0x40000001,0x7fffffff,0x80000000,0x80000001,0xfffffffe,0xffffffff];
  const hugeExtents=[0,1,3,4,17,63,128];
  const ffiShortLengths=[1,3,4,0x40000000,0x80000000,0xffffffff];
  const patterns=["zero","ones","ascending-index","alternating","walking-one","golden-xor","xorshift-indexed"];
  function need(ok,label){if(!ok)throw Error(label);}
  function rot(x,k){return ((x<<k)|(x>>>(32-k)))>>>0;}
  function mix(a,b,c){
    a=(a-c)>>>0;a=(a^rot(c,4))>>>0;c=(c+b)>>>0;
    b=(b-a)>>>0;b=(b^rot(a,6))>>>0;a=(a+c)>>>0;
    c=(c-b)>>>0;c=(c^rot(b,8))>>>0;b=(b+a)>>>0;
    a=(a-c)>>>0;a=(a^rot(c,16))>>>0;c=(c+b)>>>0;
    b=(b-a)>>>0;b=(b^rot(a,19))>>>0;a=(a+c)>>>0;
    c=(c-b)>>>0;c=(c^rot(b,4))>>>0;b=(b+a)>>>0;
    return [a,b,c];
  }
  function final(a,b,c){
    c=((c^b)-rot(b,14))>>>0;
    a=((a^c)-rot(c,11))>>>0;
    b=((b^a)-rot(a,25))>>>0;
    c=((c^b)-rot(b,16))>>>0;
    a=((a^c)-rot(c,4))>>>0;
    b=((b^a)-rot(a,14))>>>0;
    c=((c^b)-rot(b,24))>>>0;
    return c;
  }
  function hash(words,seed,mode="normal"){
    const n=words.length;
    let a=(0xdeadbeef+(mode==="length-one"?n:4*n)+(mode==="ignore-seed"?0:seed))>>>0;
    let b=a,c=a,left=n,p=0;
    while(mode==="premature-mix"?left>=3:left>3){
      a=(a+words[p])>>>0;b=(b+words[p+1])>>>0;c=(c+words[p+2])>>>0;
      [a,b,c]=mix(a,b,c);p+=3;left-=3;
    }
    if(left===3)c=(c+words[p+2])>>>0;
    if(left>=2)b=(b+words[p+1])>>>0;
    if(left>=1)a=(a+words[p])>>>0;
    if((left>0||mode==="zero-final")&&mode!=="skip-final")c=final(a,b,c);
    return c;
  }
  function wordAt(pattern,i,n,seed){
    if(pattern===0)return 0;
    if(pattern===1)return M;
    if(pattern===2)return i>>>0;
    if(pattern===3)return (i&1)?0x55555555:0xaaaaaaaa;
    if(pattern===4)return (1<<(i&31))>>>0;
    if(pattern===5)return (0xdeadbeef^Math.imul(i+1,0x9e3779b9))>>>0;
    let x=(seed^Math.imul(n+1,0x9e3779b9)^Math.imul(i+1,0x85ebca6b))>>>0;
    x=(x^(x<<13))>>>0;x=(x^(x>>>17))>>>0;x=(x^(x<<5))>>>0;return x;
  }
  function feed(fp,x,width){x=BigInt(x);for(let i=0;i<width;i++){fp=((fp^(x&255n))*PRIME)&MASK64;x>>=8n;}return fp;}
  function hex32(x){return x.toString(16).padStart(8,"0");}
  function hex64(x){return x.toString(16).padStart(16,"0");}
  const words4=[0x01020304,0xa1b2c3d4,0x10203040,0xabcdef01],controlSeed=0x13579bdf;
  const swap=x=>(((x&255)<<24)|((x&0xff00)<<8)|((x>>>8)&0xff00)|(x>>>24))>>>0;
  const negative=[
    {name:"final-on-zero",correct:hash([],0),wrong:hash([],0,"zero-final")},
    {name:"mix-at-three-instead-of-final-tail",correct:hash([0,1,2],0),wrong:hash([0,1,2],0,"premature-mix")},
    {name:"word-count-as-byte-count-in-initialization",correct:hash(words4,controlSeed),wrong:hash(words4,controlSeed,"length-one")},
    {name:"ignored-seed",correct:hash(words4,controlSeed),wrong:hash(words4,0)},
    {name:"big-endian-word-decoding",correct:hash(words4,controlSeed),wrong:hash(words4.map(swap),controlSeed)},
    {name:"omitted-one-word-final",correct:hash([0x01020304],controlSeed),wrong:hash([0x01020304],controlSeed,"skip-final")},
    {name:"high-half-success-corruption",correct:"0",wrong:"4294967296",witness:{length:0,seed:0x21524111},full_u64_comparison_required:true},
    {name:"u32-resource-extent-wrap",correct_required:"4294967296",wrong_required:"0",witness:{length:0x40000000,available:4},correct_short:true,wrong_short:false}
  ];
  for(const row of negative.slice(0,7))need(String(row.correct)!==String(row.wrong),"negative witness "+row.name);
  need(4n*BigInt(negative[7].witness.length)>BigInt(negative[7].witness.available),"widened extent witness");
  need(hash([],0x21524111)===0 && hash([],0x21524110)===M,"full hash result domain");
  need(hash([0,1,2],0)===2581414644 && hash([0,1,2,3],0)===156162375 && hash([0,1,2,3,4,5],0)===4182317621,"independent supplied boundary literals");
  const rows=[],caseLines=[];let ordinary=0,short=0,hugeShort=0,ffiZero=0,ffiShort=0,wordsCount=0,mixGroups=0,positiveFinals=0;
  let fp=BASIS;
  function record(value){fp=feed(fp,BigInt(value),8);}
  for(const n of lengths)for(const seed of seeds)for(let pattern=0;pattern<patterns.length;pattern++){
    const words=Array.from({length:n},(_,i)=>wordAt(pattern,i,n,seed));
    const expected=hash(words,seed);
    let inputFingerprint=BASIS;for(const w of words)inputFingerprint=feed(inputFingerprint,w,4);
    const id=rows.length;
    rows.push({id,length:n,seed,pattern,hash:expected,input_fingerprint:hex64(inputFingerprint)});
    wordsCount+=n;
    if(n>0){mixGroups+=Math.floor((n-1)/3);positiveFinals++;}
    for(let layout=0;layout<3;layout++)for(let extra=0;extra<2;extra++){record(expected);ordinary++;}
    if(n>0)for(let layout=0;layout<3;layout++)for(let cut=0;cut<3;cut++){record(1n<<32n);short++;}
    caseLines.push("CASE "+id.toString().padStart(4,"0")+" "+n+" "+hex32(seed)+" "+pattern+" "+hex32(expected)+" "+hex64(inputFingerprint)+"\n");
  }
  for(const n of hugeLengths)for(const seed of [0,M])for(let layout=0;layout<3;layout++)for(const extent of hugeExtents){
    need(BigInt(extent)<4n*BigInt(n),"all huge cases actually short");record(1n<<32n);hugeShort++;
  }
  for(const seed of seeds)for(const extent of [0n,1n,MASK64]){record((0xdeadbeef+seed)>>>0);ffiZero++;}
  for(const n of ffiShortLengths)for(const seed of [0,M])for(const extent of [0,1]){
    need(BigInt(extent)<4n*BigInt(n),"all FFI short");record(1n<<32n);ffiShort++;
  }
  const total=ordinary+short+hugeShort+ffiZero+ffiShort;
  const summary={
    schema:"heptakernel.linux-jhash2-checked-native.v1",status:"NATIVE_REFERENCE_ORACLE_PASS",
    vectors:rows.length,ordinary_returns:ordinary,short_returns:short,huge_short_returns:hugeShort,
    ffi_zero_returns:ffiZero,ffi_short_returns:ffiShort,HIA_returns:total,
    Linux_reference_calls:rows.length+8,bit_oracle_checks:rows.length,negative_controls:negative.length,
    reference_words:wordsCount,source_bytes_compared:(ordinary+short+hugeShort)*8192,
    source_capacity:8192,page_size:4096,fingerprint:hex64(fp)
  };
  need(rows.length===2520 && ordinary===15120 && short===22176 && hugeShort===336 && ffiZero===24 && ffiShort===24 && total===37680,"independent enumeration arithmetic");
  return {
    plan:{schema:"heptakernel.linux-jhash2-checked-fixture-plan.v1",status:"FROZEN_EXPECTATIONS_ONLY",lengths,seeds,patterns,huge_lengths:hugeLengths,huge_extents:hugeExtents,huge_seeds:[0,M],layouts:["aligned-start","unaligned-offset13","end-against-guard"],ordinary_extents:"4*n and4*n+17",ordinary_cases_per_vector:6,short_extents:"0,4*n-1,floor(4*n/2)",short_cases_per_positive_vector:9,ffi_zero_claimed_extents:["0","1","18446744073709551615"],ffi_short_lengths:ffiShortLengths,ffi_short_extents:[0,1],ffi_probes_outside_legal_view_domain:true,word_recipe:"wordAt in this frozen authored data method; the C fixture independently spells the same finite input recipe",summary,mix_groups_per_reference:mixGroups,positive_finals_per_reference:positiveFinals,actual_HIA_calls:0,actual_C_calls:0,actual_native_calls:0},
    rows,negative_controls:negative,expected_stdout:caseLines.join("")+JSON.stringify(summary)+"\n",
    data_result:{schema:"heptakernel.linux-jhash2-checked-authored-arithmetic-result.v1",status:"AUTHORED_CONTROLLER_DATA_PASS",vectors:rows.length,reference_words:wordsCount,mix_groups:mixGroups,positive_finals:positiveFinals,negative_controls:negative.length,full_u64_result_domain_checked:true,large_extent_wrap_rejections:true,independent_supplied_boundary_literals_checked:3,candidate_code_executed:false,compiler_calls:0,GCC_calls:0,native_calls:0}
  };
}
