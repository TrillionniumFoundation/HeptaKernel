function jhashByteFixtureData() {
  const M=0xffffffff, MASK64=(1n<<64n)-1n, PRIME=1099511628211n, BASIS=14695981039346656037n;
  const lengths=[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,47,48,49,59,60,61,63,64,65,95,96,97,127,128,129,191,192,193,255,256,257,383,384,385,511,512,513,1023,1024,1025,2047,2048,2049,4095];
  const seeds=[0,1,0xffffffff,0x80000000,0xdeadbeef,0x01234567,0x21524110,0x21524111];
  const hugeLengths=[0x3fffffff,0x40000000,0x40000001,0x7fffffff,0x80000000,0x80000001,0xfffffffe,0xffffffff];
  const hugeExtents=[0,1,3,4,17,63,128];
  const ffiShortLengths=[2,12,13,0x40000000,0x80000000,0xffffffff];
  const patterns=["zero","ones","ascending-byte","alternating-byte","walking-byte-bit","golden-xor-byte","xorshift-indexed-byte"];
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
  function hash(bytes,seed,mode="normal"){
    const n=bytes.length;
    let a=(0xdeadbeef+(mode==="length-four"?4*n:n)+seed)>>>0;
    let b=a,c=a,left=n,p=0;
    const word=at=>(bytes[at]|(bytes[at+1]<<8)|(bytes[at+2]<<16)|(bytes[at+3]<<24))>>>0;
    while(mode==="premature-mix"?left>=12:left>12){
      a=(a+word(p))>>>0;b=(b+word(p+4))>>>0;c=(c+word(p+8))>>>0;
      [a,b,c]=mix(a,b,c);p+=12;left-=12;
    }
    for(let j=left-1;j>=0;j--){
      const x=(bytes[p+j]<<(8*(j%4)))>>>0;
      if(j<4)a=(a+x)>>>0;else if(j<8)b=(b+x)>>>0;else c=(c+x)>>>0;
    }
    if((left>0||mode==="zero-final")&&mode!=="skip-final")c=final(a,b,c);
    return c;
  }
  function byteAt(pattern,i,n,seed){
    if(pattern===0)return 0;
    if(pattern===1)return 255;
    if(pattern===2)return i&255;
    if(pattern===3)return (i&1)?0x55:0xaa;
    if(pattern===4)return 1<<(i&7);
    if(pattern===5)return ((0xdeadbeef^Math.imul(i+1,0x9e3779b9))>>>((i&3)*8))&255;
    let x=(seed^Math.imul(n+1,0x9e3779b9)^Math.imul(i+1,0x85ebca6b))>>>0;
    x=(x^(x<<13))>>>0;x=(x^(x>>>17))>>>0;x=(x^(x<<5))>>>0;return x&255;
  }
  function feed(fp,x,width){x=BigInt(x);for(let i=0;i<width;i++){fp=((fp^(x&255n))*PRIME)&MASK64;x>>=8n;}return fp;}
  function hex32(x){return x.toString(16).padStart(8,"0");}
  function hex64(x){return x.toString(16).padStart(16,"0");}
  const twelve=Array.from({length:12},(_,i)=>i);
  const thirteen=[4,3,2,1,0xd4,0xc3,0xb2,0xa1,0x40,0x30,0x20,0x10,1],controlSeed=0x13579bdf;
  const opposite=thirteen.slice();
  for(let at=0;at<12;at+=4)for(let j=0;j<4;j++)opposite[at+j]=thirteen[at+3-j];
  const negative=[
    {name:"final-on-zero",correct:hash([],0),wrong:hash([],0,"zero-final")},
    {name:"mix-at-twelve-instead-of-final-tail",correct:hash(twelve,0),wrong:hash(twelve,0,"premature-mix")},
    {name:"four-times-byte-length-in-initialization",correct:hash(thirteen,controlSeed),wrong:hash(thirteen,controlSeed,"length-four")},
    {name:"ignored-seed",correct:hash(thirteen,controlSeed),wrong:hash(thirteen,0)},
    {name:"big-endian-prefix-word-decoding",correct:hash(thirteen,controlSeed),wrong:hash(opposite,controlSeed)},
    {name:"omitted-one-byte-final",correct:hash([4],controlSeed),wrong:hash([4],controlSeed,"skip-final")},
    {name:"high-half-success-corruption",correct:"0",wrong:"4294967296",witness:{length:0,seed:0x21524111},full_u64_comparison_required:true},
    {name:"byte-length-treated-as-word-array-extent",correct_required:"13",wrong_required:"3",witness:{length:13,available:3},correct_short:true,wrong_short:false}
  ];
  for(const row of negative.slice(0,7))need(String(row.correct)!==String(row.wrong),"negative witness "+row.name);
  need(negative[7].witness.length>negative[7].witness.available&&(negative[7].witness.length>>>2)<=negative[7].witness.available,"byte extent witness");
  need(hash([],0x21524111)===0 && hash([],0x21524110)===M,"full hash result domain");
  const rows=[],caseLines=[];let ordinary=0,short=0,hugeShort=0,ffiZero=0,ffiShort=0,wordsCount=0,mixGroups=0,positiveFinals=0;
  let fp=BASIS;
  function record(value){fp=feed(fp,BigInt(value),8);}
  for(const n of lengths)for(const seed of seeds)for(let pattern=0;pattern<patterns.length;pattern++){
    const bytes=Array.from({length:n},(_,i)=>byteAt(pattern,i,n,seed));
    const expected=hash(bytes,seed);
    let inputFingerprint=BASIS;for(const b of bytes)inputFingerprint=feed(inputFingerprint,b,1);
    const id=rows.length;
    rows.push({id,length:n,seed,pattern,hash:expected,input_fingerprint:hex64(inputFingerprint)});
    wordsCount+=n;
    if(n>0){mixGroups+=Math.floor((n-1)/12);positiveFinals++;}
    for(let layout=0;layout<3;layout++)for(let extra=0;extra<2;extra++){record(expected);ordinary++;}
    if(n>0)for(let layout=0;layout<3;layout++)for(let cut=0;cut<3;cut++){record(1n<<32n);short++;}
    caseLines.push("CASE "+id.toString().padStart(4,"0")+" "+n+" "+hex32(seed)+" "+pattern+" "+hex32(expected)+" "+hex64(inputFingerprint)+"\n");
  }
  for(const n of hugeLengths)for(const seed of [0,M])for(let layout=0;layout<3;layout++)for(const extent of hugeExtents){
    need(BigInt(extent)<BigInt(n),"all huge cases actually short");record(1n<<32n);hugeShort++;
  }
  for(const seed of seeds)for(const extent of [0n,1n,MASK64]){record((0xdeadbeef+seed)>>>0);ffiZero++;}
  for(const n of ffiShortLengths)for(const seed of [0,M])for(const extent of [0,1]){
    need(BigInt(extent)<BigInt(n),"all FFI short");record(1n<<32n);ffiShort++;
  }
  const total=ordinary+short+hugeShort+ffiZero+ffiShort;
  const summary={
    schema:"heptakernel.linux-jhash-checked-native.v1",status:"NATIVE_REFERENCE_ORACLE_PASS",
    vectors:rows.length,ordinary_returns:ordinary,short_returns:short,huge_short_returns:hugeShort,
    ffi_zero_returns:ffiZero,ffi_short_returns:ffiShort,HIA_returns:total,
    Linux_reference_calls:rows.length+8,bit_oracle_checks:rows.length,negative_controls:negative.length,
    reference_bytes:wordsCount,source_bytes_compared:(ordinary+short+hugeShort)*8192,
    source_capacity:8192,page_size:4096,fingerprint:hex64(fp)
  };
  need(lengths.length===72 && rows.length===4032 && ordinary===24192 && short===35784 && hugeShort===336 && ffiZero===24 && ffiShort===24 && total===60360,"fixed enumeration arithmetic");
  return {
    plan:{schema:"heptakernel.linux-jhash-checked-fixture-plan.v1",status:"FROZEN_EXPECTATIONS_ONLY",lengths,seeds,patterns,huge_lengths:hugeLengths,huge_extents:hugeExtents,huge_seeds:[0,M],layouts:["aligned-start","unaligned-offset13","end-against-guard"],ordinary_extents:"n and n+17",ordinary_cases_per_vector:6,short_extents:"0,n-1,floor(n/2)",short_cases_per_positive_vector:9,ffi_zero_claimed_extents:["0","1","18446744073709551615"],ffi_short_lengths:ffiShortLengths,ffi_short_extents:[0,1],ffi_probes_outside_legal_view_domain:true,byte_recipe:"byteAt in this frozen authored data method; the C fixture spells the same finite byte input recipe",C_oracle:"Bit-serial add/sub/xor, bit-position rotation, counted floor((n-1)/12) prefix groups and ascending packed tail bits; no Linux macro or HIA calls.",original_reference:"Complete Linux byte jhash on a separate u32-aligned byte copy; explicit GNU11/x86-64 little-endian target.",summary,mix_groups_per_reference:mixGroups,positive_finals_per_reference:positiveFinals,actual_HIA_calls:0,actual_C_calls:0,actual_native_calls:0},
    rows,negative_controls:negative,expected_stdout:caseLines.join("")+JSON.stringify(summary)+"\n",
    data_result:{schema:"heptakernel.linux-jhash-checked-authored-arithmetic-result.v1",status:"AUTHORED_CONTROLLER_DATA_PASS",vectors:rows.length,reference_bytes:wordsCount,mix_groups:mixGroups,positive_finals:positiveFinals,negative_controls:negative.length,full_u64_result_domain_checked:true,huge_and_FFI_short_extents_checked:true,candidate_code_executed:false,compiler_calls:0,GCC_calls:0,native_calls:0}
  };
}
