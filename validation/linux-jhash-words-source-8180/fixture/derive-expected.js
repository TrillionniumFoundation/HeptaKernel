function deriveJhashWordsExpected() {
 const MASK=0xffffffffn,MASK64=(1n<<64n)-1n;
 const u=x=>x&MASK,rot=(x,s)=>u((x<<BigInt(s))|(x>>BigInt(32-s)));
 function final(a,b,c,first=14){
  c=u((c^b)-rot(b,first));a=u((a^c)-rot(c,11));b=u((b^a)-rot(a,25));
  c=u((c^b)-rot(b,16));a=u((a^c)-rot(c,4));b=u((b^a)-rot(a,14));
  return u((c^b)-rot(b,24));
 }
 function hash(n,a,b,c,seed) {
  const z=u(0xdeadbeefn+BigInt(4*n)+seed);
  return final(u(a+z),u((n>=2?b:0n)+z),u((n===3?c:0n)+z));
 }
 const words=[0n,1n,2n,3n,0x7fffffffn,0x80000000n,0xfffffffen,0xffffffffn,0x55555555n,0xaaaaaaaan,0xdeadbeefn,0x21524111n];
 const seeds=[0n,1n,0xffffffffn,0xdeadbeefn,0x21524111n,0x2152410dn,0x21524109n,0x21524105n];
 let fingerprint=0xcbf29ce484222325n,vectors=0,returns=0;
 const counts={boundary_cube:0,bit_lanes:0,lcg:0};
 function one(a,b,c,seed,group){
  vectors++;counts[group]++;
  for(const n of [3,2,1]){
   const result=hash(n,a,b,c,seed);returns++;
   for(const x of [BigInt(n),a,n>=2?b:0n,n===3?c:0n,seed,result])
    fingerprint=((fingerprint^x)*0x100000001b3n)&MASK64;
  }
 }
 for(const a of words)for(const b of words)for(const c of words)for(const seed of seeds)one(a,b,c,seed,"boundary_cube");
 for(let i=0;i<32;i++){const x=1n<<BigInt(i);for(const seed of seeds)
  for(const [a,b,c]of [[x,0n,0n],[0n,x,0n],[0n,0n,x],[x,MASK^x,x^0x55555555n]])one(a,b,c,seed,"bit_lanes");}
 let state=0x6d2b79f5n;const next=()=>state=u(state*1664525n+1013904223n);
 for(let i=0;i<4096;i++){const a=next(),b=next(),c=next(),seed=next();one(a,b,c,seed,"lcg");}
 const a=0x01234567n,b=0x89abcdefn,c=0xfedcba98n,seed=0x13579bdfn,z=u(0xdeadbeefn+12n+seed);
 const good3=hash(3,a,b,c,seed),good1=hash(1,a,b,c,seed);
 const controls=[
  ["wrong_length_offset",good3,hash(3,a,b,c,u(seed+4n))],
  ["ignored_seed",good3,hash(3,a,b,c,0n)],
  ["reversed_words",good3,hash(3,c,b,a,seed)],
  ["one_word_as_three",good1,hash(3,a,0n,0n,seed)],
  ["omitted_final",good3,u(c+z)],
  ["high_return_carrier",good3,good3|(1n<<32n)],
  ["missing_initial_lanes",good3,final(u(a+z),b,c)],
  ["wrong_first_rotation",good3,final(u(a+z),u(b+z),u(c+z),13)]
 ].map(([name,wanted,wrong])=>{if(wanted===wrong)throw Error("ineffective control "+name);return {name,wanted:Number(wanted),wrong:Number(wrong)};});
 if(vectors!==18944||returns!==56832||counts.boundary_cube!==13824||counts.bit_lanes!==1024||counts.lcg!==4096)throw Error("counts");
 const expected={schema:"heptakernel.linux-jhash-words-native.v1",status:"NATIVE_REFERENCE_ORACLE_PASS",vectors,HIA_returns:returns,Linux_fixedword_reference_calls:returns,Linux_array_reference_calls:returns,bit_oracle_checks:returns,negative_controls:8,fingerprint:fingerprint.toString(16).padStart(16,"0")};
 return {expected,corpus_counts:counts,negative_tuple:{a:Number(a),b:Number(b),c:Number(c),seed:Number(seed)},negative_controls:controls,last_lcg_state:Number(state),method_scope:"Independent BigInt arithmetic only; no HIA interpreter, compiler, C or native calls."};
}
