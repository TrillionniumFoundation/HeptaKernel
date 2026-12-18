function reviewLcmArithmeticData() {
  "use strict";
  const must=(b,m)=>{if(!b)throw Error(m);};
  const MASK=(1n<<64n)-1n, TWO128=1n<<128n;
  const edges=Array.from(new Set([0n,MASK,...Array.from({length:64},(_,i)=>{
    const p=1n<<BigInt(i);return[p-1n,p,p+1n];
  }).flat()].map(String))).map(BigInt).sort((a,b)=>a<b?-1:a>b?1:0);
  must(edges.length===190,"190 distinct edge words");
  let pairs=0,zeros=0,bothZero=0,overflows=0,coprime=0,bruteChecks=0,bruteAdditions=0,maxEuclidSteps=0;
  let fingerprint=0x6a09e667f3bcc909n,maxLcm=0n;
  const groups=[0,0,0,0,0],nonzeroTrailingBits=Array(64).fill(0),witnesses={};
  const mix=w=>{fingerprint=((fingerprint^w)*0x100000001b3n)&MASK;};
  const hex=x=>"0x"+x.toString(16).padStart(16,"0");
  function gcd(a,b){let steps=0;while(b){const r=a%b;a=b;b=r;steps++;must(steps<=128,"Euclidean bound");}return[a,steps];}
  function witness(name,a,b,expected,wrong){if(expected!==wrong&&!witnesses[name])witnesses[name]={left:hex(a),right:hex(b),expected:hex(expected),wrong:hex(wrong)};}
  function check(a,b,group) {
    must(a>=0n&&a<=MASK&&b>=0n&&b<=MASK,"u64 input");
    const[g,steps]=gcd(a,b);maxEuclidSteps=Math.max(maxEuclidSteps,steps);
    const fullProduct=a*b;must(fullProduct<TWO128,"u128 product exact");
    const exact=(a&&b)?fullProduct/g:0n,wrapped=exact&MASK;
    const nz=a===0n?b:b===0n?a:wrapped;
    if(a&&b) {
      must(g>0n&&a%g===0n&&b%g===0n,"positive common divisor");
      must(exact%a===0n&&exact%b===0n,"exact common multiple");
      must(wrapped!==0n,"nonzero inputs cannot wrap LCM to zero");
      let t=wrapped,n=0;while(!(t&1n)){t>>=1n;n++;}must(n<64,"trailing bits");nonzeroTrailingBits[n]++;
    } else {zeros++;if(a===0n&&b===0n)bothZero++;}
    if(exact>MASK)overflows++;
    if(g===1n)coprime++;
    if(exact>maxLcm)maxLcm=exact;
    if(group===0){
      const aa=Number(a),bb=Number(b);let brute=0;
      if(aa&&bb){const low=Math.min(aa,bb),high=Math.max(aa,bb);brute=high;while(brute%low){brute+=high;bruteAdditions++;must(brute<=65025,"bounded small multiples");}}
      must(BigInt(brute)===exact,"small minimum-positive-multiple oracle");bruteChecks++;
    }
    if(a&&b){
      witness("multiply_before_divide_with_u64_wrap",a,b,wrapped,((a*b)&MASK)/g);
      witness("omit_gcd_division",a,b,wrapped,(a*b)&MASK);
      witness("overflow_refuses_with_zero",a,b,wrapped,exact>MASK?0n:wrapped);
      witness("overflow_saturates_at_u64_max",a,b,wrapped,exact>MASK?MASK:wrapped);
    }
    const a32=a&0xffffffffn,b32=b&0xffffffffn,[g32]=gcd(a32,b32);
    witness("truncate_arguments_to_u32",a,b,wrapped,(a32&&b32)?((a32*b32)/g32)&MASK:0n);
    witness("not_zero_uses_zero_for_missing_operand",a,b,nz,wrapped);
    witness("not_zero_returns_maximum",a,b,nz,a>b?a:b);
    for(const x of [BigInt(group),a,b,wrapped,nz])mix(x);
    pairs++;groups[group]++;
  }
  for(let a=0;a<256;a++)for(let b=0;b<256;b++)check(BigInt(a),BigInt(b),0);
  for(const a of edges)for(const b of edges)check(a,b,1);
  const commonFactorCounts=[];
  for(let shift=0;shift<64;shift++){
    const bound=MASK>>BigInt(shift);
    const odd=Array.from({length:16},(_,i)=>BigInt(2*i+1)).filter(x=>x<=bound);
    commonFactorCounts.push(odd.length*odd.length);
    for(const a of odd)for(const b of odd)check(a<<BigInt(shift),b<<BigInt(shift),2);
  }
  for(let delta=0;delta<1024;delta++)check(MASK-BigInt(delta),MASK-BigInt(delta)-1n,3);
  let state=0x9e3779b97f4a7c15n;
  const next=()=>{state^=(state<<13n)&MASK;state^=state>>7n;state^=(state<<17n)&MASK;state&=MASK;return state;};
  for(let i=0;i<4096;i++){const a=next(),b=next();check(a,b,4);}
  must(JSON.stringify(groups)===JSON.stringify([65536,36100,15445,1024,4096]),"closed-form groups");
  must(commonFactorCounts.slice(0,60).every(x=>x===256)&&JSON.stringify(commonFactorCounts.slice(60))==="[64,16,4,1]","odd-factor closed form");
  must(pairs===122201&&zeros===890&&bothZero===2&&bruteChecks===65536,"counters");
  must(nonzeroTrailingBits.reduce((a,b)=>a+b,0)===pairs-zeros,"nonzero histogram sum");
  must(Object.keys(witnesses).length===7,"seven distinct bad-formula witnesses");
  return {
    schema:"heptakernel.linux-lcm-controller-arithmetic.v1",
    status:"PURE_DATA_ARITHMETIC_PASS",
    execution_scope:"Only this controller JavaScript and exact integer arithmetic; no HIA, original C, compiler, linker, or native candidate was executed.",
    groups:{small_0_through_255:groups[0],word_edges:groups[1],common_power_of_two:groups[2],descending_consecutive_near_max:groups[3],fixed_xorshift:groups[4]},
    planned_input_pairs:pairs,planned_candidate_export_calls:pairs*2,
    planned_linux_reference_checks:pairs*2,planned_independent_arithmetic_checks:pairs*2,
    planned_small_minimum_multiple_checks:bruteChecks,planned_small_multiple_additions:bruteAdditions,
    input_pairs_with_zero_operand:zeros,input_pairs_with_both_zero:bothZero,
    nonzero_input_pairs:pairs-zeros,mathematical_lcm_overflows_u64:overflows,
    gcd_equals_one:coprime,max_euclidean_remainder_steps:maxEuclidSteps,
    largest_mathematical_lcm_decimal:maxLcm.toString(),
    nonzero_wrapped_lcm_trailing_zero_histogram:nonzeroTrailingBits,
    ordered_case_word_fingerprint:hex(fingerprint),
    fingerprint_definition:"Start 0x6a09e667f3bcc909; for each ordered case, mix group,left,right,expected_lcm,expected_lcm_not_zero by state=((state XOR word)*0x100000001b3) mod 2^64. This is a finite-case order check, not a cryptographic custody digest.",
    edge_word_count:edges.length,edge_words:edges.map(hex),
    common_factor_counts_by_shift:commonFactorCounts,
    pseudorandom_seed:"0x9e3779b97f4a7c15",pseudorandom_last_state:hex(state),
    arithmetic_bad_formula_witnesses:witnesses,
    actual_candidate_calls:0,actual_compiler_calls:0,actual_native_runs:0
  };
}
