function reviewRationalFixtureData(identityData) {
  const M = (1n << 64n) - 1n, wrap = x => x & M;
  function fixedLinux(x) {
    let {n,d,maxn,maxd}=x, n0=0n,d0=1n,n1=1n,d1=0n,steps=0;
    while(d!==0n) {
      if(++steps>128)throw Error("Euclid iteration bound");
      const dp=d,a=n/d;d=n%d;n=dp;
      const n2=wrap(n0+wrap(a*n1)),d2=wrap(d0+wrap(a*d1));
      if(n2>maxn||d2>maxd) {
        let t=M;if(d1!==0n)t=wrap(maxd-d0)/d1;
        if(n1!==0n){const q=wrap(maxn-n0)/n1;if(q<t)t=q;}
        const twice=wrap(2n*t);
        if(d1===0n||twice>a||(twice===a&&wrap(d0*dp)>wrap(d1*d))) {
          n1=wrap(n0+wrap(t*n1));d1=wrap(d0+wrap(t*d1));
        }
        break;
      }
      n0=n1;n1=n2;d0=d1;d1=d2;
    }
    return {n:n1,d:d1};
  }
  function zeroBound(x) {
    if(x.maxn!==0n&&x.maxd!==0n)throw Error("zero-bound domain");
    if(x.d===0n)return {n:1n,d:0n};
    if(x.maxd===0n)return {n:x.maxn,d:1n};
    if(x.n===0n||x.n>=x.d)return {n:0n,d:1n};
    return wrap(2n*x.maxd)>x.d/x.n?{n:1n,d:x.maxd}:{n:0n,d:1n};
  }
  const records=[],zeroMath=[],badMath=[],counts={ordinary_cases:0,mathematical_cases:0,
    mathematical_candidates:0,zero_numerator_bound_cases:0,zero_denominator_bound_cases:0,
    both_zero_bound_cases:0,zero_bound_oracle_cases:0,zero_bound_math_reclassified_cases:0,
    zero_bound_math_nonzero_results:0};
  const str=x=>Object.fromEntries(Object.entries(x).map(([k,v])=>[k,typeof v==="bigint"?v.toString():v]));
  const absolute=x=>x<0n?-x:x;
  function check(x,mathematical,cohort,index) {
    records.push(x);counts.ordinary_cases++;
    const answer=fixedLinux(x);
    if(x.maxn===0n)counts.zero_numerator_bound_cases++;
    if(x.maxd===0n)counts.zero_denominator_bound_cases++;
    if(x.maxn===0n&&x.maxd===0n)counts.both_zero_bound_cases++;
    if(x.maxn===0n||x.maxd===0n) {
      const want=zeroBound(x);
      if(answer.n!==want.n||answer.d!==want.d)throw Error("independent zero-bound formula");
      counts.zero_bound_oracle_cases++;
    }
    if(mathematical) {
      if(x.maxn===0n||x.maxd===0n) {
        counts.zero_bound_math_reclassified_cases++;
        if(answer.n!==0n)counts.zero_bound_math_nonzero_results++;
        const row={cohort,index,input:str(x),answer:str(answer)};
        zeroMath.push(row);
        if(answer.d===0n||answer.n>x.maxn||answer.d>x.maxd)badMath.push(row);
      } else {
        if(x.n>65535n||x.d===0n||x.d>65535n||x.maxn>31n||x.maxd>32n)
          throw Error("strict finite math domain");
        if(answer.d===0n||answer.n>x.maxn||answer.d>x.maxd)throw Error("strict bounds");
        const answerError=absolute(x.n*answer.d-answer.n*x.d);
        for(let den=1n;den<=x.maxd;den++)for(let num=0n;num<=x.maxn;num++) {
          const error=absolute(x.n*den-num*x.d);
          if(error*answer.d<answerError*den)throw Error("closer finite fraction");
          counts.mathematical_candidates++;
        }
        counts.mathematical_cases++;
      }
    }
    return answer;
  }
  const kunit=[[1230n,10n,100n,20n,100n,1n],[34567n,100n,120n,20n,120n,1n],
    [1n,30n,100n,10n,0n,1n],[1n,19n,100n,10n,1n,10n],[27n,32n,16n,16n,11n,13n],
    [1155n,7735n,255n,255n,33n,221n],[87n,32n,70n,32n,68n,25n],
    [14533n,4626n,15000n,2400n,7433n,2366n]];
  for(let i=0;i<kunit.length;i++) {
    const [n,d,maxn,maxd,p,q]=kunit[i],a=check({n,d,maxn,maxd},false,"kunit",i);
    if(a.n!==p||a.d!==q)throw Error("original KUnit vector");
  }
  for(let n=0n;n<16n;n++)for(let d=1n;d<16n;d++)
    for(let maxn=1n;maxn<=7n;maxn++)for(let maxd=1n;maxd<=7n;maxd++)
      check({n,d,maxn,maxd},true,"small",null);
  const edges=[0n,1n,2n,3n,4294967295n,4294967296n,9223372036854775807n,9223372036854775808n,M-1n,M];
  for(const n of edges)for(const d of edges)for(const maxn of edges)for(const maxd of edges)
    check({n,d,maxn,maxd},false,"edges",null);
  let state=0x726174696f6e616cn;
  function next(){let x=state;x=wrap(x^wrap(x<<13n));x=wrap(x^(x>>7n));x=wrap(x^wrap(x<<17n));state=x;return x;}
  for(let i=0;i<4096;i++) {
    const x={n:next(),d:next(),maxn:next(),maxd:next()},mathematical=(i&3)===0;
    if(mathematical){x.n&=65535n;x.d=(x.d&65535n)|1n;x.maxn&=31n;x.maxd=(x.maxd&31n)+1n;}
    check(x,mathematical,"sequenced_rng",i);
  }
  const directed=[
    [12200160415121876738n,7540113804746346429n,M,M],
    [7540113804746346429n,12200160415121876738n,M,M],
    [12200160415121876738n,7540113804746346429n,32767n,65535n],
    [7540113804746346429n,12200160415121876738n,65535n,32767n],
    [M,1n,M-1n,1n],[1n,M,1n,M-1n],[0n,5n,M,0n],[0n,0n,0n,0n]];
  for(let i=0;i<directed.length;i++) {
    const[n,d,maxn,maxd]=directed[i],a=check({n,d,maxn,maxd},false,"directed",i);
    if(i===5&&(a.n!==0n||a.d!==1n)||i===6&&(a.n!==M||a.d!==1n)||i===7&&(a.n!==1n||a.d!==0n))
      throw Error("original directed compatibility control");
  }
  const inputBytes=new Uint8Array(records.length*32),view=new DataView(inputBytes.buffer);
  records.forEach((row,i)=>["n","d","maxn","maxd"].forEach((key,j)=>view.setBigUint64(i*32+j*8,row[key],true)));
  const expected={ordinary_cases:25872,mathematical_cases:12754,mathematical_candidates:517173,
    zero_numerator_bound_cases:1031,zero_denominator_bound_cases:1002,both_zero_bound_cases:101,
    zero_bound_oracle_cases:1932,zero_bound_math_reclassified_cases:30,zero_bound_math_nonzero_results:9};
  for(const[k,v]of Object.entries(expected))if(counts[k]!==v)throw Error("count "+k);
  const oldCandidates=counts.mathematical_candidates+zeroMath.reduce((s,row)=>s+Number(row.input.maxd),0);
  if(counts.mathematical_cases+zeroMath.length!==12784||oldCandidates!==517638)throw Error("old/new partition");
  return {schema:"heptakernel.rational-zero-bound-source-review.v2",status:"PURE_INTEGER_SOURCE_REVIEW_PASS",
    scope:"Fixed Linux source emulation and independent full zero-bound closed form; exact finite positive-bound fraction enumeration. No C/HIA/native subject was executed.",
    source_fixture_git_blob:"c99361fab7bd3066ee51c45b05c689f2ffd3bf3a",
    reference_git_blob:"96e20f787dd4c1aa47b90b65e16a14cfb2577239",
    whole_original_ordinary_input_sequence:{encoding:"four unsigned little-endian 64-bit words per tuple in original fixture order",...identityData(inputBytes)},
    counts,first_source_predicted_old_oracle_failure:badMath[0],runtime_tuple_captured:false,
    zero_bound_old_math_cohort:zeroMath,old_math_cases:12784,old_math_candidates:517638,
    all_original_input_tuples_retained:true,all_original_rng_draws_and_masking_retained:true,
    planned_HIA_attempts:78128,planned_successes:77616,planned_short_refusals:512,
    whole_buffer_page_factor:78000,new_subject_calls:0};
}
