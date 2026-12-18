"use strict";
/* Authored arithmetic data only. Never imports, compiles, interprets, or calls HIA. */
function buildGenericMulAddDivFixture(linuxTestSource) {
  const M = (1n << 64n) - 1n, B = 1n << 32n, L = B - 1n;
  const boundary = [0n,1n,2n,L,B,B+1n,(1n<<63n)-1n,1n<<63n,M-1n,M];
  const limbs = [0n,1n,0x7fffffffn,0x80000000n,0xfffffffen,0xffffffffn];
  const addends = [0n,1n,L,B,M];
  const hex = x => x.toString(16).padStart(16,"0");
  const need = (x,s) => {if(!x) throw new Error(s);};
  const rows=[], groups=Array(6).fill(0), branch={direct:0,saturated:0,long:0};
  const domain={high_below_divisor:0,high_equal_divisor:0,high_above_divisor:0,
                high_divisor_minus_one:0,high_divisor_plus_one:0,
                add_carry:0,full_width_quotient:0,zero_quotient:0,
                division_carry_steps:0,division_subtract_steps:0,division_steps:0};
  let fingerprint=14695981039346656037n;
  function fold(x) {
    for(let k=0;k<8;k++){fingerprint=((fingerprint^(x&255n))*1099511628211n)&M;x>>=8n;}
  }
  function wide(a,b,c) {
    const a0=a&L,a1=a>>32n,b0=b&L,b1=b>>32n;
    const w0=a0*b0, t=a1*b0+(w0>>32n), w1=(t&L)+a0*b1;
    need(w0<=M&&t<=M&&w1<=M,"limb intermediate overflow");
    const h=a1*b1+(t>>32n)+(w1>>32n);
    const l=((w1<<32n)|(w0&L))&M;
    need(h<M&&((h<<64n)|l)===a*b,"wide product identity");
    const lo=(l+c)&M,carry=lo<l?1n:0n,hi=h+carry;
    need(hi<=M&&((hi<<64n)|lo)===a*b+c,"wide add identity");
    return {hi,lo,carry};
  }
  function model(a,b,c,d) {
    need(d>0n&&d<=M,"model divisor domain");
    const w=wide(a,b,c);
    if(w.hi>=d)return {result:M,kind:"saturated",w,steps:0,subtractions:0,carries:0};
    if(w.hi===0n)return {result:w.lo/d,kind:"direct",w,steps:0,subtractions:0,carries:0};
    let rem=w.hi,low=w.lo,q=0n,subtractions=0,carries=0;
    for(let k=1;k<=64;k++){
      const bit=low>>63n,carry=rem>>63n,u=((rem<<1n)|bit)&M;
      low=(low<<1n)&M;q=(q<<1n)&M;
      if(carry!==0n||u>=d){rem=(u-d)&M;q+=1n;subtractions++;}else rem=u;
      if(carry)carries++;
      const partial=(w.hi<<BigInt(k))+(w.lo>>BigInt(64-k));
      need(partial===q*d+rem&&rem>=0n&&rem<d&&q<(1n<<BigInt(k)),"division invariant");
    }
    return {result:q,kind:"long",w,steps:64,subtractions,carries};
  }
  function add(group,a,b,c,d) {
    for(const x of [a,b,c,d])need(x>=0n&&x<=M,"u64 input");
    need(d!==0n,"zero divisor excluded");
    const n=a*b+c,raw=n/d,expected=raw>M?M:raw,check=model(a,b,c,d);
    need(n<(1n<<128n)&&check.result===expected,"model and unbounded oracle differ");
    const index=rows.length;
    rows.push({index,group,a:hex(a),b:hex(b),c:hex(c),d:hex(d),expected:hex(expected)});
    groups[group]++;branch[check.kind]++;
    const hi=check.w.hi;
    if(hi<d)domain.high_below_divisor++;else if(hi===d)domain.high_equal_divisor++;else domain.high_above_divisor++;
    if(hi+1n===d)domain.high_divisor_minus_one++;
    if(hi===d+1n)domain.high_divisor_plus_one++;
    if(check.w.carry)domain.add_carry++;
    if(expected===M)domain.full_width_quotient++;
    if(expected===0n)domain.zero_quotient++;
    domain.division_steps+=check.steps;
    domain.division_carry_steps+=check.carries;
    domain.division_subtract_steps+=check.subtractions;
    for(const x of [a,b,c,d,expected])fold(x);
    return expected;
  }
  for(let a=0n;a<8n;a++)for(let b=0n;b<8n;b++)for(let c=0n;c<8n;c++)for(let d=1n;d<=8n;d++)add(0,a,b,c,d);
  for(const a of boundary)for(const b of boundary)for(const c of boundary)for(const d of boundary)if(d)add(1,a,b,c,d);
  for(const ah of limbs)for(const al of limbs)for(const bh of limbs)for(const bl of limbs){
    const a=(ah<<32n)|al,b=(bh<<32n)|bl;
    for(const c of addends){
      const hi=(a*b+c)>>64n;
      add(2,a,b,c,1n);add(2,a,b,c,M);
      if(hi>0n)add(2,a,b,c,hi);
      if(hi>1n)add(2,a,b,c,hi-1n);
      if(hi<M)add(2,a,b,c,hi+1n);
    }
  }
  for(const a of [M,M-1n,M-2n])for(const d of boundary)if(d){
    for(const c of [0n,1n,d-1n,d])add(3,a,d,c,d);
    if(d<M)add(3,a,d,d+1n,d);
    add(3,a,d,M,d);
  }
  let randomState=0x243f6a8885a308d3n;
  function next(){randomState^=(randomState<<13n)&M;randomState^=randomState>>7n;randomState^=(randomState<<17n)&M;return randomState&=M;}
  for(let k=0;k<4096;k++){
    const a=next(),b=next(),c=next(),r=next(),hi=(a*b+c)>>64n;
    const d=(k&3)===0?(r|1n):(k&3)===1?(hi<M?hi+1n:M):(k&3)===2?(hi?hi:1n):(hi>1n?hi-1n:1n);
    add(4,a,b,c,d);
  }
  const tableStart=linuxTestSource.indexOf("static test_params test_values[] = {");
  const tableEnd=linuxTestSource.indexOf("\n};",tableStart);
  need(tableStart>=0&&tableEnd>tableStart,"complete pinned test table");
  const table=linuxTestSource.slice(tableStart,tableEnd+3);
  const matches=[...table.matchAll(/^\{\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*([01])\s*\},$/gm)];
  need(matches.length===28,"Linux test count");
  for(const m of matches){
    const [a,b,d,result,roundUp]=m.slice(1).map(BigInt);
    need(add(5,a,b,0n,d)===result,"Linux floor literal");
    need(add(5,a,b,d-1n,d)===result+roundUp,"Linux roundup literal");
  }
  const controls=[
    {name:"low-product-only",a:M,b:M,c:0n,d:M,mutant:(((M*M)&M)/M)},
    {name:"omit-add-carry",a:M,b:1n,c:1n,d:2n,mutant:0n},
    {name:"overflow-wrap",a:M,b:M,c:M,d:1n,mutant:((M*M+M)&M)},
    {name:"strict-overflow-test",a:1n<<63n,b:2n,c:0n,d:1n,mutant:0n},
    {name:"premature-high-plus-one-saturation",a:M,b:1n,c:0n,d:2n,mutant:M},
    {name:"round-up-instead-of-floor",a:3n,b:3n,c:1n,d:3n,mutant:4n},
    {name:"wrong-cross-limb",a:B,b:B,c:0n,d:B,mutant:0n},
    {name:"drop-addend",a:0n,b:0n,c:M,d:1n,mutant:0n}
  ].map(x=>{
    const n=x.a*x.b+x.c,q=n/x.d,expected=q>M?M:q;
    need(x.mutant!==expected,"ineffective negative control");
    return {name:x.name,a:hex(x.a),b:hex(x.b),c:hex(x.c),d:hex(x.d),expected:hex(expected),mutant:hex(x.mutant)};
  });
  const summary={schema:"heptakernel.linux-generic-mul-add-div-native.v1",status:"NATIVE_NUMERIC_PASS",
    cases:rows.length,hia_calls:rows.length,linux_reference_calls:rows.length,wide_oracle_calls:rows.length,
    groups,fingerprint:hex(fingerprint)};
  const stdout=rows.map(r=>"CASE "+r.index+" "+r.group+" "+r.a+" "+r.b+" "+r.c+" "+r.d+" "+r.expected+"\n").join("")+JSON.stringify(summary)+"\n";
  return {rows,stdout,summary,domain,negative_controls:controls,linux_test_table:table,
    zero_divisor_cases:0,model_only:true,compiler_executions:0,C_executions:0,HIA_executions:0};
}
