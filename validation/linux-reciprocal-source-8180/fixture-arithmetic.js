"use strict";
/* Authored finite arithmetic data only; does not load, interpret, compile or call HIA/C. */
function buildReciprocalFixtureData() {
 const B=1n<<32n,M=B-1n,U64=1n<<64n;
 const need=(v,s)=>{if(!v)throw Error(s);};
 const boundary=[0n,1n,2n,3n,7n,15n,16n,255n,256n,65535n,65536n,
  0x7fffffffn,0x80000000n,0xfffffffdn,0xfffffffen,M];
 const cg=Array(6).fill(0),dg=Array(6).fill(0),lengths=Array(33).fill(0);
 let constructors=0,divisions=0,fingerprint=14695981039346656037n;
 let active=null,largestNumerator=0n,largestProduct=0n,largestCorrection=0n;
 const special={divisor_one:0,power_of_two:0,length_32:0,dividend_zero:0,dividend_maximum:0,quotient_zero:0,exact_divisions:0};
 function fold(x){for(let k=0;k<8;k++){fingerprint=BigInt.asUintN(64,(fingerprint^(x&255n))*1099511628211n);x>>=8n;}}
 function descriptor(d){
  need(d>=1n&&d<=M,"positive u32 divisor");
  const l=d===1n?0:(d-1n).toString(2).length,power=1n<<BigInt(l);
  const numerator=B*(power-d),m=numerator/d+1n,K=B*power,wideMagic=K/d+1n;
  need(l>=0&&l<=32&&power>=d&&numerator>=0n&&numerator<U64,"constructor bounds");
  need(m>=1n&&m<B&&wideMagic===B+m,"independent magic identity");
  const sh1=l===0?0n:1n,sh2=l===0?0n:BigInt(l-1),packed=m|(sh1<<32n)|(sh2<<40n);
  need(packed>>48n===0n,"zero packed high bits");
  const error=wideMagic*d-K;need(error>0n&&error<=d,"reciprocal error interval");
  return {d,l,power,numerator,m,K,wideMagic,error,sh1,sh2,packed};
 }
 function begin(group,d){
  active={group,...descriptor(d)};
  constructors++;cg[group]++;lengths[active.l]++;
  if(d===1n)special.divisor_one++;
  if((d&(d-1n))===0n)special.power_of_two++;
  if(active.l===32)special.length_32++;
  if(active.numerator>largestNumerator)largestNumerator=active.numerator;
  fold(BigInt(group));fold(d);fold(active.packed);
 }
 function one(group,a){
  need(active&&active.group===group&&a>=0n&&a<=M,"active fixture domain");
  const r=active,product=a*r.m,t=product/B,difference=a-t;
  const correction=difference>>r.sh1,corrected=t+correction;
  const modeled=corrected>>r.sh2,expected=a/r.d;
  need(product<U64&&t<=a&&difference>=0n&&corrected<B,"fast arithmetic bounds");
  need(a*r.error<r.K,"full-domain rounding error instance");
  need(modeled===expected,"reciprocal versus direct division");
  need(expected*r.d<=a&&a<(expected+1n)*r.d,"direct interval");
  if(product>largestProduct)largestProduct=product;
  if(corrected>largestCorrection)largestCorrection=corrected;
  if(a===0n)special.dividend_zero++;
  if(a===M)special.dividend_maximum++;
  if(expected===0n)special.quotient_zero++;
  if(a%r.d===0n)special.exact_divisions++;
  divisions++;dg[group]++;fold(a);fold(expected);
 }
 for(let d=1n;d<=255n;d++){begin(0,d);for(let a=0n;a<=255n;a++)one(0,a);}
 for(let bit=0;bit<32;bit++)for(let delta=-1n;delta<=1n;delta++){
  const d=(1n<<BigInt(bit))+delta;if(d<1n||d>M)continue;
  begin(1,d);for(const a of boundary)one(1,a);
 }
 for(let d=1n;d<=4095n;d++){
  begin(2,d);const top=(M/d)*d;
  for(const a of [d-1n,d,d+1n,top-1n,top,M])one(2,a);
 }
 let state=0x6d2b79f5n;
 function random(){state=BigInt.asUintN(32,state^(state<<13n));state=BigInt.asUintN(32,state^(state>>17n));state=BigInt.asUintN(32,state^(state<<5n));return state;}
 for(let k=0;k<4096;k++){const d=random()||1n;begin(3,d);for(let j=0;j<8;j++)one(3,random());}
 for(let k=0n;k<4096n;k++){const d=M-k;begin(4,d);for(const a of [0n,d-1n,d,M])one(4,a);}
 for(let bit=0;bit<32;bit++){begin(5,1n<<BigInt(bit));for(let a=0n;a<4096n;a++)one(5,a);}
 need(constructors===12669&&divisions===271594,"complete case counts");
 const expectedCG=[255,95,4095,4096,4096,32],expectedDG=[65280,1520,24570,32768,16384,131072];
 need(cg.every((v,k)=>v===expectedCG[k])&&dg.every((v,k)=>v===expectedDG[k]),"complete groups");
 const controls=[
  {name:"missing-multiplier-increment",a:3n,d:3n,wrong:0n},
  {name:"omit-additive-correction",a:3n,d:3n,wrong:0n},
  {name:"swap-shift-fields",a:10n,d:5n,wrong:3n},
  {name:"single-word-low-product",a:3n,d:3n,wrong:0n},
  {name:"truncate-divisor-to-u16",a:65537n,d:65537n,wrong:65537n},
  {name:"round-up-instead-of-floor",a:4n,d:3n,wrong:2n},
  {name:"identity-divisor-half-shift",a:1n,d:1n,wrong:0n}
 ].map(x=>{const expected=x.a/x.d;need(expected!==x.wrong,"ineffective wrong-result control");
  return{name:x.name,a:x.a.toString(),d:x.d.toString(),expected:expected.toString(),wrong:x.wrong.toString()};});
 const summary={schema:"heptakernel.linux-reciprocal-native.v1",status:"NATIVE_NUMERIC_PASS",
  constructor_calls:constructors,divide_calls:divisions,hia_calls:constructors+divisions,
  linux_constructor_calls:constructors,linux_divide_calls:divisions,
  descriptor_oracle_checks:constructors,division_oracle_checks:divisions,interval_checks:2*divisions,
  constructor_groups:cg,divide_groups:dg,fingerprint:fingerprint.toString(16).padStart(16,"0")};
 return{status:"AUTHORED_ARITHMETIC_DATA_PASS",expected_native_summary:summary,
  expected_stdout:JSON.stringify(summary)+"\n",length_histogram:lengths,special_counts:special,
  maximum_constructor_numerator:largestNumerator.toString(),maximum_fast_product:largestProduct.toString(),
  maximum_corrected:largestCorrection.toString(),final_random_state:state.toString(16).padStart(8,"0"),
  negative_arithmetic_controls:controls,compiler_calls:0,GCC_calls:0,HIA_execution:0,C_execution:0,
  native_execution:0,guest_execution:0,model_only:true};
}
