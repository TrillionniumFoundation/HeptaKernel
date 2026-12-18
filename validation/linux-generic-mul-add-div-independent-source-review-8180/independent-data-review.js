"use strict";
/*
Independent pure-data peer review. No compiler, candidate HIA/C, interpreter,
native or guest is invoked. The author model is never loaded or evaluated.
Inputs: full frozen fixture, stdout, plan, reference relation and upstream texts.
Result arithmetic uses BigInt direct division. Carry counts use independently
divided numerator prefixes, not the candidate's limb or shift/subtract algorithm.
*/
function independentMulDivReview(input) {
 const B=1n<<64n,M=B-1n,H=B>>1n,L=1n<<32n;
 const need=(v,s)=>{if(!v)throw Error(s);},hex=v=>v.toString(16).padStart(16,"0");
 const C=input.fixture,P=input.plan,R=input.relation;
 need(identity(input.source).git_blob==="40d056270374ff1eadb3d8c08ffea7101d7bfa60","source pin");
 need(identity(C).git_blob==="92974da88dc3ba705fca7c8ca18f7878a1134cce","fixture pin");
 need(identity(input.reference).git_blob==="56eb137e73e527d1a86746834560b1cbbdab1f71","reference pin");
 const bodyChecks=[];
 for(const f of R.original_functions){
  const original=input.upstream[f.original.path],body=f.complete_function;
  need(identity(original).git_blob===f.original.git_blob,"upstream whole pin");
  need(original.slice(f.original_utf8_offset,f.original_utf8_offset+body.length)===body,"whole original function");
  need(input.reference.slice(f.reference_utf8_offset,f.reference_utf8_offset+body.length)===body,"whole reference function");
  need(identity(body).git_blob===f.identity.git_blob,"body pin");
  bodyChecks.push({name:f.name,bytes:body.length,whole_original_equal:true});
 }
 need(R.whole_reference_segments.map(x=>x.text).join("")===input.reference,"whole header reconstruction");
 const table=R.original_test_table;
 need(input.upstream[table.source.path].slice(table.source_offset,table.source_offset+table.complete_table.length)===table.complete_table,"upstream table");
 need(C.slice(table.fixture_offset,table.fixture_offset+table.complete_table.length)===table.complete_table,"fixture table");
 function array(name){
  const match=new RegExp("static const uint64_t "+name+"\\[\\] = \\{([\\s\\S]*?)\\n\\};").exec(C);
  need(!!match,"C array "+name);
  return match[1].replace(/\s/g,"").split(",").filter(Boolean).map(s=>{
   if(s==="UINT64_MAX")return M;
   const m=/^UINT64_C\((0x[0-9a-f]+|[0-9]+)\)$/.exec(s);need(!!m,"array token");return BigInt(m[1]);
  });
 }
 const boundary=array("boundary"),limbs=array("limbs"),adds=array("addends");
 need(boundary.length===10&&limbs.length===6&&adds.length===5,"array lengths");
 const expectedLines=input.expected_stdout.split("\n");need(expectedLines.pop()==="","trailing newline");
 const rows=[],groups=Array(6).fill(0),branches={saturated:0,long_division:0,direct:0};
 const coverage={high_below_divisor:0,high_equal_divisor:0,high_above_divisor:0,
 high_divisor_minus_one:0,high_divisor_plus_one:0,add_carry:0,full_width_quotient:0,
 zero_quotient:0,division_carry_steps:0,division_subtract_steps:0,division_steps:0};
 let fingerprint=14695981039346656037n,count=0,normalMax=0,maxNumerator=0n;
 function fold(x){for(let k=0;k<8;k++){fingerprint=BigInt.asUintN(64,(fingerprint^(x&255n))*1099511628211n);x>>=8n;}}
 function one(group,a,b,c,d){
  for(const x of [a,b,c,d])need(x>=0n&&x<B,"u64 domain");need(d>0n,"positive divisor");
  const product=a*b,n=product+c,q=n/d,r=n%d,hi=n/B,saturated=q>=B,result=saturated?M:q;
  need(n<B*B&&q*d+r===n&&r>=0n&&r<d,"full-width Euclidean identity");
  need(saturated===(hi>=d),"saturation theorem");
  if(n>maxNumerator)maxNumerator=n;
  if(hi<d)coverage.high_below_divisor++;else if(hi===d)coverage.high_equal_divisor++;else coverage.high_above_divisor++;
  if(hi+1n===d)coverage.high_divisor_minus_one++;if(hi===d+1n)coverage.high_divisor_plus_one++;
  if(product%B+c>=B)coverage.add_carry++;
  if(result===M)coverage.full_width_quotient++;if(result===0n)coverage.zero_quotient++;
  if(!saturated&&q===M)normalMax++;
  if(saturated)branches.saturated++;
  else if(hi===0n)branches.direct++;
  else{
   branches.long_division++;
   for(let k=1;k<=64;k++){
    const before=n>>BigInt(65-k),after=n>>BigInt(64-k);
    const oldQ=before/d,newQ=after/d,oldR=before%d,newR=after%d,digit=newQ-2n*oldQ;
    need((digit===0n||digit===1n)&&newQ*d+newR===after&&newR<d&&newQ<(1n<<BigInt(k)),"independent prefix division");
    if(oldR>=H)coverage.division_carry_steps++;
    coverage.division_subtract_steps+=Number(digit);coverage.division_steps++;
   }
  }
  const line="CASE "+count+" "+group+" "+[a,b,c,d,result].map(hex).join(" ");
  need(expectedLines[count]===line,"whole expected row "+count);
  rows.push(line);groups[group]++;count++;[a,b,c,d,result].forEach(fold);return result;
 }
 for(let a=0n;a<8n;a++)for(let b=0n;b<8n;b++)for(let c=0n;c<8n;c++)for(let d=1n;d<=8n;d++)one(0,a,b,c,d);
 for(const a of boundary)for(const b of boundary)for(const c of boundary)for(const d of boundary)if(d!==0n)one(1,a,b,c,d);
 const adjacency={tuples:0,positive_high:0,high_above_one:0,high_below_maximum:0};
 for(const ah of limbs)for(const al of limbs)for(const bh of limbs)for(const bl of limbs){
  const a=ah*L+al,b=bh*L+bl;
  for(const c of adds){
   adjacency.tuples++;const hi=(a*b+c)/B;
   one(2,a,b,c,1n);one(2,a,b,c,M);
   if(hi>0n){one(2,a,b,c,hi);adjacency.positive_high++;}
   if(hi>1n){one(2,a,b,c,hi-1n);adjacency.high_above_one++;}
   if(hi<M){one(2,a,b,c,hi+1n);adjacency.high_below_maximum++;}
  }
 }
 for(let edge=0n;edge<3n;edge++)for(const d of boundary)if(d!==0n){
  const a=M-edge;for(const c of [0n,1n,d-1n,d])one(3,a,d,c,d);
  if(d<M)one(3,a,d,d+1n,d);one(3,a,d,M,d);
 }
 const seed=/static uint64_t random_state = UINT64_C\((0x[0-9a-f]+)\);/.exec(C);need(!!seed,"C seed");
 let state=BigInt(seed[1]);
 function random(){state=BigInt.asUintN(64,state^(state<<13n));state=BigInt.asUintN(64,state^(state>>7n));state=BigInt.asUintN(64,state^(state<<17n));return state;}
 for(let k=0;k<4096;k++){
  const a=random(),b=random(),c=random(),v=random(),hi=(a*b+c)/B,mode=k%4;
  const d=mode===0?(v|1n):mode===1?(hi<M?hi+1n:M):mode===2?(hi||1n):(hi>1n?hi-1n:1n);
  one(4,a,b,c,d);
 }
 const originalRows=[...table.complete_table.matchAll(/^\{\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*(0x[0-9a-f]+),\s*([01])\s*\},$/gm)];
 need(originalRows.length===28,"original 28 rows");
 for(const row of originalRows){
  const[a,b,d,value,up]=row.slice(1).map(BigInt);
  need(one(5,a,b,0n,d)===value,"original floor literal");
  need(one(5,a,b,d-1n,d)===value+up,"original ceiling literal");
 }
 need(count===47950&&groups.every((v,k)=>v===P.expected_native_summary.groups[k]),"complete group counts");
 need(Object.entries(coverage).every(([k,v])=>P.coverage[k]===v),"all coverage counters");
 need(Object.entries(branches).every(([k,v])=>P.branch_counts[k]===v),"all branch counters");
 need(normalMax===P.valid_result_M_without_saturation,"normal maximum count");
 const summary={schema:"heptakernel.linux-generic-mul-add-div-native.v1",status:"NATIVE_NUMERIC_PASS",
 cases:count,hia_calls:count,linux_reference_calls:count,wide_oracle_calls:count,groups,fingerprint:hex(fingerprint)};
 rows.push(JSON.stringify(summary));
 const reconstructed=rows.join("\n")+"\n";
 need(reconstructed===input.expected_stdout&&expectedLines.length===count+1,"full expected stdout and final summary");
 const outId=identity(reconstructed);
 for(const k of ["bytes","sha256","git_blob"])need(outId[k]===P.expected_stdout[k],"whole stdout identity "+k);
 for(const control of P.negative_controls){
  const[a,b,c,d]=["a","b","c","d"].map(k=>BigInt("0x"+control[k]));
  const q=(a*b+c)/d,result=q>=B?M:q;
  need(hex(result)===control.expected&&control.expected!==control.mutant,"negative arithmetic value");
 }
 const metadata=Array(352).fill(0);
 function word(offset,value){for(let k=0;k<8;k++)metadata[offset+k]=Number(BigInt(value)>>BigInt(8*k)&255n);}
 [..."HIALVW01"].forEach((x,i)=>metadata[i]=x.charCodeAt(0));
 word(8,1);word(16,1);word(24,320);
 const name="native_linux_generic_mul_u64_add_u64_div_u64";
 word(32,2);word(40,name.length);word(48,4);word(56,1);word(64,8);
 for(let k=0;k<4;k++)word(72+8*k,1);
 [...name].forEach((x,i)=>metadata[200+i]=x.charCodeAt(0));
 word(328,2);word(336,0);word(344,1);
 need(metadata.map(x=>x.toString(16).padStart(2,"0")).join("")+"\n"===input.expected_metadata_hex,"all 352 metadata bytes");
 return {schema:"heptakernel.generic-mul-add-div-independent-data.v1",status:"SOURCE_AND_INDEPENDENT_ARITHMETIC_DATA_PASS",
 input_source:identity(input.source),input_fixture:identity(C),input_reference:identity(input.reference),
 whole_original_functions:bodyChecks,whole_reference_reconstruction_equal:true,whole_original_table_rows:28,
 source_blocks:(input.source.match(/^block /gm)||[]).length,
 source_typed_operations:(input.source.match(/^  \w+:(?:u64|bool) = /gm)||[]).length,
 vectors:count,groups,branch_counts:branches,coverage,normal_exact_maximum:normalMax,
 adjacency_group_derivation:adjacency,maximum_numerator_observed:maxNumerator.toString(),
 final_random_state:hex(state),expected_stdout_identity:outId,whole_expected_stdout_equal:true,
 expected_native_summary:summary,summary_is_expected_only:true,negative_arithmetic_controls:P.negative_controls.length,
 expected_metadata_identity:binaryIdentity(metadata),compiler_calls:0,GCC_calls:0,native_entries:0,guest_entries:0,
 author_model_executed:false,candidate_HIA_or_C_executed:false,
 method:"Direct BigInt multiplication/addition/division and modulo. Independent division of full numerator prefixes derives retained carry and subtraction counts.",
 qualification_limit:"Finite expected-data checks plus separate manual source reasoning; no compiler, native, formal-solver, kernel or guest qualification. d=0 and x86 asm overflow equivalence excluded."};
}

function utf8(s){const a=[];for(const ch of s){const c=ch.codePointAt(0);if(c<128)a.push(c);else if(c<2048)a.push(192|c>>6,128|c&63);else if(c<65536)a.push(224|c>>12,128|c>>6&63,128|c&63);else a.push(240|c>>18,128|c>>12&63,128|c>>6&63,128|c&63);}return a;}
function pad(a){const b=Array.from(a),n=BigInt(b.length)*8n;b.push(128);while(b.length%64!==56)b.push(0);for(let i=7;i>=0;i--)b.push(Number(n>>BigInt(i*8)&255n));return b;}
function hx(x){return(x>>>0).toString(16).padStart(8,"0");}
function rol(x,n){return x<<n|x>>>(32-n);}
function ror(x,n){return x>>>n|x<<(32-n);}
function sha1(a){const b=pad(a),h=[0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0];for(let p=0;p<b.length;p+=64){const w=[];for(let i=0;i<16;i++){const j=p+i*4;w[i]=b[j]<<24|b[j+1]<<16|b[j+2]<<8|b[j+3];}for(let i=16;i<80;i++)w[i]=rol(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);let[A,B,C,D,E]=h;for(let i=0;i<80;i++){let f,k;if(i<20){f=B&C|~B&D;k=0x5a827999;}else if(i<40){f=B^C^D;k=0x6ed9eba1;}else if(i<60){f=B&C|B&D|C&D;k=0x8f1bbcdc;}else{f=B^C^D;k=0xca62c1d6;}const t=(rol(A,5)+f+E+k+w[i])|0;E=D;D=C;C=rol(B,30);B=A;A=t;}[A,B,C,D,E].forEach((x,i)=>h[i]=(h[i]+x)|0);}return h.map(hx).join("");}
function sha256(a){const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2],b=pad(a),h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];for(let p=0;p<b.length;p+=64){const w=[];for(let i=0;i<16;i++){const j=p+i*4;w[i]=b[j]<<24|b[j+1]<<16|b[j+2]<<8|b[j+3];}for(let i=16;i<64;i++){const x=w[i-15],y=w[i-2];w[i]=(w[i-16]+(ror(x,7)^ror(x,18)^x>>>3)+w[i-7]+(ror(y,17)^ror(y,19)^y>>>10))|0;}let[A,B,C,D,E,F,G,H]=h;for(let i=0;i<64;i++){const t1=(H+(ror(E,6)^ror(E,11)^ror(E,25))+(E&F^~E&G)+K[i]+w[i])|0,t2=((ror(A,2)^ror(A,13)^ror(A,22))+(A&B^A&C^B&C))|0;H=G;G=F;F=E;E=(D+t1)|0;D=C;C=B;B=A;A=(t1+t2)|0;}[A,B,C,D,E,F,G,H].forEach((x,i)=>h[i]=(h[i]+x)|0);}return h.map(hx).join("");}
function binaryIdentity(a){return{bytes:a.length,sha256:sha256(a),git_blob:sha1([...utf8("blob "+a.length+"\0"),...a])};}
function identity(s){return binaryIdentity(utf8(s));}
