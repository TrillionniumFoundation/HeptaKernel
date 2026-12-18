function verifyByteFixtureExpectations(plan,rowsRaw,stdoutRaw,controlsRaw,oracle,u){
 const need=(x,m)=>{if(!x)throw Error(m);},id=s=>u.identityData(u.utf8Data(s)),B=4294967296n,M=1n<<64n,FNV=1099511628211n,OFFSET=14695981039346656037n;
 need(plan.lengths.length===72&&plan.seeds.length===8&&plan.patterns.length===7,"finite dimensions");
 const byte=(pattern,i,n,seed)=>{
  const k=BigInt(i),s=BigInt(seed);
  if(pattern===0)return 0;if(pattern===1)return 255;if(pattern===2)return i%256;
  if(pattern===3)return i%2?85:170;if(pattern===4)return 2**(i%8);
  if(pattern===5)return Number(((3735928559n^((k+1n)*2654435769n%B))/(2n**BigInt(8*(i%4))))%256n);
  let x=s^((BigInt(n)+1n)*2654435769n%B)^((k+1n)*2246822507n%B);
  x=x^((x*8192n)%B);x=x^(x/131072n);x=x^((x*32n)%B);return Number(x%256n);
 };
 const feed=(fp,v,width)=>{for(let k=0;k<width;k++){fp=(fp^(v%256n))*FNV%M;v/=256n;}return fp;};
 let fingerprint=OFFSET,calls=0,ordinary=0,short=0,huge=0,ffiZero=0,ffiShort=0,referenceBytes=0,mixGroups=0,positive=0;
 const record=v=>{fingerprint=feed(fingerprint,BigInt(v),8);calls++;};
 const rows=[],lines=[];
 for(const n of plan.lengths)for(const seed of plan.seeds)for(let pattern=0;pattern<7;pattern++){
  const data=Uint8Array.from({length:n},(_,i)=>byte(pattern,i,n,seed));let inputFp=OFFSET;
  for(const octet of data)inputFp=feed(inputFp,BigInt(octet),1);
  const hash=Number(oracle.hashBytes(data,BigInt(seed))),index=rows.length;
  rows.push({id:index,length:n,seed,pattern,hash,input_fingerprint:inputFp.toString(16).padStart(16,"0")});
  lines.push("CASE "+String(index).padStart(4,"0")+" "+n+" "+seed.toString(16).padStart(8,"0")+" "+pattern+" "+hash.toString(16).padStart(8,"0")+" "+inputFp.toString(16).padStart(16,"0"));
  referenceBytes+=n;
  for(let layout=0;layout<3;layout++)for(let extra=0;extra<2;extra++){record(hash);ordinary++;}
  if(n){positive++;mixGroups+=Math.floor((n-1)/12);for(let layout=0;layout<3;layout++)for(let cut=0;cut<3;cut++){record(B);short++;}}
 }
 need(JSON.stringify(rows,null,2)+"\n"===rowsRaw,"every numeric row and complete JSON bytes");
 for(const n of plan.huge_lengths)for(const seed of plan.huge_seeds)for(let layout=0;layout<3;layout++)for(const extent of plan.huge_extents){
  need(extent<n&&extent<=128,"huge short domain");record(B);huge++;
 }
 for(const seed of plan.seeds)for(const claimed of plan.ffi_zero_claimed_extents){record(oracle.norm(3735928559n+BigInt(seed)));ffiZero++;}
 for(const n of plan.ffi_short_lengths)for(const seed of [0,4294967295])for(const extent of plan.ffi_short_extents){need(extent<n,"FFI short domain");record(B);ffiShort++;}
 const summary={schema:"heptakernel.linux-jhash-checked-native.v1",status:"NATIVE_REFERENCE_ORACLE_PASS",vectors:rows.length,ordinary_returns:ordinary,short_returns:short,huge_short_returns:huge,ffi_zero_returns:ffiZero,ffi_short_returns:ffiShort,HIA_returns:calls,Linux_reference_calls:rows.length+8,bit_oracle_checks:rows.length,negative_controls:8,reference_bytes:referenceBytes,source_bytes_compared:(ordinary+short+huge)*8192,source_capacity:8192,page_size:4096,fingerprint:fingerprint.toString(16).padStart(16,"0")};
 need(JSON.stringify(summary)===JSON.stringify(plan.summary),"entire planned summary");
 need(mixGroups===plan.mix_groups_per_reference&&positive===plan.positive_finals_per_reference,"prefix/final counts");
 const stdout=lines.join("\n")+"\n"+JSON.stringify(summary)+"\n";need(stdout===stdoutRaw,"whole CASE and summary stdout");

 const controls=[],add=(name,good,bad)=>{need(good!==bad,"negative control distinguishes");controls.push({name,correct:Number(good),wrong:Number(bad)});};
 const init=oracle.norm(3735928559n),empty=new Uint8Array();
 add("final-on-zero",oracle.hashBytes(empty,0n),oracle.final([init,init,init]));
 const twelve=Uint8Array.from({length:12},(_,i)=>i),i12=oracle.norm(3735928559n+12n);
 add("mix-at-twelve-instead-of-final-tail",oracle.hashBytes(twelve,0n),oracle.mix([i12+0x03020100n,i12+0x07060504n,i12+0x0b0a0908n])[2]);
 const all13=[];for(const word of [0x01020304n,0xa1b2c3d4n,0x10203040n,1n])for(let j=0;j<4;j++)all13.push(Number(word/(256n**BigInt(j))%256n));
 const thirteen=Uint8Array.from(all13.slice(0,13)),seed13=0x13579bdfn,good13=oracle.hashBytes(thirteen,seed13);
 add("four-times-byte-length-in-initialization",good13,oracle.hashBytes(thirteen,seed13+39n));
 add("ignored-seed",good13,oracle.hashBytes(thirteen,0n));
 const opposite=thirteen.slice();for(let j=0;j<12;j+=4)opposite.set(thirteen.slice(j,j+4).reverse(),j);
 add("big-endian-prefix-word-decoding",good13,oracle.hashBytes(opposite,seed13));
 add("omitted-one-byte-final",oracle.hashBytes(thirteen.slice(0,1),seed13),oracle.norm(3735928559n+1n+seed13));
 const goodZero=oracle.hashBytes(empty,0x21524111n),badHigh=goodZero|B;
 need(goodZero===0n&&badHigh!==goodZero&&(badHigh%B)===goodZero,"high-half negative");
 controls.push({name:"high-half-success-corruption",correct:String(goodZero),wrong:String(badHigh),witness:{length:0,seed:559038737},full_u64_comparison_required:true});
 const bytesNeeded=13,incorrectWords=Math.floor(13/4),available=3;
 need(bytesNeeded>available&&incorrectWords<=available,"wrong extent negative");
 controls.push({name:"byte-length-treated-as-word-array-extent",correct_required:String(bytesNeeded),wrong_required:String(incorrectWords),witness:{length:13,available},correct_short:true,wrong_short:false});
 need(JSON.stringify(controls,null,2)+"\n"===controlsRaw,"all eight negative-control values and whole JSON");
 return {schema:"heptakernel.byte-jhash-independent-fixture-math.v1",status:"INDEPENDENT_MATHEMATICAL_EXPECTATIONS_PASS_NOT_C_EXECUTION",vectors:rows.length,complete_rows:id(rowsRaw),complete_stdout:id(stdout),complete_controls:id(controlsRaw),negative_controls:controls,expected_summary:summary,reference_mix_groups:mixGroups,positive_finals:positive,first_row:rows[0],last_row:rows[rows.length-1],author_numeric_method_read:false,author_numeric_method_executed:false,candidate_source_interpreted:false,compiler_calls:0,C_calls:0,native_calls:0,guest_calls:0};
}
