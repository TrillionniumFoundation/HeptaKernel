function reviewNativeWords(module,text){
 const need=(v,m)=>{if(!v)throw Error(module+": "+m);};
 const word=s=>{need(typeof s==="string"&&/^[0-9a-f]{16}$/.test(s),"u64 hexadecimal word");return BigInt("0x"+s);};
 const hex=n=>n.toString(16).padStart(16,"0"),mask=(1n<<64n)-1n;
 const gcd=(a,b)=>{while(b){const r=a%b;a=b;b=r;}return a;};
 const sqrt=n=>{let low=0n,high=1n<<32n;while(low+1n<high){const m=(low+high)/2n;if(m*m<=n)low=m;else high=m;}need(low*low<=n&&(low+1n)*(low+1n)>n,"floor-square inequalities");return low;};
 const pow=(base,n)=>{let r=1n;for(const bit of n.toString(2)){r=r*r&mask;if(bit==="1")r=r*base&mask;}return r;};
 const swap=(x,bits)=>{let r=0n;for(let j=0;j<bits/8;j++){r=r*256n+(x&255n);x>>=8n;}need(x===0n,"input width");return r;};
 const expected={swab:[3556,5,4],sqrt:[1775,1,3],gcd:[2499,2,3],pow:[2531,1,3]}[module];
 need(expected&&text.endsWith("\n"),"known suite and complete EOF");
 const rows=text.slice(0,-1).split("\n").map(line=>JSON.parse(line));const summary=rows.pop();
 need(rows.length===expected[0]&&summary.hia_calls===expected[0]&&summary.reference_calls===expected[0]*expected[1]
      &&summary.status==="NATIVE_ABI_PASS"&&summary.data_model==="LP64"
      &&summary.kernel_runtime_qualified===false&&summary.ILP32_native_ABI_qualified===false,"exact native summary");
 let negatives=0;const controls=[],widths={},inputs=new Set();
 for(let i=0;i<rows.length;i++){
  const row=rows[i];need(row.index===i+1&&(row.kind==="case"||row.kind==="negative"),"ordered complete cases");
  let want,wrong;
  if(module==="swab"){
   need(row.bits===32||row.bits===64,"permutation width");const x=word(row.x);want=swap(x,row.bits);widths[row.bits]=(widths[row.bits]||0)+1;
   if(row.fault==="identity")wrong=x;
   else if(row.fault==="half_rotation"){const half=BigInt(row.bits/2),limit=(1n<<BigInt(row.bits))-1n;wrong=((x<<half)|(x>>half))&limit;}
   inputs.add(row.bits+":"+row.x);
  }else{
   const a=word(row.a),b=word(row.b);inputs.add(row.a+":"+row.b);
   if(module==="gcd"){
    want=gcd(a,b);
    if(row.fault==="and_instead_of_or_for_zero")wrong=a&b;
    else if(row.fault==="lcm_instead_of_gcd")wrong=a/want*b;
    else if(row.fault==="truncate_to_u32")wrong=want&0xffffffffn;
   }else if(module==="sqrt"){
    need(b===0n,"sqrt unused argument");want=sqrt(a);
    if(row.fault==="identity_instead_of_sqrt")wrong=a;
    else if(row.fault==="ceil_instead_of_floor")wrong=want*want===a?want:want+1n;
    else if(row.fault==="truncate_input_to_u32")wrong=sqrt(a&0xffffffffn);
   }else{
    need(b<=0xffffffffn,"u32 exponent");want=pow(a,b);
    if(row.fault==="zero_instead_of_empty_product")wrong=0n;
    else if(row.fault==="truncate_base_to_u32")wrong=pow(a&0xffffffffn,b);
    else if(row.fault==="double_instead_of_square")wrong=2n*a&mask;
   }
  }
  need(word(row.hia)===want&&word(row.oracle)===want,"HIA and supplied oracle equal independent mathematics");
  need(Array.isArray(row.linux)&&row.linux.length===expected[1]&&row.linux.every(x=>word(x)===want),"every original C route");
  if(row.kind==="negative"){need(typeof wrong==="bigint"&&word(row.mutant)===wrong&&wrong!==want,"exact detected mutant");negatives++;controls.push({index:row.index,bits:row.bits??64,fault:row.fault,expected:hex(want),wrong:hex(wrong)});}
  else need(row.fault===null&&row.mutant===null,"ordinary case without mutation");
 }
 need(negatives===expected[2],"all negative controls");
 if(module==="swab")need(widths[32]===1234&&widths[64]===2322&&summary.regular32===1232&&summary.regular64===2320,"full width counts");
 else need(summary.regular_cases===expected[0]-negatives&&summary.negative_controls_detected===negatives,"ordinary count");
 return {status:"ALL_ORIGINAL_NATIVE_ROWS_INDEPENDENTLY_CHECKED",module,checked_rows:rows.length,HIA_calls:rows.length,C_calls:rows.length*expected[1],negative_controls:controls,width_counts:widths,distinct_inputs:inputs.size,raw_summary:summary,
         method:"BigInt Euclidean remainder, binary-search floor square root, left-to-right modular exponentiation or independent byte permutation; original u64 hex strings only.",
         actual_native_or_solver_reruns:0,fixture_sequence_generator_reconstructed:false,scope:"Independent saved-row arithmetic checks. Original fixture completeness and binary entry identity remain original workflow and archive obligations."};
}