function replacementMutantPlans(module,math) {
 const rows=[],M=(1n<<64n)-1n,hex=a=>Array.from(a,x=>x.toString(16).padStart(2,"0")).join("");
 for(const W of [32,64]){
  const unit=W/8,entry="native_linux_bitmap_replace"+W+"_v1",start=module.indexOf("fn "+entry+"("),stop=module.indexOf("\nend\n",start)+5,fn=module.slice(start,stop);
  const plans=[
   ["arena-cap", 'start_v_cap:usize = const() {"value":16384}', 'start_v_cap:usize = const() {"value":16383}', {length:16384,count:1}],
   ["full-width-count",'count_v_mask:u64 = const() {"value":4294967295}','count_v_mask:u64 = const() {"value":18446744073709551615}',{count:4294967297n}],
   ["bit-cap",'bit_cap_v_cap:u64 = const() {"value":32768}','bit_cap_v_cap:u64 = const() {"value":32767}',{length:4096,offsets:[0,0,0,0],count:32768}],
   ["offset-shift31",'decode_v_shift:u64 = const() {"value":32}','decode_v_shift:u64 = const() {"value":31}',{}],
   ["destination-low-lost","decode_v_d:u64 = bit.and(decode_dst_old,decode_v_mask)","decode_v_d:u64 = int.shr.checked(decode_dst_old,decode_v_shift)",{}],
   ["old-high-lost","decode_v_o:u64 = int.shr.checked(decode_dst_old,decode_v_shift)","decode_v_o:u64 = bit.and(decode_dst_old,decode_v_mask)",{}],
   ["new-low-lost","decode_v_n:u64 = bit.and(decode_new_mask,decode_v_mask)","decode_v_n:u64 = int.shr.checked(decode_new_mask,decode_v_shift)",{}],
   ["mask-high-lost","decode_v_m:u64 = int.shr.checked(decode_new_mask,decode_v_shift)","decode_v_m:u64 = bit.and(decode_new_mask,decode_v_mask)",{}],
   ["round-down",'layout_v_round:u64 = const() {"value":'+(W-1)+'}','layout_v_round:u64 = const() {"value":0}',{}],
   ["wrong-word-shift",'layout_v_log:u64 = const() {"value":'+(W===32?5:6)+'}','layout_v_log:u64 = const() {"value":'+(W===32?6:7)+'}',{}],
   ["double-prefix",'layout_v_unit:u64 = const() {"value":'+unit+'}','layout_v_unit:u64 = const() {"value":'+(2*unit)+'}',{}],
   ...["dst","old","new","mask"].map((n,i)=>[n+"-strict-extent",n+"_extent_v_ok:bool = compare.le("+n+"_extent_extent,"+n+"_extent_v_left)",n+"_extent_v_ok:bool = compare.lt("+n+"_extent_extent,"+n+"_extent_v_left)",{count:1,offsets:[0,0,0,0].map((v,j)=>i===j?128-unit:v)}]),
   ["nonzero-treated-empty","count_v_empty:bool = compare.eq(count_v_nbits,count_v_zero)","count_v_empty:bool = compare.ne(count_v_nbits,count_v_zero)",{}],
   ["lane0-inverted-mask-lost","read0_v_inverse:u8 = bit.not(read0_v_mask)",'read0_v_inverse:u8 = int.cast(read0_v_mask) {"mode":"wrap"}',{}],
   ["lane0-keep-or","read0_v_kept:u8 = bit.and(read0_v_old,read0_v_inverse)","read0_v_kept:u8 = bit.or(read0_v_old,read0_v_inverse)",{}],
   ["lane0-new-or","read0_v_replaced:u8 = bit.and(read0_v_new,read0_v_mask)","read0_v_replaced:u8 = bit.or(read0_v_new,read0_v_mask)",{}],
   ["lane0-result-and","read0_v_result:u8 = bit.or(read0_v_kept,read0_v_replaced)","read0_v_result:u8 = bit.and(read0_v_kept,read0_v_replaced)",{}],
   ...[1,2,3].map(i=>["lane"+i+"-inverted-mask-lost","read"+i+"_v_inverse:u8 = bit.not(read"+i+"_v_mask)",'read'+i+'_v_inverse:u8 = int.cast(read'+i+'_v_mask) {"mode":"wrap"}',{}]),
   ["wrong-first-result-byte","_ = buffer.store(write0_a,write0_d,write0_q0)","_ = buffer.store(write0_a,write0_d,write0_q1)",{}]
  ];
  if(plans.length!==24)throw Error("24 normal mutants");
  for(const [kind,old,newText,config] of plans){
   if(fn.split(old).length!==2)throw Error("unique scoped mutation "+kind);
   let chosen=null;
   for(let seed=1;seed<=255&&!chosen;seed++){
    const length=config.length||128,[d,o,n,m]=config.offsets||[0,24,48,72],count=BigInt(config.count??(W+1)),pdo=BigInt(d)|(BigInt(o)<<32n),pnm=BigInt(n)|(BigInt(m)<<32n),before=math.replacePattern(length,seed),good=math.replaceWordFormula(W,before,pdo,pnm,count);
    let f=math.bitmapReplaceFacts(W,length,pdo,pnm,count),a=Uint8Array.from(before),status=0n;
    if(kind==="arena-cap"&&length>16383||kind==="full-width-count"&&count>32768n||kind==="bit-cap"&&f.nb>32767||kind.endsWith("-strict-extent"))status=M-21n;
    else if(kind==="nonzero-treated-empty"){}
    else{
      f={...f};
      if(kind==="offset-shift31"){f.o=Number(pdo>>31n);f.m=Number(pnm>>31n);}
      if(kind==="destination-low-lost")f.d=f.o;
      if(kind==="old-high-lost")f.o=f.d;
      if(kind==="new-low-lost")f.n=f.m;
      if(kind==="mask-high-lost")f.m=f.n;
      if(kind==="round-down")f.extent=Math.floor(f.nb/W)*unit;
      if(kind==="wrong-word-shift")f.extent=Math.floor((f.nb+W-1)/(2*W))*unit;
      if(kind==="double-prefix")f.extent*=2;
      if([f.d,f.o,f.n,f.m].some(at=>at>length||f.extent>length-at))status=M-21n;
      else for(let r=0;r<f.extent;r+=unit){const values=[];
        for(let j=0;j<unit;j++){const old=a[f.o+r+j],fresh=a[f.n+r+j],mask=a[f.m+r+j];let inverse=255^mask,kept,replaced,value;
          if(kind==="lane"+j+"-inverted-mask-lost")inverse=mask;
          kept=(kind==="lane0-keep-or"&&j===0)?old|inverse:old&inverse;
          replaced=(kind==="lane0-new-or"&&j===0)?fresh|mask:fresh&mask;
          value=(kind==="lane0-result-and"&&j===0)?kept&replaced:kept|replaced;values.push(value);}
        if(kind==="wrong-first-result-byte")values[0]=values[1];
        for(let j=0;j<unit;j++)a[f.d+r+j]=values[j];
      }
    }
    if(status!==good.status||hex(a)!==hex(good.after))chosen={label:kind,entry,old,new:newText,expected_exception:false,initial_hex:hex(before),packed_dst_old:String(pdo),packed_new_mask:String(pnm),raw_nbits:String(count),original_status:String(good.status),original_after_hex:hex(good.after),mutant_status:String(status),mutant_after_hex:hex(a),static_prediction:"Independent data arithmetic only; mutant HIA has not run."};
   }
   if(!chosen)throw Error("no distinguishing witness "+kind);rows.push(chosen);
  }
  rows.push({label:"checked-offset-shift64",entry,old:'decode_v_shift:u64 = const() {"value":32}',new:'decode_v_shift:u64 = const() {"value":64}',expected_exception:true,initial_hex:hex(math.replacePattern(128,1)),packed_dst_old:String(24n<<32n),packed_new_mask:String(48n|(72n<<32n)),raw_nbits:String(W+1),expected_message:"checked shift range",expected_no_loads_or_stores:true});
 }
 return rows;
}
