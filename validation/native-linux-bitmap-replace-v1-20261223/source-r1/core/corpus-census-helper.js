function bitmapReplaceCorpusCensus(math,I){
 const rows=[],M32=4294967295n;
 function add(W,label,length,offsets,count,seed=85,maskByte=null){
  const entry="native_linux_bitmap_replace"+W+"_v1";
  let before=math.replacePattern(length,seed);
  if(maskByte!==null)for(let at=offsets[3];at<Math.min(length,offsets[3]+16);at++)before[at]=maskByte;
  rows.push({entry,label:entry+"/"+label,width:W,before,
   packed_dst_old:BigInt(offsets[0])|(BigInt(offsets[1])<<32n),
   packed_new_mask:BigInt(offsets[2])|(BigInt(offsets[3])<<32n),raw_nbits:BigInt(count)});
 }
 for(const W of[32,64]){const u=W/8;
  for(const l of[0,1,3,4,7,8,15,16,31,32])for(const n of[0,1,W-1,W,W+1,2*W])
   [[0,0,0,0],[0,1,2,3],[3,2,1,0],[0,8,16,24],[32,0,0,0]].forEach((o,i)=>add(W,"grid/"+l+"/"+n+"/"+i,l,o,n));
  for(const n of[1,W+1,3*W-1])for(const o of[-9,-u,-1,0,1,u,9])for(const r of[-9,-u,-1,0,1,u,9])for(const m of[-9,-u,-1,0,1,u,9])add(W,"overlap/"+n+"/"+o+"/"+r+"/"+m,80,[24,24+o,24+r,24+m],n,163);
  for(let v=0;v<256;v++)add(W,"mask-byte/"+v,96,[0,24,48,72],W+1,19,v);
  for(const n of[0,1,W-1,W,W+1,32768,32769,4294967295])for(const h of[1n,2147483647n,M32])add(W,"count-alias/"+n+"/"+h,128,[3,9,17,25],BigInt(n)|(h<<32n),37);
  const boundary=[
   ["empty-all-offsets-ignored",0,[4294967295,4294967295,4294967295,4294967295],0],
   ["zero-high-count",3,[4294967295,4294967295,4294967295,4294967295],18446744069414584320n],
   ["cap-before-zero",16385,[0,0,0,0],0],
   ["maximum-disjoint",16384,[0,4096,8192,12288],32768],
   ["maximum-overlap-feedback",4097,[1,0,1,0],32768],
   ["maximum-exact-alias",4096,[0,0,0,0],32768],
   ["count-cap",16384,[0,0,0,0],32769],
   ...["destination","old","new","mask"].map((k,i)=>[k+"-offset",64,[0,0,0,0].map((v,j)=>i===j?4294967295:v),1]),
   ...["destination","old","new","mask"].map((k,i)=>[k+"-prefix",64,[0,0,0,0].map((v,j)=>i===j?65-u:v),1]),
   ...["destination","old","new","mask"].map((k,i)=>[k+"-one-past",64,[0,0,0,0].map((v,j)=>i===j?64:v),1]),
   ["exact-prefix-ends",4*u,[3*u,2*u,u,0],1],
   ["unaligned-prefix-ends",4*u+3,[3*u+3,2*u+2,u+1,0],1]];
  for(const[label,l,o,n]of boundary)add(W,"boundary/"+label,l,o,n,201);
  for(let i=0;i<16;i++)add(W,"same-source/"+i,64,[i,16,16,16],W+1,7+i);
  for(let i=0;i<18;i++)add(W,"word-feedback/"+i,80,[16+i%3,15+i%5,32+i%7,14+i%4],2*W+1,111+i);
 }
 if(rows.length!==3328||new Set(rows.map(r=>r.label)).size!==3328)throw Error("complete corpus count/unique labels");
 const summary={},details=[];
 for(const row of rows){
  const args=[row.width,row.before,row.packed_dst_old,row.packed_new_mask,row.raw_nbits],
        x=math.replaceWordFormula(...args),y=math.replaceBitSelection(...args);
  if(x.status!==y.status||x.after.length!==y.after.length||x.after.some((v,i)=>v!==y.after[i]))throw Error("independent corpus arithmetic "+row.label);
  const f=x.facts,s=summary[row.entry]||(summary[row.entry]={rows:0,admitted:0,refused:0,zero:0,captured_bytes:0,required_admitted_bytes:0,reason_counts:{},maximum_instructions:0,maximum_blocks:0});
  s.rows++;s.captured_bytes+=row.before.length;s.admitted+=!f.reason;s.refused+=!!f.reason;s.zero+=!f.reason&&f.nb===0;
  s.reason_counts[f.reason||"admitted"]=(s.reason_counts[f.reason||"admitted"]||0)+1;
  if(!f.reason){s.required_admitted_bytes+=f.extent;const words=f.extent/f.unit;s.maximum_instructions=Math.max(s.maximum_instructions,f.nb?57+(row.width===32?54:107)*words:11);s.maximum_blocks=Math.max(s.maximum_blocks,f.nb?15+(row.width===32?5:10)*words:3);}
  details.push({label:row.label,raw_words:[row.packed_dst_old,row.packed_new_mask,row.raw_nbits].map(String),
   status:String(x.status),reason:f.reason,extent:f.reason?null:f.extent,
   before_identity:I.identity(row.before),after_identity:I.identity(x.after)});
 }
 return{schema:"heptakernel.bitmap-replace.independent-corpus-math.v1",scope:"Pure JavaScript integer/bit data arithmetic; no Python, HIA, VM, compiler or project execution.",summary,rows:details};
}