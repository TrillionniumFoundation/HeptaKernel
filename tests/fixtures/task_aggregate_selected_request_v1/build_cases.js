(function buildSelectedRequestCases(A,S,C,I,gateFixture) {
 "use strict";
 const decode=h=>Uint8Array.from(h.match(/../g)||[],x=>parseInt(x,16)),hex=A.hex;
 function authority(row){
  const base=decode(gateFixture.templates[row.template].authority_hex),a=new Uint8Array(row.lengths.authority);a.set(base.subarray(0,a.length));
  for(const e of row.edits.filter(e=>e.root==="authority")){
   if(hex(base.subarray(e.offset,e.offset+e.before_hex.length/2))!==e.before_hex)throw Error("whole authority edit");
   a.set(decode(e.after_hex),e.offset);
  }
  if(I.canonical(I.identity(a))!==I.canonical(row.input_identity.authority))throw Error("frozen complete authority");
  return a;
 }
 const rows=[];
 function add(id,a,out,layout=null,parentOrdinals=[]){
  const expected=C.run(a,out,layout),row={ordinal:rows.length,id,input:{authority_hex:hex(a),output_hex:hex(out)},input_identity:{authority:I.identity(a),output:I.identity(out)},layout,expected,origin_gate_ordinals:parentOrdinals};
  if(layout?.same_backing){
   const size=Math.max(layout.authority_offset+a.length,layout.output_offset+out.length),backing=new Uint8Array(size).fill(0xB7);
   backing.set(a,layout.authority_offset);
   for(let i=0;i<out.length;i++){const at=layout.output_offset+i,overlap=at>=layout.authority_offset&&at<layout.authority_offset+a.length;if(overlap&&backing[at]!==out[i])throw Error("coherent alias bytes");backing[at]=out[i];}
   row.shared_backing_hex=hex(backing);
  }
  rows.push(row);
 }
 const groups=new Map();
 for(const row of gateFixture.cases){const a=authority(row),id=I.identity(a).git_blob;if(!groups.has(id))groups.set(id,{a,ordinals:[]});groups.get(id).ordinals.push(row.ordinal);}
 for(const [id,{a,ordinals}]of groups){
  const out=Uint8Array.from({length:304},(_,i)=>(i*73+rows.length*17+0xA5)&255);
  add("frozen-gate-authority/"+id,a,out,null,ordinals);
 }
 const parent=decode(gateFixture.templates.parent.authority_hex),child=decode(gateFixture.templates.child.authority_hex);
 for(const[slot,base]of[[0,parent],[1,child]]){
  for(const fill of[0,255])add("slot"+slot+"/initial-output-"+fill,base,new Uint8Array(304).fill(fill));
  for(const size of[0,1,303,305])add("slot"+slot+"/output-size-"+size,base,new Uint8Array(size).fill(0xC3));
  for(const pattern of["byte-ramp","all-ff"]){
   const a=base.slice(),frame=slot===0?320:480;for(let i=0;i<120;i++)a[frame+i]=pattern==="all-ff"?255:(i*43+slot*13)&255;
   add("slot"+slot+"/complete-registers-"+pattern,a,new Uint8Array(304).fill(0xA6));
  }
  const old=S.request(base),stale=base.slice();A.put(stale,16,A.word(stale,16)+1n);
  add("slot"+slot+"/overwrite-complete-stale-request",stale,old);
  const unsettled=base.slice();A.put(unsettled,56,6n);
  add("slot"+slot+"/refusal-preserves-prior-valid-request",unsettled,old);
 }
 for(const size of[0,1])add("authority-size-"+size,parent.slice(0,size),new Uint8Array(304).fill(0xE1));
 for(const offset of[0,4,1656,1959]){
  const backing=new Uint8Array(Math.max(1960,offset+304)).fill(0xB7);backing.set(parent);
  add("argument-overlap/"+offset,backing.slice(0,1960),backing.slice(offset,offset+304),{same_backing:true,authority_offset:0,output_offset:offset,output_readonly:false});
 }
 add("argument-output-readonly",parent,new Uint8Array(304),{same_backing:false,output_readonly:true});
 for(const[ao,oo]of[[0,1960],[304,0],[1,1961]]){
  add("disjoint-shared-backing/"+ao+"/"+oo,parent,new Uint8Array(304).fill(0x91),{same_backing:true,authority_offset:ao,output_offset:oo,output_readonly:false});
 }
 add("empty-output-at-authority-start",parent,new Uint8Array(0),{same_backing:true,authority_offset:0,output_offset:0,output_readonly:false});
 const counts={cases:rows.length,constructor_returns:rows.filter(x=>x.expected.return_u64!==null).length,argument_refusals:rows.filter(x=>x.expected.kind==="ARGUMENT_REFUSAL").length,requests_ready:rows.filter(x=>x.expected.kind==="REQUEST_READY").length,ordinary_refusals:rows.filter(x=>x.expected.kind==="REFUSE").length};
 return{schema:"heptakernel.task-aggregate-selected-request-cases.v1",status:"PLANNED_NOT_EXECUTED",cases:rows,counts,planned_gate_postcondition_calls:counts.requests_ready,frozen_gate_authorities:{total_rows:gateFixture.cases.length,complete_unique_authorities:groups.size,source_fixture:I.identity(I.canonical(gateFixture)),deduplication_scope:"Only new constructor fixtures group identical authority bytes; every original gate row is retained unchanged in its own frozen fixture and every original ordinal appears in the grouping."},write_schedule:"Successful constructor writes exactly304 output bytes, offsets0..303 once each in ascending order. Failures preserve every input/output byte.",source_admission_boundary:"The5 argument refusals are SOURCE capability/overlap checks before entering HIA, not native errno-return claims. The native caller must obey the disjoint mutable-view ABI.",HIA_executed:false};
})
