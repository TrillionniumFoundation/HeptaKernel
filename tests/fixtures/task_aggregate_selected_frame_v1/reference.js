(function selectedFrameReference(A) {
 "use strict";
 const MAGIC=3544425563450458440n,SHAPE="18446744073709551594",INVALID="18446744073709551611",PENDING="18446744073709551605";
 const map=[[16,16,16],[24,656,656],[32,24,24],[40,192,256],[48,200,264],[56,1080,1464],[64,1088,1472],[72,1744,1744],[88,1752,1760],[96,240,304],[104,1096,1480],[112,1104,1488],[120,1112,1496]];
 function request(a) {
  if(a.length!==1960)throw Error("request builder requires complete aggregate");
  const r=new Uint8Array(304),slot=A.word(a,24)===0n?0:1;
  A.put(r,0,MAGIC);A.put(r,8,1n);
  for(const[q,p,c]of map)A.put(r,q,A.word(a,slot===0?p:c));
  const offset=slot===0?320:480;
  A.put(r,80,A.word(a,1744)+BigInt(offset));r.set(a.subarray(offset,offset+160),144);
  return r;
 }
 function check(a,r) {
  const refuse=(value,reason)=>({return_u64:value,kind:"REFUSE",reason,stores:0,roots_unchanged:true});
  if(a.length!==1960||r.length!==304)return refuse(SHAPE,"shape");
  if(A.validate(a).status!=="0")return refuse(INVALID,"aggregate-invalid");
  if(A.word(r,0)!==MAGIC||A.word(r,8)!==1n||A.word(r,128)!==0n||A.word(r,136)!==0n)return refuse(SHAPE,"request-format");
  const slot=A.word(a,24);
  if(slot>1n||A.word(a,56)!==slot)return refuse(PENDING,"selected-not-settled");
  const parent=slot===0n,task=parent?232:296,owner=parent?1040:1424,frame=parent?320:480;
  if(A.word(a,task)!==1n||A.word(a,owner+8)!==2n||A.word(a,owner+48)===0n)return refuse(PENDING,"selected-owner-not-applied");
  for(const[q,p,c]of map)if(A.word(r,q)!==A.word(a,parent?p:c))return refuse(PENDING,"stale-field-"+q);
  const address=A.word(a,1744)+BigInt(frame);
  if(address>A.MAX)throw Error("valid parent resource extent must exclude overflow");
  if(A.word(r,80)!==address)return refuse(PENDING,"stale-frame-address");
  for(let i=0;i<160;i++)if(r[144+i]!==a[frame+i])return refuse(PENDING,"stale-frame-byte-"+i);
  return{return_u64:String(address),kind:"FRAME_ADDRESS",reason:"complete-selected-snapshot",stores:0,roots_unchanged:true};
 }
 return{schema:"heptakernel.task-aggregate-selected-frame-reference.v1",MAGIC,SHAPE,INVALID,PENDING,map,request,check};
})
