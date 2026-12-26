(function aggregateOwnerReference() {
 "use strict";
 const MAX=(1n<<64n)-1n,MAGIC=3544419043639771464n;
 const asBytes=x=>x instanceof Uint8Array?x:Uint8Array.from(x);
 function word(b,o){if(o<0||o+8>b.length)throw Error("model bounds");let x=0n;for(let i=7;i>=0;i--)x=x*256n+BigInt(b[o+i]);return x;}
 function put(b,o,x){x=BigInt(x)&MAX;for(let i=0;i<8;i++){b[o+i]=Number(x&255n);x>>=8n;}}
 const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
 const equal=(a,b,ao=0,bo=0,n=a.length)=>Array.from({length:n},(_,i)=>a[ao+i]===b[bo+i]).every(Boolean);
 const raw=(b,o)=>Array.from({length:11},(_,i)=>word(b,o+8*i));
 const rawOkay=x=>x[0]===1n&&x[1]>=10n&&x[1]<=63n;
 const merge=(a,b)=>a.map((v,i)=>i<2?v:i===4?(v>b[i]?v:b[i]):(v+b[i])&MAX);
 const sameWords=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
 function ledger(b){
  const z=Array.from({length:16},(_,i)=>word(b,640+8*i));
  if(z[0]!==3544386011129792840n||z[1]!==1n||z[2]===0n||z[3]<1n||z[3]>2147483647n||z[4]===0n||z[5]!==z[3]||z[10]<1n||z[10]>3n)return false;
  if(z[6]<1n||z[6]>2147483647n||z[6]===z[3]||z[7]===0n||z[8]!==z[3]||z[9]!==z[4]||z[14]!==z[6])return false;
  if(z[10]===1n)return[z[11],z[12],z[13],z[15]].every(x=>x===0n);
  if((z[11]&(~65280n&MAX))!==0n||z[12]===0n||z[12]>z[2]||![60n,231n].includes(z[15]))return false;
  return z[10]===2n?z[13]===0n:z[13]>z[12]&&z[13]<=z[2];
 }
 function frame(b,o,top){
  const rip=word(b,o+120),cs=word(b,o+128),flags=word(b,o+136),rsp=word(b,o+144),ss=word(b,o+152);
  return cs===67n&&ss===59n&&rip>=1073741824n&&rip<1073745920n&&rsp>=top-4096n&&rsp<=top&&(flags&514n)===514n&&(flags&2428887n)===flags;
 }
 function phase(b){
  const w=o=>word(b,o),sel=w(24),act=w(56),ps=w(232),cs=w(296),serial=w(16),wait=w(40),ptr=w(48);
  const clear=wait===0n&&ptr===0n,armed=wait===1n&&(ptr===0n||ptr===1073758464n)&&ptr===w(400);
  const ordinary=([1n,2n].includes(ps)&&clear)||(ps===3n&&armed);
  const background=(ps===2n&&clear)||(ps===3n&&armed);
  const one=(sel===0n&&ps===1n&&cs!==1n)||(sel===1n&&cs===1n&&ps!==1n);
  return (ordinary&&[1n,2n,4n,5n].includes(cs)&&one&&(act===sel||(serial>=2n&&[6n,8n].includes(act)))) ||
   (serial>=2n&&act===3n&&sel===1n&&cs===7n&&background) ||
   (serial>=2n&&act===3n&&sel===0n&&ps===7n&&cs===5n&&clear) ||
   (serial>=2n&&act===4n&&sel===1n&&cs===4n&&background) ||
   (serial>=2n&&act===2n&&sel===2n&&ps===6n&&cs===5n&&clear);
 }
 function resources(b){
  const w=o=>word(b,1744+o),regions=[[w(0),1960n],[w(8),122880n],[w(16),122880n],[w(24),32n],[w(32),262144n],[w(48),262144n],[w(64),16384n],[w(80),104n],[w(96),4096n]];
  if(w(88)!==32n||w(112)!==1n||w(120)!==0n)return false;
  if(w(40)!==((w(32)+262144n)&MAX)||w(56)!==((w(48)+262144n)&MAX)||w(72)!==((w(64)+16384n)&MAX))return false;
  if([8,16,96,104].some(o=>(w(o)&4095n)!==0n)||w(104)<4096n||w(104)>67104768n)return false;
  for(const[a,n]of regions)if(a<4096n||a>67108864n-n||(a&15n)!==0n)return false;
  for(let i=0;i<regions.length;i++)for(let j=i+1;j<regions.length;j++){const[a,n]=regions[i],[c,m]=regions[j];if(!(a+n<=c||c+m<=a))return false;}
  return true;
 }
 function owner(b,base,o,pid,inc){
  const w=x=>word(b,x);
  if(w(base)!==1n||w(base+8)!==pid||w(base+16)!==inc||w(base+24)!==0n||w(base+32)===0n||w(base+56)!==0n)return false;
  if(w(o)!==1n||w(o+16)!==pid||w(o+24)!==inc||w(o+32)!==0n||w(o+40)!==w(base+32)||w(o+48)!==w(base+40)||w(o+56)!==w(base+48)||w(base+48)!==w(1768))return false;
  if(w(o+80)!==0n||w(o+88)!==0n||w(o+304)!==0n||w(o+312)!==0n||w(o+64)>=140737488351232n||w(o+72)>=140737488351232n)return false;
  if(w(o+8)===0n){if(w(o+48)!==0n)return false;for(let j=96;j<304;j+=8)if(w(o+j)!==0n)return false;}
  else if(w(o+8)!==2n||w(o+48)===0n)return false;
  return true;
 }
 function accounting(b){
  const w=o=>word(b,o),parent=raw(b,768),before=raw(b,1872),child=raw(b,888);
  if(!rawOkay(parent)||!rawOkay(before)||parent[1]!==before[1])return false;
  if(w(720)===1n){for(let i=856;i<976;i++)if(b[i]!==0)return false;}
  else if(w(856)!==1n||w(864)!==w(688)||w(872)!==w(696)||w(880)!==w(736)||!rawOkay(child)||child[1]!==parent[1])return false;
  return sameWords(parent,w(720)===3n?merge(before,child):before);
 }
 function validate(input){
  const b=asBytes(input);if(b.length!==1960)return{status:"18446744073709551594",reason:"shape"};
  const w=o=>word(b,o),bad=reason=>({status:"18446744073709551611",reason});
  if(w(0)!==MAGIC||w(8)!==1n||w(16)===0n)return bad("aggregate header");
  if(w(64)!==3544410161413375048n||w(72)!==1n||w(80)<1n||w(80)>2147483647n||w(96)<1n||w(96)>2147483647n||w(80)===w(96)||w(88)===0n||w(104)===0n)return bad("config identity");
  if(w(112)===w(120)||[112,120].some(o=>w(o)<4096n||w(o)>=67108864n||(w(o)&4095n)!==0n))return bad("cr3 numeric");
  for(const[o,v]of[[128,1073754112n],[136,1073754112n],[160,1073758208n],[168,1073758464n],[176,1073741824n],[184,1073745920n]])if(w(o)!==v)return bad("fixed layout");
  if([144,152].some(o=>w(o)<w(176)||w(o)>=w(184)))return bad("entry");
  for(const[o,p]of[[192,80],[200,88],[208,80],[240,112],[256,96],[264,104],[272,96],[280,80],[288,88],[304,120],[664,80],[672,88],[680,80],[688,96],[696,104],[704,80],[712,88],[752,96]])if(w(o)!==w(p))return bad("identity duplicate");
  if(w(216)!==0n||w(224)!==0n||w(248)!==320n||w(312)!==480n)return bad("task fixed");
  if(!ledger(b))return bad("ledger");
  if((w(720)===1n&&![1n,2n,7n].includes(w(296)))||(w(720)===2n&&w(296)!==4n)||(w(720)===3n&&w(296)!==5n))return bad("task state");
  const mask=([1n,2n].includes(w(232))?1n:0n)|([1n,2n].includes(w(296))?2n:0n);
  if(w(32)!==mask||!phase(b))return bad("phase");
  if(!frame(b,320,w(128))||!frame(b,480,w(136)))return bad("frame");
  if(!resources(b))return bad("resource numeric");
  if(!owner(b,976,1040,w(80),w(88))||!owner(b,1360,1424,w(96),w(104)))return bad("TLS identity");
  if(!accounting(b))return bad("accounting");
  return{status:"0",reason:"structural logical authority only"};
 }
 function plan(authority,request,initialOutput){
  const a=asBytes(authority),r=asBytes(request),initial=asBytes(initialOutput||new Uint8Array(1960)),refuse=(status,reason)=>({status,reason,output_hex:hex(initial),writes:0,physical_reclamation_proved:false});
  if(a.length!==1960||r.length!==304||initial.length!==1960)return refuse("18446744073709551594","shape");
  const va=validate(a);if(va.status!=="0")return refuse(va.status,va.reason);
  const w=o=>word(a,o),q=o=>word(r,o);
  if(q(0)!==1n||q(56)!==0n||q(8)===0n||q(24)===0n||q(40)===0n||[16,32,48].some(o=>q(o)<1n||q(o)>2147483647n)||q(48)===q(16))return refuse("18446744073709551594","rearm request format");
  if(q(8)!==w(656)||q(16)!==w(664)||q(24)!==w(672)||q(32)!==w(688)||q(40)!==w(696))return refuse("18446744073709551605","stale complete handle");
  if(w(720)!==3n)return refuse("18446744073709551502","not consumed");
  if(w(656)>MAX-3n||w(696)===MAX)return refuse("18446744073709551541","terminal generation exhausted");
  if(q(64)!==w(16)||q(72)!==w(1008)||q(80)!==w(1392)||q(88)!==w(1016)||q(96)!==w(1400)||
    q(104)<4096n||q(104)>=67108864n||(q(104)&4095n)!==0n||q(104)===w(112)||q(112)<w(176)||q(112)>=w(184)||
    q(120)>=140737488351232n||q(128)>=140737488351232n||q(136)!==0n||w(16)===MAX||w(1392)===MAX||
    w(24)!==0n||w(232)!==1n||w(56)!==0n||w(40)!==0n||w(48)!==0n)return refuse("18446744073709551605","aggregate handle, material or settled phase");
  if(!frame(r,144,w(136))||word(r,264)!==q(112))return refuse("18446744073709551594","new frame");
  const b=a.slice(),inc=w(104)+1n,epoch=w(656)+1n,ownerEpoch=w(1392)+1n,pid=q(48);
  put(b,0,0n);b.fill(0,856,976);b.fill(0,1360,1744);b.set(r.subarray(144,304),480);b.set(a.subarray(768,856),1872);
  for(const[o,v]of[[16,w(16)+1n],[24,0n],[32,3n],[40,0n],[48,0n],[56,0n],[96,pid],[104,inc],[120,q(104)],[152,q(112)],
  [256,pid],[264,inc],[272,pid],[280,w(80)],[288,w(88)],[296,2n],[304,q(104)],[312,480n],
  [688,pid],[696,inc],[704,w(80)],[712,w(88)],[720,1n],[728,0n],[736,0n],[744,0n],[752,pid],[760,0n],[656,epoch],
  [1360,1n],[1368,pid],[1376,inc],[1384,0n],[1392,ownerEpoch],[1400,0n],[1408,w(1768)],[1416,0n],
  [1424,1n],[1432,0n],[1440,pid],[1448,inc],[1456,0n],[1464,ownerEpoch],[1472,0n],[1480,w(1768)],[1488,q(120)],[1496,q(128)]])put(b,o,v);
  put(b,0,MAGIC);
  return{status:"0",reason:"uninstalled next-generation logical plan",output_hex:hex(b),writes:3096,new_child_incarnation:String(inc),new_registry_epoch:String(epoch),new_child_ownership_epoch:String(ownerEpoch),old_consumption_epoch:String(w(744)),physical_reclamation_proved:false};
 }
 return{schema:"heptakernel.task-aggregate-owner-reference.v1",word,put,hex,raw,merge,validate,plan,equal,MAX,MAGIC};
})
