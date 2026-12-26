(function ownerCaptureDataSpecification(c){
  "use strict";
  const U=(1n<<64n)-1n,L=1n<<30n,W=16376n,n=x=>BigInt(x),[r,p,e,f,q,o]=c.arguments.map(n),C=c.registration.map(n),Q=c.request_words.map(n),raw=c.raw_words.map(n),out=c.output_words.map(n);
  const span=(p,s)=>p>0n&&(p&7n)===0n&&p+s<=L;
  const separate=(a,an,b,bn)=>a+an<=b||b+bn<=a;
  const top=t=>t>W&&t<=L&&(t&7n)===0n;
  const window=(a,t)=>a>0n&&(a&15n)===0n&&a>=t-W&&a+160n<=t;
  if(c.perturbations.length)throw Error("Specification is for stable coherent input only");
  const h=c.hardware;
  let ok=span(r,80n)&&span(q,304n)&&span(o,624n)&&span(f,160n)&&p<=U-2n&&e>0n;
  ok=ok&&(n(h.msr)&18446744073709550592n)===4276094976n&&(n(h.apic_id)&4278190080n)===0n&&(n(h.isr)&131072n)===131072n&&(n(h.lvt)&196863n)===131153n;
  ok=ok&&C[0]===3544411269800087368n&&C[1]===1n&&C.slice(2,6).every(x=>span(x,8n))&&C[6]<=1n&&C[7]<=1n&&C[6]!==C[7]&&top(C[8])&&top(C[9])&&separate(C[8]-W,W,C[9]-W,W);
  const regions=[[r,80n],[q,304n],[o,624n],...C.slice(2,6).map(x=>[x,8n])];
  ok=ok&&regions.every((x,i)=>regions.slice(i+1).every(y=>separate(...x,...y))&&[8,9].every(j=>separate(...x,C[j]-W,W)));
  const active=Number(p&1n),target=1-active,values=c.slot_values.map(n),selected=values[target];
  ok=ok&&n(c.owner_value)===p&&n(c.epoch_value)===e&&values[active]===0n&&window(f,C[8+active])&&window(selected,C[8+target]);
  ok=ok&&out.every(v=>v===0n)&&Q[0]===3544425563450458440n&&Q[1]===1n&&Q[4]===C[6+target]&&Q[16]===0n&&Q[17]===0n&&raw.every((v,i)=>v===Q[18+i]);
  if(!ok)return {published:false,return_u64:"0"};
  const frames=active===0?[f,selected]:[selected,f],B=[3552848952062857032n,1n,p,p,e,e,C[3],C[4],C[5],C[6],C[7],...frames,C[8],C[9],...values,p+1n,0n,0n,...Q];
  const hex=ws=>ws.map(v=>{let s="";for(let i=0;i<8;i++){s+=(v&255n).toString(16).padStart(2,"0");v>>=8n;}return s;}).join("");
  return {published:true,return_u64:String(selected),binding_hex:hex(B),raw_hex:hex(raw),output_hex:hex([...B,...raw]),physical_provenance_or_ready_return_proved:false};
})
