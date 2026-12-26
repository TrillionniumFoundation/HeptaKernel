(function buildOwnerLeasedMutationCases(stableSpec,I){
"use strict";
const U=(1n<<64n)-1n,L=1n<<30n,rows=[];
const clone=x=>JSON.parse(JSON.stringify(x));
const base=()=>({arguments:["65536","0","3","1048416","2096992"],registration_words:["3544411269800087368","1","65664","65808","65792","65800","0","1","1048576","2097152"],epoch_value:"3",triad_words:["0","2096992","0"],hardware:{rflags:"2",msr:"4276094976",apic_id:"0",isr:"131072",lvt:"131153"},perturbations:[]});
function alignCase(c,p=BigInt(c.arguments[1]),h=BigInt(c.arguments[2]),lower=false){
 c.arguments[1]=String(p);c.arguments[2]=String(h);c.epoch_value=String(h);
 const src=Number(p&1n),dst=1-src,cur=BigInt(c.registration_words[8+src])-(lower?16368n:160n),sel=BigInt(c.registration_words[8+dst])-(lower?16368n:160n);
 c.arguments[3]=String(cur);c.arguments[4]=String(sel);c.triad_words=["0","0",String(p)];c.triad_words[dst]=String(sel);return c;
}
function push(name,c){const expected=stableSpec(c);rows.push({id:"stable:"+name,classification:"stable",...c,expected});}
function edit(name,fn){const c=base();fn(c);push(name,c);}
function setCell(c,n,v){v=BigInt(v);if(n==="registration")c.arguments[0]=String(v);else if(n==="epoch")c.registration_words[2]=String(v);else{c.registration_words[4]=String(v);c.registration_words[5]=String((v+8n)&U);c.registration_words[3]=String((v+16n)&U);}}
const priors=[0n,1n,2n,3n,1n<<32n,(1n<<32n)+1n,1n<<63n,(1n<<63n)+1n,U-3n,U-2n],tokens=[3n,5n,(1n<<32n)+1n,(1n<<63n)+1n,U-2n];
for(const p of priors)for(const h of tokens)for(const lower of [false,true])push("valid-p"+p+"-h"+h+"-"+(lower?"first-aligned":"last-frame"),alignCase(base(),p,h,lower));
for(const h of [0n,1n,2n,4n,6n,1n<<32n,1n<<63n,U-1n,U])edit("held-domain-"+h,c=>{c.arguments[2]=String(h);c.epoch_value=String(h);});
for(const p of [U-1n,U])push("generation-exhaustion-"+p,alignCase(base(),p,3n));
for(const e of [0n,1n,2n,4n,5n,(1n<<32n)+3n,U-1n,U])edit("exact-token-"+e,c=>c.epoch_value=String(e));
edit("held-high32-not-low32",c=>{c.arguments[2]=String((1n<<32n)+3n);c.epoch_value="3";});
for(const actual of [1n,2n,1n<<32n,1n<<63n,U])edit("exact-owner-"+actual,c=>c.triad_words[2]=String(actual));
edit("prior-high32-not-low32",c=>c.arguments[1]=String(1n<<32n));
for(const role of ["registration","epoch","triad"])for(const p of [0n,7n,8n,L-8n,L,L+8n,1n<<32n,U])edit(role+"-address-"+p,c=>setCell(c,role,p));
for(let i=0;i<10;i++)for(const v of [0n,BigInt(base().registration_words[i])^(1n<<32n)])edit("registration-word-"+i+"-"+v,c=>c.registration_words[i]=String(v));
for(const role of ["registration","epoch","triad"])for(const s of [0,1])for(const pos of ["low-guard","usable-first","high-guard","before-whole","after-whole"]){
 edit(role+"-stack"+s+"-"+pos,c=>{const top=BigInt(c.registration_words[8+s]),n=role==="registration"?80n:role==="epoch"?8n:24n;const v=pos==="low-guard"?top-16384n:pos==="usable-first"?top-16376n:pos==="high-guard"?top:pos==="before-whole"?top-16384n-n:top+8n;setCell(c,role,v);});
}
for(const [a,b]of [["epoch","registration"],["triad","registration"],["triad","epoch"]])edit("region-alias-"+a+"-"+b,c=>{const v=b==="registration"?c.arguments[0]:c.registration_words[2];setCell(c,a,BigInt(v));});
for(const delta of [0n,16368n,16384n,16400n,-16368n,-16384n,-16400n])edit("stack-separation-"+delta,c=>{c.registration_words[9]=String(BigInt(c.registration_words[8])+delta);alignCase(c);});
for(const s of [0,1])for(const t of [0n,16376n,16384n,16392n,16400n,L-16n,L-8n,L,1n<<32n])edit("stack"+s+"-top-"+t,c=>{c.registration_words[8+s]=String(t);if(t>=16368n)alignCase(c);});
for(const which of [3,4])for(const pos of ["zero","low-guard","unaligned-first","first-aligned","last-frame","one-word-short","top","high32","max"]){
 edit((which===3?"current":"selected")+"-frame-"+pos,c=>{const top=BigInt(c.registration_words[which===3?8:9]);const v=pos==="zero"?0n:pos==="low-guard"?top-16384n:pos==="unaligned-first"?top-16376n:pos==="first-aligned"?top-16368n:pos==="last-frame"?top-160n:pos==="one-word-short"?top-152n:pos==="top"?top:pos==="high32"?1n<<32n:U;c.arguments[which]=String(v);if(which===4)c.triad_words[1]=String(v);});
}
for(const [field,vs]of Object.entries({rflags:[0n,2n,512n,514n,1n<<63n],msr:[0n,4276094976n,4276094977n,4276095999n,4276093952n,U],apic_id:[0n,1n,0x00ffffffn,0x01000000n,0xffffffffn],isr:[0n,1n,131072n,0xffffffffn],lvt:[0n,131153n,131152n,196689n,131409n,0xffffffffn]}))for(const v of vs)edit("hardware-"+field+"-"+v,c=>c.hardware[field]=String(v));
for(const v of [1n,8n,1048416n,U])edit("active-not-empty-"+v,c=>c.triad_words[0]=String(v));
for(const v of [0n,1n,2096976n,1n<<32n,U])edit("target-does-not-match-"+v,c=>c.triad_words[1]=String(v));
const p=(phase,region,value,other={})=>({phase,region,value:String(value),...other});
const cur=1048416n,sel=2096992n,altCur=cur-16n,altSel=sel-16n;
function fault(name,hooks,status,publication,triad,epoch,changed,outside=0,kind="interference"){
 const c=base();c.perturbations=hooks;
 rows.push({id:kind+":"+name,classification:kind,...c,expected:{status_u64:String(status),publication_by_call:publication,registration_words:c.registration_words.slice(),epoch_value:String(epoch),triad_words:triad.map(String),changed_value_CAS:changed,own_writes_outside_observed_held:outside}});
}
fault("initial-token-lost",[p("before_initial_token","epoch",5n)],9,false,[0n,sel,0n],5n,0);
fault("park-token-lost",[p("before_park_token","epoch",5n)],9,false,[0n,sel,0n],5n,0);
fault("owner-stale-at-select",[p("before_select_owner","triad",2n,{index:2})],9,false,[0n,sel,2n],3n,0);
fault("active-race-before-snapshot",[p("before_snapshot_active","triad",cur,{index:0})],9,false,[cur,sel,0n],3n,0);
fault("target-race-before-snapshot",[p("before_snapshot_target","triad",altSel,{index:1})],9,false,[0n,altSel,0n],3n,0);
fault("park-CAS-stale",[p("before_park_cas","triad",cur,{index:0})],9,false,[cur,sel,0n],3n,0);
fault("target-changed-after-preflight-undo",[p("before_park_cas","triad",altSel,{index:1})],9,false,[0n,altSel,0n],3n,2);
fault("token-lost-after-park",[p("before_take_token","epoch",5n)],13,false,[cur,sel,0n],5n,1);
fault("target-take-stale-undo",[p("before_take_cas","triad",altSel,{index:1})],9,false,[0n,altSel,0n],3n,2);
fault("target-missing-undo",[p("before_take_cas","triad",0n,{index:1})],9,false,[0n,0n,0n],3n,2);
fault("rollback-token-lost",[p("before_take_cas","triad",altSel,{index:1}),p("before_rollback_token","epoch",5n)],13,false,[cur,altSel,0n],5n,1);
fault("rollback-source-changed",[p("before_take_cas","triad",altSel,{index:1}),p("before_rollback_cas","triad",altCur,{index:0})],13,false,[altCur,altSel,0n],3n,1);
fault("take-inactive-and-rollback-inactive",[p("before_take_hardware","hardware",0n,{field:"isr"})],13,false,[cur,sel,0n],3n,1);
fault("take-inactive-rollback-restored",[p("before_take_hardware","hardware",0n,{field:"isr"}),p("before_rollback_hardware","hardware",131072n,{field:"isr"})],11,false,[0n,sel,0n],3n,2);
fault("park-inactive",[p("before_park_hardware","hardware",0n,{field:"isr"})],11,false,[0n,sel,0n],3n,0);
fault("park-platform-lost",[p("before_park_hardware","hardware",0n,{field:"msr"})],6,false,[0n,sel,0n],3n,0);
fault("take-platform-lost-undo-restored",[p("before_take_hardware","hardware",0n,{field:"msr"}),p("before_rollback_hardware","hardware",4276094976n,{field:"msr"})],6,false,[0n,sel,0n],3n,2);
fault("rollback-final-token-lost",[p("before_take_cas","triad",altSel,{index:1}),p("before_rollback_final","epoch",5n)],13,false,[0n,altSel,0n],5n,2);
fault("publish-token-lost",[p("before_publish_token","epoch",5n)],13,false,[cur,0n,0n],5n,2);
fault("publish-owner-stale",[p("before_publish_owner","triad",2n,{index:2})],13,false,[cur,0n,2n],3n,2);
fault("publish-source-stale",[p("before_publish_park","triad",altCur,{index:0})],13,false,[altCur,0n,0n],3n,2);
fault("publish-target-busy",[p("before_publish_take","triad",sel,{index:1})],13,false,[cur,sel,0n],3n,2);
fault("publish-inactive",[p("before_publish_hardware","hardware",0n,{field:"isr"})],13,false,[cur,0n,0n],3n,2);
fault("committed-token-lost",[p("before_committed_token","epoch",5n)],14,true,[cur,0n,1n],5n,3);
fault("committed-owner-changed",[p("before_committed_owner","triad",2n,{index:2})],14,true,[cur,0n,2n],3n,3);
fault("committed-source-changed",[p("before_committed_source","triad",0n,{index:0})],14,true,[0n,0n,1n],3n,3);
fault("committed-target-changed",[p("before_committed_target","triad",sel,{index:1})],14,true,[cur,sel,1n],3n,3);
fault("committed-final-token-lost",[p("before_committed_final","epoch",5n)],14,true,[cur,0n,1n],5n,3);
fault("noncooperating-token-release-after-guard",[p("before_park_cas","epoch",5n)],13,false,[cur,sel,0n],5n,1,1,"external-counterexample");
fault("noncooperating-release-before-owner-CAS",[p("before_publish_owner","epoch",5n)],14,true,[cur,0n,1n],5n,3,1,"external-counterexample");
fault("no-release-to-IRET-stability",[p("after_committed_final","epoch",5n)],0,true,[cur,0n,1n],5n,3,0,"external-counterexample");
fault("no-uncooperative-owner-stability",[p("after_committed_final","triad",2n,{index:2})],0,true,[cur,0n,2n],3n,3,0,"external-counterexample");
fault("forbidden-epoch-reset-can-hide-loss",[p("before_park_cas","epoch",5n),p("before_take_token","epoch",3n)],0,true,[cur,0n,1n],3n,3,1,"external-counterexample");
return{schema:"heptakernel.owner-leased-mutation-finite-cases.v1",status:"PURE_DATA_EXPECTATIONS_NOT_SUBJECT_EXECUTION",source_parent:"cbf9493201e48f6e390097bbd1f1c2ea8514b888",actual_owner_parent:"12d96b77abf8df12e00cde4ab5b653dda228024f",entry:"f25",physical_argument_words:5,cases:rows,counts:Object.fromEntries(["stable","interference","external-counterexample"].map(x=>[x,rows.filter(c=>c.classification===x).length])),full_u64_representation:"Every ABI/carrier/address/word is a canonical unsigned decimal string. Small control ordinals/counts remain ordinary JSON integers.",scope:"Stable expectations are from an independent predicate/tuple specification. Interference outcomes are explicit hand-derived whole tuples. No subject, VM, compiler, kernel, native, or privileged program is executed."};
})
