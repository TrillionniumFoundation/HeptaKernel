(function buildOwnerIrqEligibility(iretParent,ownerPlan,I){
"use strict";
function require(c,m){if(!c)throw Error(m);}
require(I.identity(iretParent).git_blob==="c6cb50f1b0a463e1e00b1865c562a5aa4aad40fe","actual scalar source parent");
require(I.identity(ownerPlan).git_blob==="6f56daa113db592d98b91c9c7f231cd2f74d6fdb","frozen owner-plan source");
const extract=(s,name)=>{const m=s.match(new RegExp("^fn "+name+"\\([\\s\\S]*?^end(?=\\n|$)","m"));require(m,"complete helper "+name);return m[0];};
const retained=["gao_read","asr_frame_equal","osp_window","osp_geometry"].map(name=>({name,text:extract(ownerPlan,name)}));
const oldFunction=extract(iretParent,"iret_user_admit");
let saved=oldFunction;const semanticEdits=[];
function change(label,old,ne){const at=saved.indexOf(old);require(at>=0&&saved.indexOf(old,at+1)<0,"unique IRQ-word edit "+label);semanticEdits.push({label,position:at,old,new:ne,count:1});saved=saved.slice(0,at)+ne+saved.slice(at+old.length);}
change("new IRQ-specific helper name","fn iret_user_admit(","fn irq_saved_words_admit(");
change("nonzero lower canonical RIP",'minrip:u64 = const() {"value":4096}','minrip:u64 = const() {"value":1}');
change("saved user RSP admits unaligned values and no page minimum",saved.slice(saved.indexOf("block stack("),saved.indexOf("block bad_stack(")),
'block stack(srip:u64,srsp:u64,sflags:u64,scs:u64,sss:u64)\n'+
'  minstack:u64 = const() {"value":1}\n'+
'  stop:u64 = const() {"value":140737488355328}\n'+
'  stacklo:bool = compare.ge(srsp,minstack)\n'+
'  stackhi:bool = compare.lt(srsp,stop)\n'+
'  stackok:bool = bool.and(stacklo,stackhi)\n'+
'  branch stackok selectors(srip,srsp,sflags,scs,sss) bad_stack()\n');
change("IRQ CS67 full word",'cscode:u64 = const() {"value":51}','cscode:u64 = const() {"value":67}');
change("IRQ required flags514",'required:u64 = const() {"value":2}','required:u64 = const() {"value":514}');
change("IRQ full-width excluded flag mask",'forbidden:u64 = const() {"value":18446744073709548840}','forbidden:u64 = const() {"value":18446744073707122728}');
change("no unrelated user stack-page disjointness","branch flagok disjoint(frip,frsp) bad_flags()","branch flagok accepted() bad_flags()");
change("remove legacy generic page-overlap test",saved.slice(saved.indexOf("block disjoint("),saved.indexOf("block accepted(")),"");
const eqParent=retained.find(x=>x.name==="asr_frame_equal").text;
const equal='fn oir_request_equal(b:readbuf,q:readbuf) -> (bool) effects(read,trap) entry(start)\n'+
'block start(b:readbuf,q:readbuf)\n'+
'  req_i:usize = const() {"value":0}\n'+
'  jump loop(b,q,req_i)\n'+
'block loop(lb:readbuf,lq:readbuf,li:usize)\n'+
'  req_limit:usize = const() {"value":304}\n'+
'  req_more:bool = compare.lt(li,req_limit)\n'+
'  branch req_more byte(lb,lq,li) yes()\n'+
'block byte(bb:readbuf,bq:readbuf,bi:usize)\n'+
'  req_base:usize = const() {"value":160}\n'+
'  req_at:usize = int.add.wrap(req_base,bi)\n'+
'  req_b:u8 = buffer.load(bb,req_at)\n'+
'  req_q:u8 = buffer.load(bq,bi)\n'+
'  req_same:bool = compare.eq(req_b,req_q)\n'+
'  req_one:usize = const() {"value":1}\n'+
'  req_next:usize = int.add.wrap(bi,req_one)\n'+
'  branch req_same loop(bb,bq,req_next) no()\n'+
'block yes()\n'+
'  req_yes:bool = const() {"value":true}\n'+
'  ret(req_yes)\n'+
'block no()\n'+
'  req_no:bool = const() {"value":false}\n'+
'  ret(req_no)\nend';
let serial=0,lines=[];
const decl=ps=>ps.map(([n,t])=>n+":"+t).join(",");
function block(name,ps){lines.push("block "+name+"("+decl(ps)+")");}
function op(type,rhs){const n="irqe"+(++serial);lines.push("  "+n+":"+type+" = "+rhs);return n;}
const c=(v,t="u64")=>op(t,'const() {"value":'+String(v)+'}');
const cmp=(kind,a,b)=>op("bool","compare."+kind+"("+a+","+b+")");
const read=(b,at)=>op("u64",'call('+b+","+c(at)+') {"function":"gao_read"}');
function all(v){return v.reduce((a,b)=>op("bool","bool.and("+a+","+b+")"));}
const branch=(v,yes,no)=>lines.push("  branch "+v+" "+yes+" "+no+"()");
const trio=p=>[[p+"b","readbuf"],[p+"q","readbuf"],[p+"r","readbuf"]];
const args=p=>p+"b,"+p+"q,"+p+"r";
block("start",trio("s"));
const shapes=[["sb",464],["sq",304],["sr",160]].map(([n,size])=>cmp("eq",op("usize","buffer.len("+n+")"),c(size,"usize")));
branch(all(shapes),"binding_header("+args("s")+")","bad_shape");
block("binding_header",trio("h"));
const header=[[0,"3552848952062857032"],[8,1],[144,0],[152,0]].map(([at,value])=>cmp("eq",read("hb",at),c(value)));
branch(all(header),"ticket("+args("h")+")","bad_binding_header");
block("ticket",trio("t"));
const expected=read("tb",16),observed=read("tb",24),epoch=read("tb",32),fresh=read("tb",40);
branch(all([cmp("eq",expected,observed),cmp("eq",epoch,fresh),cmp("gt",epoch,c(0))]),"room("+args("t")+")","bad_ticket");
block("room",trio("e"));
branch(cmp("le",read("eb",16),c("18446744073709551613")),"successor("+args("e")+")","bad_ticket");
block("successor",trio("n"));
const prior=read("nb",16),next=read("nb",136),inc=op("u64","int.add.wrap("+prior+","+c(1)+")");
branch(cmp("eq",next,inc),"geometry("+args("n")+")","bad_ticket");
block("geometry",trio("g"));
branch(op("bool",'call(gb) {"function":"osp_geometry"}'),"mapping("+args("g")+")","bad_geometry");
block("mapping",trio("m"));
const old=read("mb",16),parity=op("u64","bit.and("+old+","+c(1)+")"),zero=c(0),even=cmp("eq",parity,zero);
function selected(a,b){return op("u64","select("+even+","+c(a)+","+c(b)+")");}
const logicalOffset=selected(80,72),logical=op("u64",'call(mb,'+logicalOffset+') {"function":"gao_read"}');
const frameOffset=selected(96,88),frame=op("u64",'call(mb,'+frameOffset+') {"function":"gao_read"}');
const mask=c(15),low=op("u64","bit.and("+frame+","+mask+")");
branch(all([cmp("eq",logical,read("mq",32)),cmp("eq",low,zero)]),"request_header("+args("m")+")","bad_geometry");
block("request_header",trio("q"));
const qHeader=[[0,"3544425563450458440"],[8,1],[128,0],[136,0]].map(([at,value])=>cmp("eq",read("qq",at),c(value)));
branch(all(qHeader),"request_bytes("+args("q")+")","bad_request_header");
block("request_bytes",trio("x"));
branch(op("bool",'call(xb,xq) {"function":"oir_request_equal"}'),"frame_bytes(xq,xr)","bad_request_image");
block("frame_bytes",[["fq","readbuf"],["fr","readbuf"]]);
const offset=c(0);
branch(op("bool",'call(fr,fq,'+offset+') {"function":"asr_frame_equal"}'),"saved_words(fr)","bad_raw_image");
block("saved_words",[["raw","readbuf"]]);
const values=[120,144,136,128,152].map(at=>read("raw",at));
const result=op("u32",'call('+values.join(",")+') {"function":"irq_saved_words_admit"}'),good=c(0,"u32");
lines.push("  branch "+cmp("eq",result,good)+" eligible() saved_refusal("+result+")");
block("saved_refusal",[["why","u32"]]);const delta=c(7,"u32");lines.push("  ret("+op("u32","int.add.wrap(why,"+delta+")")+")");
for(const [name,value]of [["bad_shape",1],["bad_binding_header",2],["bad_ticket",3],["bad_geometry",4],["bad_request_header",5],["bad_request_image",6],["bad_raw_image",7],["eligible",0]]){block(name,[]);lines.push("  ret("+c(value,"u32")+")");}
const entry="fn native_task_owner_irq_eligibility_v1(sb:readbuf,sq:readbuf,sr:readbuf) -> (u32) effects(read,trap) entry(start)\n"+lines.join("\n")+"\nend";
const source="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_task_owner_irq_eligibility_v1)\n"+retained.map(x=>x.text).join("\n")+"\n"+saved+"\n"+equal+"\n"+entry+"\n";
const oldPrefix=iretParent.slice(0,iretParent.indexOf("fn iret_user_admit(")),newPrefix=source.slice(0,source.indexOf("fn irq_saved_words_admit("));
const edits=[{label:"new export and4 complete readonly helper bodies",position:0,old:oldPrefix,new:newPrefix,count:1},{label:"actual IRQ saved-word data contract",position:newPrefix.length,old:oldFunction,new:saved,count:1},{label:"exact304-binding helper and separate eligibility entry",position:newPrefix.length+saved.length,old:"\n",new:"\n"+equal+"\n"+entry+"\n",count:1}];
let f=iretParent;for(const e of edits){require(f.slice(e.position,e.position+e.old.length)===e.old,"whole forward "+e.label);f=f.slice(0,e.position)+e.new+f.slice(e.position+e.old.length);}require(f===source,"complete forward");
for(const e of [...edits].reverse()){require(f.slice(e.position,e.position+e.new.length)===e.new,"whole reverse");f=f.slice(0,e.position)+e.old+f.slice(e.position+e.new.length);}require(f===iretParent,"complete parent restored");
let r=saved;for(const e of [...semanticEdits].reverse()){require(r.slice(e.position,e.position+e.new.length)===e.new,"saved-word inverse");r=r.slice(0,e.position)+e.old+r.slice(e.position+e.new.length);}require(r===oldFunction,"complete old saved words");
return {source,identity:I.identity(source),inverse:{schema:"heptakernel.owner-irq-eligibility.whole-parent-inverse.v1",parent:I.identity(iretParent),child:I.identity(source),edits,semantic_edits:semanticEdits,retained_from_owner_plan:I.identity(ownerPlan),retained:retained.map(x=>({name:x.name,identity:I.identity(x.text),text:x.text})),request_equal_derivation:{parent_identity:I.identity(eqParent),parent_text:eqParent,child_identity:I.identity(equal),child_text:equal,scope:"complete helper replacement: compare B160..463 against Q0..303, exactly304 bytes"},whole_forward:true,whole_reverse:true},
scope:"Three readonly roots,6 physical words. Numeric owner geometry and full source images only. Separate prior owner-plan and gate plus authentic physical/lifetime/live-state obligations remain required."};
})