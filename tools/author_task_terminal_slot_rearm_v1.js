(function buildTaskConsumedSlotRearmV1(parentText,I){
"use strict";
const PARENT="4e3b888353dc359f717af19304c7177f189d80a3";
if(I.identity(parentText).git_blob!==PARENT)throw Error("exact original terminal/wait source");
const helpers=["tw_ledger_valid","tw_zero","tw_read","tw_mut_word","tw_write"];
function unit(name){const m=parentText.match(new RegExp("^fn "+name+"\\([^]*?^end\\n","m"));if(!m)throw Error("complete parent helper "+name);return m[0];}
function maker(){let lines=[],n=0;return{
 line:s=>lines.push(s),
 value:(type,op,args=[],annotation="")=>{let v="r"+(++n);lines.push("  "+v+":"+type+" = "+op+"("+args.join(",")+")"+(annotation?" "+annotation:""));return v;},
 text:()=>lines.join("\n")+"\n"
};}
function c(e,v,type="u64"){return e.value(type,"const",[],'{"value":'+String(v)+'}');}
function read(e,root,at,mutable=false){return e.value("u64","call",[root,c(e,at)],'{"function":"'+(mutable?"tw_mut_word":"tw_read")+'"}');}
function cmp(e,op,a,b){return e.value("bool","compare."+op,[a,b]);}
function both(e,items){if(!items.length)throw Error("nonempty conjunction");return items.slice(1).reduce((a,b)=>e.value("bool","bool.and",[a,b]),items[0]);}
function write(e,root,at,v){return e.value("u32","call",[root,c(e,at),v],'{"function":"tw_write"}');}
const a=maker();
a.line("fn native_task_consumed_slot_rearm_v1(request:readbuf,ledger:mutbuf,reply:mutbuf) -> (u64) effects(read,write,trap) entry(start)");
a.line("block start(request:readbuf,ledger:mutbuf,reply:mutbuf)");
const shapes=[["request",64],["ledger",128],["reply",32]].map(([r,n])=>cmp(a,"eq",a.value("usize","buffer.len",[r]),c(a,n,"usize")));
const shape=both(a,shapes);
a.line("  branch "+shape+" check(request,ledger,reply) shape()");
a.line("block check(check_request:readbuf,check_ledger:mutbuf,check_reply:mutbuf)");
const loan=a.value("readbuf","borrow.read",["check_ledger"]);
const status=a.value("u64","call",["check_request",loan],'{"function":"tr_rearm_check"}');
a.line("  _ = loan.end("+loan+")");
a.line("  branch "+cmp(a,"eq",status,c(a,0))+" commit(check_request,check_ledger,check_reply) refused("+status+")");
a.line("block commit(commit_request:readbuf,commit_ledger:mutbuf,commit_reply:mutbuf)");
const epoch=read(a,"commit_ledger",16,true),oldInc=read(a,"commit_ledger",56,true),parentPid=read(a,"commit_ledger",24,true),parentInc=read(a,"commit_ledger",32,true),consumed=read(a,"commit_ledger",104,true),newPid=read(a,"commit_request",48);
const one=c(a,1),zero=c(a,0),nextEpoch=a.value("u64","int.add.wrap",[epoch,one]),nextInc=a.value("u64","int.add.wrap",[oldInc,one]);
for(const [at,val] of [[48,newPid],[56,nextInc],[64,parentPid],[72,parentInc],[80,one],[88,zero],[96,zero],[104,zero],[112,newPid],[120,zero],[16,nextEpoch]])write(a,"commit_ledger",at,val);
for(const [at,val] of [[0,newPid],[8,nextInc],[16,nextEpoch],[24,consumed]])write(a,"commit_reply",at,val);
a.line("  ret("+zero+")");
a.line("block refused(refused_status:u64)");
a.line("  ret(refused_status)");
a.line("block shape()");
a.line("  ret("+c(a,"18446744073709551594")+")");
a.line("end");
const b=maker();
b.line("fn tr_rearm_check(request:readbuf,ledger:readbuf) -> (u64) effects(read,trap) entry(start)");
b.line("block start(request:readbuf,ledger:readbuf)");
const q=Array.from({length:8},(_,i)=>read(b,"request",i*8)),z=c(b,0),o=c(b,1),pidMax=c(b,2147483647);
const formatConditions=[cmp(b,"eq",q[0],o),cmp(b,"eq",q[7],z),cmp(b,"ne",q[1],z),cmp(b,"ne",q[3],z),cmp(b,"ne",q[5],z)];
for(const ix of [2,4,6])formatConditions.push(cmp(b,"gt",q[ix],z),cmp(b,"le",q[ix],pidMax));
formatConditions.push(cmp(b,"ne",q[6],q[2]));
b.line("  branch "+both(b,formatConditions)+" canonical(request,ledger) format()");
b.line("block canonical(canonical_request:readbuf,canonical_ledger:readbuf)");
const valid=b.value("bool","call",["canonical_ledger"],'{"function":"tw_ledger_valid"}');
b.line("  branch "+valid+" handles(canonical_request,canonical_ledger) bad_ledger()");
b.line("block handles(handles_request:readbuf,handles_ledger:readbuf)");
const pairs=[[8,16],[16,24],[24,32],[32,48],[40,56]];
const matches=pairs.map(([x,y])=>cmp(b,"eq",read(b,"handles_request",x),read(b,"handles_ledger",y)));
b.line("  branch "+both(b,matches)+" state(handles_ledger) stale()");
b.line("block state(state_ledger:readbuf)");
const state=read(b,"state_ledger",80),consumedState=c(b,3);
b.line("  branch "+cmp(b,"eq",state,consumedState)+" room(state_ledger) not_consumed()");
b.line("block room(room_ledger:readbuf)");
const e=read(b,"room_ledger",16),i=read(b,"room_ledger",56),lastRearm=c(b,"18446744073709551612"),lastInc=c(b,"18446744073709551615");
const room=both(b,[cmp(b,"le",e,lastRearm),cmp(b,"lt",i,lastInc)]);
b.line("  branch "+room+" okay() exhausted()");
for(const [label,value] of [["okay","0"],["format","18446744073709551594"],["bad_ledger","18446744073709551611"],["stale","18446744073709551605"],["not_consumed","18446744073709551502"],["exhausted","18446744073709551541"]]){b.line("block "+label+"()");b.line("  ret("+c(b,value)+")");}
b.line("end");
const originalHeader=parentText.slice(0,parentText.indexOf("\n"));
const source=originalHeader+"\nexports(native_task_consumed_slot_rearm_v1)\n"+a.text()+b.text()+helpers.map(unit).join("");
const sourceIdentity=I.identity(source);
const wholeInverse={schema:"heptakernel.task-consumed-slot-rearm-v1.whole-program-derivation.v1",meaning:"Complete reversible donor derivation for a new absent path; it is not an in-place modification of the original provider.",parent_identity:I.identity(parentText),child_identity:sourceIdentity,edits:[{label:"whole standalone program",position:0,old:parentText,new:source}]};
const preservedHelpers=helpers.map(name=>({name,parent_start:parentText.indexOf(unit(name)),child_start:source.indexOf(unit(name)),identity:I.identity(unit(name)),full_text:unit(name)}));
return{source,source_identity:sourceIdentity,whole_inverse:wholeInverse,preserved_helpers:preservedHelpers,new_functions:[{name:"native_task_consumed_slot_rearm_v1",identity:I.identity(a.text())},{name:"tr_rearm_check",identity:I.identity(b.text())}],actual_subject_execution:false};
})