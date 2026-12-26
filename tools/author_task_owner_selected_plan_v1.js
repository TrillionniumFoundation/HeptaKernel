(function buildOwnerSelectedPlan(parent,I){
"use strict";
const checks=[]; const check=(name,ok)=>{if(!ok)throw Error(name);checks.push(name);};
check("exact constructor parent",I.identity(parent).git_blob==="280cc334348f6279c33cddbe338ddf4642fb3f21");
const out=[], fnMeta=[];let n=0;
function fn(name,args,ret,effects){n=0;fnMeta.push({name,args,ret,effects});out.push("fn "+name+"("+args.map(a=>a.join(":")).join(",")+") -> ("+ret+") effects("+effects+") entry(start)");}
function block(name,args){out.push("block "+name+"("+args.map(a=>a.join(":")).join(",")+")");}
function op(type,code,args,attrs){const v="p"+(++n);out.push("  "+v+":"+type+" = "+code+"("+args.join(",")+")"+(attrs?" "+attrs:""));return v;}
function c(v,t="u64"){return op(t,"const",[],'{"value":'+String(v)+'}');}
function cmp(opc,a,b){return op("bool","compare."+opc,[a,b]);}
function and(a,b){return op("bool","bool.and",[a,b]);}
function or(a,b){return op("bool","bool.or",[a,b]);}
function eq(a,b){return cmp("eq",a,b);}
function neq(a,b){return cmp("ne",a,b);}
function read(b,at){return op("u64","call",[b,c(at)],'{"function":"gao_read"}');}
function all(a){return a.slice(1).reduce((x,y)=>and(x,y),a[0]);}
function call(t,name,args){return op(t,"call",args,'{"function":"'+name+'"}');}
function branch(v,yes,ya,no,na=[]){out.push("  branch "+v+" "+yes+"("+ya.join(",")+") "+no+"("+na.join(",")+")");}
function ret(v){out.push("  ret("+v+")");}
function done(){out.push("end");}
function boolEnds(){block("yes",[]);ret(c(true,"bool"));block("no",[]);ret(c(false,"bool"));done();}
function round8(v){return eq(op("u64","bit.and",[v,c(7)]),c(0));}

fn("osp_window",[["frame","u64"],["top","u64"]],"bool","trap");
block("start",[["frame","u64"],["top","u64"]]);
const lower=op("u64","int.sub.wrap",["top",c(16376)]);
const upper=op("u64","int.sub.wrap",["top",c(160)]);
ret(all([round8("frame"),round8("top"),cmp("gt","top",c(16376)),cmp("le","top",c(1073741824)),cmp("gt","frame",c(0)),cmp("ge","frame",lower),cmp("le","frame",upper)]));done();

fn("osp_geometry",[["b","readbuf"]],"bool","read,trap");
block("start",[["b","readbuf"]]);
const owner=read("b",48),s0=read("b",56),s1=read("b",64);
const cells=[owner,s0,s1].map(v=>all([round8(v),cmp("gt",v,c(0)),cmp("lt",v,c(1073741824))]));
branch(all([...cells,neq(owner,s0),neq(owner,s1),neq(s0,s1)]),"windows",["b"],"no");
block("windows",[["wb","readbuf"]]);
const f0=read("wb",88),f1=read("wb",96),t0=read("wb",104),t1=read("wb",112);
const w0=call("bool","osp_window",[f0,t0]),w1=call("bool","osp_window",[f1,t1]);
const l0=op("u64","int.sub.wrap",[t0,c(16376)]),l1=op("u64","int.sub.wrap",[t1,c(16376)]);
branch(all([w0,w1,or(cmp("le",t0,l1),cmp("le",t1,l0))]),"cell0",["wb"],"no");
for(let j=0;j<3;j++){
 const bb="b"+j;block("cell"+j,[[bb,"readbuf"]]);
 const cell=read(bb,48+8*j),t0=read(bb,104),t1=read(bb,112);
 const l0=op("u64","int.sub.wrap",[t0,c(16376)]),l1=op("u64","int.sub.wrap",[t1,c(16376)]);
 const good=and(or(cmp("lt",cell,l0),cmp("ge",cell,t0)),or(cmp("lt",cell,l1),cmp("ge",cell,t1)));
 branch(good,j===2?"slots":"cell"+(j+1),[bb],"no");
}
block("slots",[["sb","readbuf"]]);
const m0=read("sb",72),m1=read("sb",80),g=read("sb",16);
const even=eq(op("u64","bit.and",[g,c(1)]),c(0));
const val0=read("sb",120),val1=read("sb",128),fr0=read("sb",88),fr1=read("sb",96);
const want0=op("u64","select",[even,c(0),fr0]),want1=op("u64","select",[even,fr1,c(0)]);
branch(all([cmp("lt",m0,c(2)),cmp("lt",m1,c(2)),neq(m0,m1),eq(val0,want0),eq(val1,want1)]),"yes",[],"no");boolEnds();

fn("osp_request_match",[["a","readbuf"],["r","readbuf"]],"bool","read,trap");
block("start",[["a","readbuf"],["r","readbuf"]]);
const selected=read("a",24);branch(cmp("lt",selected,c(2)),"w0",["a","r"],"no");
const fields=[
 {q:0,value:"3544425563450458440"},{q:8,value:1},{q:16,a:16},{q:24,a:656},{q:32,a:24},
 {q:40,parent:192,child:256},{q:48,parent:200,child:264},{q:56,parent:1080,child:1464},
 {q:64,parent:1088,child:1472},{q:72,a:1744},{q:80,address:true},{q:88,parent:1752,child:1760},
 {q:96,parent:240,child:304},{q:104,parent:1096,child:1480},{q:112,parent:1104,child:1488},
 {q:120,parent:1112,child:1496},{q:128,value:0},{q:136,value:0}];
for(let j=0;j<fields.length;j++){
 const z=fields[j],a="a"+j,r="r"+j;block("w"+j,[[a,"readbuf"],[r,"readbuf"]]);
 let want;
 if(Object.prototype.hasOwnProperty.call(z,"value"))want=c(z.value);
 else if(z.a!==undefined)want=read(a,z.a);
 else{
 const par=eq(read(a,24),c(0));
 if(z.address)want=op("u64","int.add.wrap",[read(a,1744),op("u64","select",[par,c(320),c(480)])]);
 else want=call("u64","gao_read",[a,op("u64","select",[par,c(z.parent),c(z.child)])]);
 }
 branch(eq(read(r,z.q),want),j===17?"frame":"w"+(j+1),[a,r],"no");
}
block("frame",[["fa","readbuf"],["fr","readbuf"]]);
const parentBit=eq(read("fa",24),c(0)),offset=op("u64","select",[parentBit,c(320),c(480)]);
ret(call("bool","asr_frame_equal",["fa","fr",offset]));block("no",[]);ret(c(false,"bool"));done();

fn("native_task_owner_selected_plan_v1",[["a","readbuf"],["b","readbuf"],["out","mutbuf"]],"u64","read,write,trap");
block("start",[["a","readbuf"],["b","readbuf"],["out","mutbuf"]]);
branch(all([["a",1960],["b",464],["out",304]].map(([v,len])=>eq(op("usize","buffer.len",[v]),c(len,"usize")))),"header",["a","b","out"],"shape");
block("header",[["ha","readbuf"],["hb","readbuf"],["ho","mutbuf"]]);
branch(all([eq(read("hb",0),c("3552848952062857032")),eq(read("hb",8),c(1)),eq(read("hb",144),c(0)),eq(read("hb",152),c(0))]),"epoch",["ha","hb","ho"],"shape");
block("epoch",[["ea","readbuf"],["eb","readbuf"],["eo","mutbuf"]]);
const expect=read("eb",16),seen=read("eb",24),eepoch=read("eb",32),sepoch=read("eb",40);
branch(all([eq(expect,seen),eq(eepoch,sepoch),cmp("gt",eepoch,c(0))]),"room",["ea","eb","eo"],"stale");
block("room",[["ra","readbuf"],["rb","readbuf"],["ro","mutbuf"]]);
const prior=read("rb",16);
branch(cmp("le",prior,c("18446744073709551613")),"next",["ra","rb","ro"],"exhausted");
block("next",[["na","readbuf"],["nb","readbuf"],["no","mutbuf"]]);
branch(eq(read("nb",136),op("u64","int.add.wrap",[read("nb",16),c(1)])),"geometry",["na","nb","no"],"shape");
block("geometry",[["ga","readbuf"],["gb","readbuf"],["go","mutbuf"]]);
branch(call("bool","osp_geometry",["gb"]),"mapping",["ga","gb","go"],"shape");
block("mapping",[["ma","readbuf"],["mb","readbuf"],["mo","mutbuf"]]);
const peven=eq(op("u64","bit.and",[read("mb",16),c(1)]),c(0));
const which=op("u64","select",[peven,c(80),c(72)]);
const mapped=call("u64","gao_read",["mb",which]);
const fp=op("u64","select",[peven,c(96),c(88)]);
const realframe=call("u64","gao_read",["mb",fp]);
branch(eq(read("ma",24),mapped),"request",["ma","mb","mo",realframe],"stale");
block("request",[["qa","readbuf"],["qb","readbuf"],["qo","mutbuf"],["qframe","u64"]]);
const v=op("readbuf","borrow.read_range",["qb",c(160,"usize"),c(304,"usize")]);
const match=call("bool","osp_request_match",["qa",v]);
out.push("  _ = loan.end("+v+")");
branch(match,"construct",["qa","qo","qframe"],"stale");
block("construct",[["ca","readbuf"],["co","mutbuf"],["cf","u64"]]);
const result=call("u64","native_task_aggregate_selected_request_v1",["ca","co"]);
const bad=or(or(eq(result,c("18446744073709551594")),eq(result,c("18446744073709551611"))),eq(result,c("18446744073709551605")));
ret(op("u64","select",[bad,result,"cf"]));
for(const [label,value]of [["shape","18446744073709551594"],["stale","18446744073709551500"],["exhausted","18446744073709551541"]]){block(label,[]);ret(c(value));}
done();
const appended=out.join("\n")+"\n";
const oldExport="exports(native_task_aggregate_selected_frame_v1,native_task_aggregate_selected_request_v1)";
const newExport="exports(native_task_aggregate_selected_frame_v1,native_task_aggregate_selected_request_v1,native_task_owner_selected_plan_v1)";
check("one parent export",parent.split(oldExport).length===2);
const body=parent.replace(oldExport,newExport)+(parent.endsWith("\n")?"":"\n")+appended;
check("source bytes cap",I.identity(body).bytes<=131072);
check("lines cap",body.split("\n").length<=4097);
return{source:body,appended,fields,functions:fnMeta,checks,edits:[{label:"exports",position:parent.indexOf(oldExport),old:oldExport,new:newExport},{label:"append owner protocol",position:parent.length,old:"",new:(parent.endsWith("\n")?"":"\n")+appended}]};
})