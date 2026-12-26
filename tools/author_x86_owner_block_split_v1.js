(function splitOwnerF2Start(parent,I){
"use strict";
const expected={bytes:88356,git_blob:"5fd48d0d22791820616d90bac2c79e0609dba785",mode:420,sha256:"7a94ef6c9c7cd9e150731c4d953c7ba58f4f0f8bf40722c9880753972ec4eb45"};
if(I.canonical(I.identity(parent))!==I.canonical(expected))throw Error("complete parent identity");
const start=parent.indexOf("fn f2("),end=parent.indexOf("\nfn f3(",start);
if(start<0||end<0)throw Error("complete f2 boundary");
const f2=parent.slice(start,end),anchor="  topok:bool = bool.and(ss0,dd0)\n";
if(f2.split(anchor).length!==2||f2.includes("block split_geometry("))throw Error("unique split");
const names=["srcslot","srcframe","srctop","dstslot","dstframe","dsttop","zero","limit","span","mask","extent","topok"];
const types=names.map(n=>n==="topok"?"bool":"u64");
const insertion="  jump split_geometry("+names.join(",")+")\nblock split_geometry("+names.map((n,i)=>n+":"+types[i]).join(",")+")\n";
const offset=start+f2.indexOf(anchor)+anchor.length;
const source=parent.slice(0,offset)+insertion+parent.slice(offset);
if(source.slice(0,offset)+source.slice(offset+insertion.length)!==parent)throw Error("whole inverse");
const inverse={schema:"heptakernel.owner-f2-block-split-inverse.v1",parent:expected,candidate:I.identity(source),coordinate_system:"ASCII and UTF8 byte offsets are equal",edits:[{offset_bytes:offset,before:"",after:insertion}],function:"f2",old_block:"start",new_block:"split_geometry",parameters:names.map((name,i)=>({name,type:types[i]})),instruction_order:"Remove the single added jump and new block declaration to recover every original instruction byte in its original order. All other source bytes, function headers, effects, exports, calls and original terminators are retained."};
return {source,inverse};
})
