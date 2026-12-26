(function buildOwnerSelectedMutation(parent,I){
"use strict";
if(I.identity(parent).git_blob!=="727763b5328ddfd92fbb1a9892d16e03154e43e4")throw Error("exact 26-function parent");
const match=/^fn f25\([\s\S]*?^end\n/m.exec(parent);if(!match)throw Error("whole f25");
const original=match[0],edits=[];let body=original;
function edit(before,after){
 const at=body.indexOf(before);if(at<0||body.indexOf(before,at+before.length)>=0)throw Error("unique local span: "+before.slice(0,120));
 body=body.slice(0,at)+after+body.slice(at+before.length);
 edits.push({offset:at,before,after});
}
edit("fn f25(r:u64,prior:u64,held:u64,current:u64,selected:u64)","fn f26(r:u64,prior:u64,held:u64,current:u64)");
for(const name of ["start","registration","quiet","fields"])edit("block "+name+"(r:u64,prior:u64,held:u64,current:u64,selected:u64)","block "+name+"(r:u64,prior:u64,held:u64,current:u64)");
for(const name of ["registration","quiet","fields"])edit(name+"(r,prior,held,current,selected)",name+"(r,prior,held,current)");
edit("jump initial_token(e,o,prior,held,s0,s1,current,selected,t0,t1)","jump initial_token(e,o,prior,held,s0,s1,current,t0,t1)");
for(const name of ["initial_token","select_cell"])edit("block "+name+"(e:u64,o:u64,prior:u64,held:u64,s0:u64,s1:u64,current:u64,selected:u64,t0:u64,t1:u64)","block "+name+"(e:u64,o:u64,prior:u64,held:u64,s0:u64,s1:u64,current:u64,t0:u64,t1:u64)");
edit("select_cell(e,o,prior,held,s0,s1,current,selected,t0,t1)","select_cell(e,o,prior,held,s0,s1,current,t0,t1)");
edit("branch even geometry(e,o,prior,held,s0,current,t0,s1,selected,t1,chosen) geometry(e,o,prior,held,s1,current,t1,s0,selected,t0,chosen)",
"branch even selected_slot(e,o,prior,held,s0,current,t0,s1,t1,chosen) selected_slot(e,o,prior,held,s1,current,t1,s0,t0,chosen)");
edit("block geometry(e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,st:u64,dst:u64,selected:u64,dt:u64,chosen:u64)",
`block selected_slot(e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,st:u64,dst:u64,dt:u64,chosen:u64)
  matches:bool = compare.eq(chosen,dst)
  branch matches read_token(e,o,prior,held,src,current,st,dst,dt) stale()
block read_token(e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,st:u64,dst:u64,dt:u64)
  _ = x86.fence.mfence()
  observed:u64 = x86.atomic.cmpxchg64(e,held,held)
  exact:bool = compare.eq(observed,held)
  branch exact read_selected(e,o,prior,held,src,current,st,dst,dt) stale()
block read_selected(e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,st:u64,dst:u64,dt:u64)
  zero:u64 = const() {"value":0}
  selected:u64 = x86.atomic.cmpxchg64(dst,zero,zero)
  jump geometry(e,o,prior,held,src,current,st,dst,selected,dt)
block geometry(e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,st:u64,dst:u64,selected:u64,dt:u64)`);
edit(`branch valid selected_cell(e,o,prior,held,src,current,st,dst,selected,dt,chosen) reject()
block selected_cell(e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,st:u64,dst:u64,selected:u64,dt:u64,chosen:u64)
  matches:bool = compare.eq(chosen,dst)
  branch matches snapshot(e,o,prior,held,src,current,st,dst,selected,dt) stale()`,
"branch valid snapshot(e,o,prior,held,src,current,st,dst,selected,dt) reject()");
for(const name of ["publish_token","publish","committed_token","committed_state"])
 edit("block "+name+"(e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,dst:u64)","block "+name+"(e:u64,o:u64,prior:u64,held:u64,src:u64,current:u64,dst:u64,selected:u64)");
for(const name of ["publish_token","publish","committed_token","committed_state"])
 edit(name+"(e,o,prior,held,src,current,dst)",name+"(e,o,prior,held,src,current,dst,selected)");
edit("committed_final(e,held)","committed_final(e,held,selected)");
edit("block committed_final(e:u64,held:u64)","block committed_final(e:u64,held:u64,selected:u64)");
edit("branch exact done() committed_failure()","branch exact done(selected) committed_failure()");
edit(`block refusal(cause:u64)

  ret(cause)
block done()
  status:u64 = const() {"value":0}
  ret(status)`,`block refusal(cause:u64)
  status:u64 = const() {"value":0}
  ret(status)
block done(selected:u64)
  ret(selected)`);
for(const [label,value]of [["reject",6],["stale",9],["partial",13],["committed_failure",14]])
 edit("block "+label+"()\n  status:u64 = const() {\"value\":"+value+"}","block "+label+"()\n  status:u64 = const() {\"value\":0}");
let reversed=body;for(const e of [...edits].reverse()){if(reversed.slice(e.offset,e.offset+e.after.length)!==e.after)throw Error("local inverse");reversed=reversed.slice(0,e.offset)+e.before+reversed.slice(e.offset+e.after.length);}
if(reversed!==original)throw Error("whole local inverse");
const oldExports="exports(f0,f1,f2,f3,f4,f17,f19,f21,f22,f25)",newExports="exports(f0,f1,f2,f3,f4,f17,f19,f21,f22,f25,f26)";
const at=parent.indexOf(oldExports);if(at<0||parent.indexOf(oldExports,at+1)>=0)throw Error("exports");
let source=parent.slice(0,at)+newExports+parent.slice(at+oldExports.length);
const appendOffset=source.length;source+="\n"+body;
const inverse={schema:"heptakernel.owner-selected-mutation-whole-inverse.v1",parent:I.identity(parent),child:I.identity(source),edits:[{offset:at,before:oldExports,after:newExports},{offset:appendOffset,before:"",after:"\n"+body}],local_f25_derivation:{parent_body:I.identity(original),child_body:I.identity(body),edits}};
let restore=source;for(const e of [...inverse.edits].reverse()){if(restore.slice(e.offset,e.offset+e.after.length)!==e.after)throw Error("whole inverse span");restore=restore.slice(0,e.offset)+e.before+restore.slice(e.offset+e.after.length);}if(restore!==parent)throw Error("whole inverse identity");
return{source,inverse,derivation_edit_count:edits.length,entry:"f26",status:"STATIC_SOURCE_UNEXECUTED",scope:"Append-only HIA selection/mutation entry, four u64 arguments. No compiler, VM, HIA, kernel, native, or physical operation executed."};
})
