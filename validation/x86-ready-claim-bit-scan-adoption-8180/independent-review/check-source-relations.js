(function auditReadyClaimSource(i, id) {
  "use strict";
  const need=(v,m)=>{if(!v)throw Error(m);};
  const pins={original:"a8da731837ffe765cb75ff761d7f756e1e74231a",adopted:"e84c5d490e0d556a386af425a5f10414087d9bba",selector:"e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c",provider:"e14280f013433cae97b001e80c2accbfbb2a4f32",slice:"860020714f716fa1fdda65674bca75c8bb7e157c",consumer:"3e231bdaef32116d817863a4e8c4f14ac3830dd2"};
  const inputs={};
  for(const [k,v] of Object.entries(pins)){inputs[k]=id(i[k]);need(inputs[k].git_blob===v,"whole pin "+k);}
  function parts(t){
    const lines=t.split("\n"),header=lines.slice(0,2).join("\n")+"\n";
    let p=2;const imports=[];while(lines[p].startsWith("import "))imports.push(lines[p++]);
    const rest=lines.slice(p).join("\n"),matches=[...rest.matchAll(/^fn (\w+)\([^\n]*\n[\s\S]*?^end\n/gm)];
    need(matches.map(x=>x[0]).join("")===rest,"whole partition");
    const f=new Map(matches.map(x=>[x[1],x[0]]));need(f.size===matches.length,"unique functions");return {header,imports,f};
  }
  const old=parts(i.original),now=parts(i.adopted),sel=parts(i.selector),pro=parts(i.provider),slice=parts(i.slice);
  function edit(t,a,b){need(t.split(a).length===2,"unique edit");return t.replace(a,b);}
  const before='  pick:u64 = call(mask,num,cursor) {"function":"f1"}\n',after=before.replace('"f1"','"f2"');
  const f2=edit(edit(sel.f.get("native_x86_ready_choose_bit_scan"),"fn native_x86_ready_choose_bit_scan(","fn f2("),'"function":"native_linux_fls64"','"function":"f3"');
  const f3=edit(pro.f.get("native_linux_fls64"),"fn native_linux_fls64(","fn f3("),suffix=f2+f3;
  need(i.adopted===edit(i.original,before,after)+suffix,"whole forward");
  need(edit(i.adopted.slice(0,-suffix.length),after,before)===i.original,"whole inverse");
  need(now.header===old.header&&now.imports.length===0,"header/imports");
  need(now.f.get("f0")===edit(old.f.get("f0"),before,after)&&now.f.get("f1")===old.f.get("f1"),"existing bodies");
  need(now.f.get("f2")===f2&&now.f.get("f3")===f3,"new bodies");
  need(i.slice==="hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\nexports(f2)\n"+suffix,"whole slice");
  const graph=p=>[...p.f].map(([name,body])=>{const calls=[...body.matchAll(/"function":"([^"]+)"/g)].map(x=>x[1]);for(const t of calls)need(p.f.has(t),"local closure");return {name,declaration:body.split("\n")[0],identity:id(body),calls};});
  const original=graph(old),adopted=graph(now),pure=graph(slice);
  need(JSON.stringify(adopted.map(x=>[x.name,x.calls]))===JSON.stringify([["f1",[]],["f0",["f2"]],["f2",["f3"]],["f3",[]]]),"graph");
  need(!/x86\.|effects\([^)]*(privilege|atomic|read|write)|:(mutbuf|readbuf|ptr)/.test(suffix),"pure suffix");
  need(i.consumer.includes('"src/x86_native_ready_claim.hepta").read_bytes()')&&i.consumer.includes('obj,lib=build("claim",source)')&&i.consumer.includes('assert not subprocess.check_output(["nm","-u",str(obj)]).strip()'),"existing consumer");
  return {schema:"heptakernel.ready-claim-independent-source-relations.v1",status:"PASS_EXACT_SOURCE_COMPOSITION_ONLY",inputs,whole_forward_inverse:true,existing_f0_only_call_target_changed:true,existing_f1_header_exports_unchanged:true,canonical_f2_f3_alpha_renaming_only:true,pure_slice_same_bodies:true,appended_bytes:id(suffix).bytes,original_graph:original,adopted_graph:adopted,pure_slice_graph:pure,existing_consumer_reads_changed_source:true,execution:{HIA:0,compiler:0,native:0,old_or_author_methods:0},whole_kernel_qualified:false};
})
