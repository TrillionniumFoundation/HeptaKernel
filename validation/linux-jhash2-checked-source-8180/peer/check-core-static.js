function auditJhash2CoreAsSavedSource(input, identity, binaryIdentity) {
  const need=(v,m)=>{if(!v)throw Error(m);};
  const source=input.source,reference=input.reference,relation=JSON.parse(input.relation),abi=JSON.parse(input.ABI);
  const reconstructed=relation.reference_complete_reconstruction;
  const fragments=[];
  for(const row of reconstructed.fragments){
    const origin=input.upstream[row.upstream.path];need(typeof origin==="string","complete upstream");
    need([...origin].every(c=>c.charCodeAt(0)<128),"ASCII byte offsets");
    need(origin.slice(row.source_offset,row.source_offset+row.bytes)===row.complete_text,"full original fragment");
    const id=identity(row.complete_text);need(id.bytes===row.bytes&&id.sha256===row.sha256&&id.git_blob===row.git_blob,"fragment identity");
    fragments.push({name:row.name,...id});
  }
  need(reconstructed.prefix+reconstructed.fragments.map(x=>x.complete_text).join("")+reconstructed.suffix===reference,"entire reference reconstruction");
  const reader=relation.byte_reader;
  need(input.reader_parent.split(reader.old).length===2&&source.split(reader.new).length===2,"whole old and new readers");
  let changed=reader.old;
  for(const c of reader.contexts){need(changed.split(c.old).length===2,"reader unique forward");changed=changed.replace(c.old,c.new);}
  need(changed===reader.new,"reader whole forward");let reverted=reader.new;
  for(const c of reader.contexts.slice().reverse()){need(reverted.split(c.new).length===2,"reader unique inverse");reverted=reverted.replace(c.new,c.old);}
  need(reverted===reader.old&&reader.contexts.length===2,"reader whole inverse");
  for(const row of relation.original_typedefs){const origin=Object.values(input.upstream).find(t=>identity(t).git_blob===row.source.git_blob);need(origin&&origin.includes(row.text)&&reference.includes(row.text),"original u32 typedef");}
  const names=[...source.matchAll(/^fn ([^(]+)\(/gm)].map(x=>x[1]);
  const blockCount=[...source.matchAll(/^block /gm)].length,operationCount=[...source.matchAll(/^  [a-zA-Z0-9_]+:[a-zA-Z0-9_]+ = /gm)].length,callCount=[...source.matchAll(/ = call\(/g)].length;
  need(names.length===4&&new Set(names).size===4&&blockCount===18&&operationCount===135&&callCount===20,"complete source counts");
  need(source.split("\n")[1]==="exports(native_linux_jhash2_checked)","single exact export");
  need(source.includes("fn native_linux_jhash2_checked(words:readbuf,length:u32,seed:u32) -> (u64) effects(read,trap)"),"typed source ABI");
  need(!source.includes("buffer.store")&&!source.includes("mutbuf")&&!source.includes("imports("),"immutable no-import source");
  const hex=input.metadata_hex.trim();need(/^[0-9a-f]{704}$/.test(hex),"metadata hex");
  const actual=Array.from({length:352},(_,i)=>parseInt(hex.slice(2*i,2*i+2),16));
  need(actual.every((v,i)=>v===input.predicted_metadata[i]),"all independently predicted 352 metadata bytes");
  need(binaryIdentity(actual).git_blob===abi.export.metadata.git_blob,"ABI metadata identity");
  // Static expression DAG matching only: no candidate instruction is evaluated on any numeric input.
  const nodes=[],interned=new Map();
  function node(op,...args){const key=JSON.stringify([op,...args]);if(!interned.has(key)){interned.set(key,nodes.length);nodes.push([op,...args]);}return interned.get(key);}
  function model(text,inputs){
    const env=new Map(Object.entries(inputs)),constants=new Map();
    for(const line of text.split("\n")){
      if(!line.trim())continue;
      let m=line.match(/^  (\w+):u32 = const\(\) \{"value":(\d+)\}$/);
      if(m){constants.set(m[1],Number(m[2]));continue;}
      m=line.match(/^  (\w+):u32 = (int\.add\.wrap|int\.sub\.wrap|bit\.xor)\((\w+),(\w+)\)$/);
      if(m){need(env.has(m[3])&&env.has(m[4]),"defined static arithmetic operands");const op={"int.add.wrap":"add","int.sub.wrap":"sub","bit.xor":"xor"}[m[2]];env.set(m[1],node(op,env.get(m[3]),env.get(m[4])));continue;}
      m=line.match(/^  (\w+):u32 = call\((\w+),(\w+)\) \{"function":"linux_jhash2_rotate32"\}$/);
      if(m){need(env.has(m[2])&&constants.has(m[3]),"static literal rotation");env.set(m[1],node("rotate",env.get(m[2]),constants.get(m[3])));continue;}
      throw Error("Unexpected source statement in static DAG: "+line);
    }
    return env;
  }
  const mixInput={mix_a:node("input","a"),mix_b:node("input","b"),mix_c:node("input","c"),mix_word0:node("input","word0"),mix_word1:node("input","word1"),mix_word2:node("input","word2")};
  const mixStart=source.indexOf("  mix_a0:u32"),mixEnd=source.indexOf("  mix_three:u32");
  need(mixStart>=0&&mixEnd>mixStart,"complete mix expression block");
  const mixActual=model(source.slice(mixStart,mixEnd),mixInput);
  const lanes=[node("add",mixInput.mix_a,mixInput.mix_word0),node("add",mixInput.mix_b,mixInput.mix_word1),node("add",mixInput.mix_c,mixInput.mix_word2)];
  const mixSteps=[[0,2,4,2,1],[1,0,6,0,2],[2,1,8,1,0],[0,2,16,2,1],[1,0,19,0,2],[2,1,4,1,0]];
  for(const [dst,src,rotate,addDst,addSrc] of mixSteps){lanes[dst]=node("xor",node("sub",lanes[dst],lanes[src]),node("rotate",lanes[src],rotate));lanes[addDst]=node("add",lanes[addDst],lanes[addSrc]);}
  need(["mix_a4","mix_b4","mix_c4"].every((x,i)=>mixActual.get(x)===lanes[i]),"all final mix lanes exactly match original assignment dependencies");
  const finalStart=source.indexOf("  final_s14a:u32"),finalEnd=source.indexOf("  ret(final_c3)");
  need(finalStart>=0&&finalEnd>finalStart,"complete final expression block");
  const finalInput={a:node("input","final-a"),b:node("input","final-b"),c:node("input","final-c")};
  const finalActual=model(source.slice(finalStart,finalEnd),finalInput),f=[finalInput.a,finalInput.b,finalInput.c];
  for(const [dst,src,rotate] of [[2,1,14],[0,2,11],[1,0,25],[2,1,16],[0,2,4],[1,0,14],[2,1,24]])f[dst]=node("sub",node("xor",f[dst],f[src]),node("rotate",f[src],rotate));
  need(finalActual.get("final_c3")===f[2],"complete final expression DAG");
  const listing=JSON.parse(input.directory_listing),inventory=JSON.parse(input.inventory);
  need(Array.isArray(listing)&&listing.length===492&&listing.every(x=>x.type==="file"),"whole filename listing");
  const family=listing.filter(x=>/jhash|jenkins/i.test(x.path));need(family.length===0,"no named old family file");
  const ordinary=listing.filter(x=>/^linux_.*\.hepta\.in$/.test(x.name));need(ordinary.length===31,"ordinary source filename count");
  for(const row of inventory.full_linux_component_source_rows){const listed=ordinary.find(x=>x.path===row.path);need(listed&&listed.sha===row.git_blob&&listed.size===row.bytes,"inventory identities bound to complete listing");}
  return {schema:"heptakernel.jhash2-independent-core-static-review.v1",status:"CORE_SOURCE_STATIC_RELATIONS_PASS_FIXTURE_PENDING",source:identity(source),reference:identity(reference),ABI:identity(input.ABI),proof:identity(input.proof),original_fragments:fragments,whole_reference_reconstructed:true,reader_contexts:2,reader_full_forward_inverse:true,source_shape:{functions:names,blocks:blockCount,typed_operations:operationCount,private_calls:callCount},static_symbolic_mix_dependencies_equal:true,static_symbolic_final_dependencies_equal:true,expression_nodes:nodes.length,metadata:binaryIdentity(actual),all352_metadata_bytes_equal:true,independent_filename_scope:{whole_names:492,ordinary_linux_names:31,old_family_named_files:family.length,limit:"Peer checked the complete filename listing and its source identities; author's separate 31-body audit remains its own record."},fixture_review:"PENDING_SEPARATE_FROZEN_INCREMENT",compiler_or_HIA_or_C_or_native_or_guest_executions:0};
}
