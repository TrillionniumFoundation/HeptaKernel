function reviewEtherSavedObjects(input,H) {
  const need=(v,m)=>{if(!v)throw Error(m);};
  const bytes=s=>H.utf8Data(s),id=b=>H.identityData(b);
  const eq=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i]);
  const same=(a,b)=>["bytes","sha256","git_blob"].every(k=>a[k]===b[k]);
  const json=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const join=ps=>{let o=new Uint8Array(ps.reduce((n,p)=>n+p.length,0)),i=0;for(const p of ps){o.set(p,i);i+=p.length;}return o;};
  const pack=fields=>{let o=[];for(const[v,w]of fields){let n=BigInt(v);if(n<0)n+=1n<<BigInt(8*w);need(n>=0&&n<(1n<<BigInt(8*w)),"encode integer");for(let i=0;i<w;i++){o.push(Number(n&255n));n>>=8n;}}return Uint8Array.from(o);};
  const u64=values=>pack(values.map(v=>[v,8])),align=n=>Math.ceil(n/8)*8;
  const m=JSON.parse(input.manifest),old=JSON.parse(input.legacy),fixtures=JSON.parse(input.objects);
  need(m.schema==="heptakernel.hia-library-components.v2"&&old.schema==="heptakernel.hia-library-components.v1","schemas");
  need(m.components.length===10&&old.components.length===9&&json(m.components.slice(0,9),old.components),"nine exact legacy rows");
  need(json(m.compiler,old.compiler)&&m.source_profile===old.source_profile,"unchanged compiler/profile");
  need(json(m.metadata_profile,{section:".hia.abi",magic:"HIALVW01",contract:1}),"v2 metadata profile");
  const nodes=new Map(),owners=new Map(),edges=new Map(),bindings=[];
  for(const r of m.components){need(!nodes.has(r.id),"unique id");nodes.set(r.id,r);for(const e of r.exports){need(!owners.has(e.name)&&e.call_sites===0,"unique zero-count export");owners.set(e.name,{provider:r.id,row:e});}}
  for(const r of m.components){
    const deps=new Set();
    for(const imp of r.imports||[]){
      const got=owners.get(imp.name);need(got&&nodes.has(imp.provider)&&got.provider===imp.provider,"actual provider owner");
      const sig=(x,c)=>JSON.stringify([x.name,x.parameters,x.result,x.effects,c]);
      need(sig(imp,imp.contract)===sig(got.row,m.metadata_profile.contract),"signature without call count");
      need(Number.isInteger(imp.call_sites)&&imp.call_sites>0&&got.row.call_sites===0,"consumer/provider tally distinction");
      deps.add(imp.provider);bindings.push({consumer:r.id,provider:imp.provider,name:imp.name,consumer_calls:imp.call_sites,provider_calls:0});
    }
    edges.set(r.id,deps);
  }
  const all=[],done=new Set();
  while(done.size<nodes.size){const r=m.components.find(x=>!done.has(x.id)&&[...edges.get(x.id)].every(n=>done.has(n)));need(r,"whole manifest acyclic");done.add(r.id);all.push(r.id);}
  const selected=new Set(["ether-crc"]),queue=["ether-crc"];
  while(queue.length)for(const n of edges.get(queue.shift()))if(!selected.has(n)){selected.add(n);queue.push(n);}
  const order=all.filter(n=>selected.has(n));need(json(order,["crc32","bitrev","ether-crc"]),"three-provider-first closure");
  const objects=[];
  for(const component of order){
    const r=nodes.get(component),s=fixtures.objects.find(x=>x.id===component);need(s,"saved object exists");
    const raw=H.decode64Data(s.base64),whole=id(raw);need(H.encode64Data(raw)===s.base64&&same(whole,s.object),"complete canonical transport");
    need(whole.bytes===r.expected_object.bytes&&whole.sha256===r.expected_object.sha256,"object pin");
    const n=r.expected_text.bytes,code=raw.slice(64,64+n),codeID=id(code);
    need(code.length===n&&codeID.sha256===r.expected_text.sha256,"complete text");
    const exports=r.exports,imports=r.imports||[],syms=[...exports,...imports],rel=r.expected_relocations||[];
    const strings=join([Uint8Array.of(0),...syms.map(x=>join([bytes(x.name),Uint8Array.of(0)]))]);
    const sn=["",".text",".symtab",".strtab",".shstrtab",".note.GNU-stack",".rela.text",".hia.abi"];
    const names=join(sn.map(x=>join([bytes(x),Uint8Array.of(0)]))),nameAt=[];let at=0;
    for(const name of sn){nameAt.push(at);at+=bytes(name).length+1;}
    const symAt=align(64+n),symBytes=24*(2+syms.length),strAt=symAt+symBytes,namesAt=strAt+strings.length;
    const relAt=align(namesAt+names.length),metaAt=relAt+rel.length*24,metaBytes=32+320*syms.length,shAt=metaAt+metaBytes;
    const header=join([Uint8Array.from([127,69,76,70,2,1,1,...Array(9).fill(0)]),
      pack([[1,2],[62,2],[1,4],[0,8],[0,8],[shAt,8],[0,4],[64,2],[0,2],[0,2],[64,2],[8,2],[4,2]])]);
    const spans=new Map(s.canonical.export_spans.map(x=>[x.name,x]));need(spans.size===exports.length,"all original export spans");
    const symbolParts=[new Uint8Array(24),pack([[0,4],[3,1],[0,1],[1,2],[0,8],[0,8]])],symbolRows=[];
    let off=1;
    for(let i=0;i<syms.length;i++){
      const sym=syms[i],exported=i<exports.length,span=spans.get(sym.name);
      if(exported)need(span&&span.bytes>0&&span.offset>=0&&span.offset+span.bytes<=n,"export extent");
      const value=exported?span.offset:0,size=exported?span.bytes:0;
      symbolParts.push(pack([[off,4],[18,1],[0,1],[exported?1:0,2],[value,8],[size,8]]));
      symbolRows.push({name:sym.name,index:i+2,kind:exported?"export":"import",value,bytes:size});off+=bytes(sym.name).length+1;
    }
    const sorted=[...spans.values()].sort((a,b)=>a.offset-b.offset);
    need(sorted.every((x,i)=>i===0||sorted[i-1].offset+sorted[i-1].bytes<=x.offset),"disjoint exports");
    const metaParts=[join([bytes("HIALVW01"),u64([1,syms.length,320])])];
    for(let i=0;i<syms.length;i++){
      const sym=syms[i],name=bytes(sym.name),pad=new Uint8Array(128);
      need(name.length<=128&&sym.parameters.length<=16,"metadata capacity");pad.set(name);
      metaParts.push(join([u64([i<exports.length?2:1,name.length,sym.parameters.length,sym.result,sym.effects]),
        u64([...sym.parameters,...Array(16-sym.parameters.length).fill(0)]),pad,u64([i+2,sym.call_sites,1])]));
    }
    const metadata=join(metaParts),metaID=id(metadata);
    need(metadata.length===metaBytes&&metaID.bytes===r.expected_metadata.bytes&&metaID.sha256===r.expected_metadata.sha256,"whole metadata bytes");
    const counts=Object.fromEntries(imports.map(x=>[x.name,0])),relParts=[],relRows=[];let end=0;
    for(const x of rel){
      const index=syms.findIndex(y=>y.name===x.import)+2;
      need(imports.some(y=>y.name===x.import)&&x.type===4&&x.addend===-4,"imported PLT32");
      need(Number.isInteger(x.offset)&&x.offset>0&&x.offset+4<=n&&x.offset>=end,"bounded disjoint relocation");
      need(code[x.offset-1]===0xe8&&code.slice(x.offset,x.offset+4).every(b=>b===0),"E8 and four zero displacement bytes");
      relParts.push(u64([x.offset,(BigInt(index)<<32n)|4n,-4]));counts[x.import]++;end=x.offset+4;
      relRows.push({offset:x.offset,import:x.import,symbol_index:index,type:4,addend:-4});
    }
    need(imports.every(x=>counts[x.name]===x.call_sites),"consumer call counts");
    const sections=[
      Array(10).fill(0),[nameAt[1],1,6,0,64,n,0,0,16,0],
      [nameAt[2],2,0,0,symAt,symBytes,3,2,8,24],[nameAt[3],3,0,0,strAt,strings.length,0,0,1,0],
      [nameAt[4],3,0,0,namesAt,names.length,0,0,1,0],[nameAt[5],1,0,0,namesAt+names.length,0,0,0,1,0],
      [nameAt[6],4,0,0,relAt,rel.length*24,2,1,8,24],[nameAt[7],1,0,0,metaAt,metaBytes,0,0,8,0]
    ];
    const table=join(sections.map(x=>pack(x.map((v,i)=>[v,[0,1,6,7].includes(i)?4:8]))));
    const rebuilt=join([header,code,new Uint8Array(symAt-64-n),join(symbolParts),strings,names,
      new Uint8Array(relAt-namesAt-names.length),join(relParts),metadata,table]);
    need(rebuilt.length===shAt+512&&eq(rebuilt,raw)&&same(id(rebuilt),whole),"full original ELF byte reconstruction");
    objects.push({id:component,object:whole,reconstructed:id(rebuilt),text:codeID,metadata:metaID,
      section_headers:sections,symbols:symbolRows,relocations:relRows,consumer_call_counts:counts,all_bytes_reconstructed:true});
  }
  const total=objects.reduce((a,r)=>({objects:a.objects+r.object.bytes,text:a.text+r.text.bytes,metadata:a.metadata+r.metadata.bytes}),{objects:0,text:0,metadata:0});
  need(json(total,{objects:13712,text:7780,metadata:3296}),"closure byte totals");
  const labels=[...input.fixture.matchAll(/^\s*(positive|negative|manifest_failure|canonical_failure)\("([^"]+)"/gm)].map(m=>({kind:m[1],name:m[2]}));
  need(labels.length===51&&labels.filter(x=>x.kind==="positive").length===10,"literal fixture case count");
  need(input.fixture.includes('for name in ("crc32", "bitrev", "ether-crc"):')&&input.fixture.includes('positive("accept-original-canonical-" + name'),"three-case expansion");
  return {schema:"heptakernel.hia-library-ether-independent-saved-source-data-review.v1",
    status:"COMPLETE_FIXED_MANIFEST_AND_THREE_SAVED_ELF_RECONSTRUCTIONS_PASS",
    whole_component_order:all,resolved:order,bindings,objects,total,
    original_rows_unchanged:9,manifest_components:10,planned_compiler_calls:6,
    planned_fixture_cases:53,planned_fixture_acceptances:12,planned_fixture_rejections:41,
    candidate_builder_executed:false,candidate_fixture_executed:false,author_data_method_executed:false,
    compiler_calls:0,GCC_calls:0,linker_calls:0,native_entries:0,guest_entries:0,
    scope:"Reviewer-authored ordinary JavaScript reconstructs saved original bytes; no candidate Python or subject execution."};
}
