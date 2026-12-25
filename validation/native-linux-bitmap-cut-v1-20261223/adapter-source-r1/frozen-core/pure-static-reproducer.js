/* Pure JavaScript static reproduction for bitmap_cut adapter core.
 * No Python, HIA, VM, compiler, filesystem, network or producer invocation.
 * Input: complete UTF-8 Git texts keyed by actual Git blob SHA; integrity helper e3fce2dd.
 * This reproduces data/identity arithmetic only and confers no SOURCE16/native result.
 */
function cutCorpusCensus(){const out=[],U=4294967295n,entries=["native_linux_bitmap_cut32_v1","native_linux_bitmap_cut64_v1"];function add(entry,label,length,s,d,f,k,n,seed=85,fill=null){out.push({entry,label:entry+"/"+label,length,source_offset:BigInt(s).toString(),destination_offset:BigInt(d).toString(),packed:(BigInt(s)|(BigInt(d)<<32n)).toString(),first:BigInt(f).toString(),cut:BigInt(k).toString(),nbits:BigInt(n).toString(),seed,fill});}
for(let e=0;e<2;e++){const entry=entries[e],w=32*(e+1),u=w/8;
for(const length of [0,3,4,7,8,17])for(const count of [0,1,w,w+1])for(const first of [0,1,w,w+1])for(const cut of [0,1,8,U])for(const [s,d]of [[0,0],[0,1],[1,0]])add(entry,`grid/${length}/${count}/${first}/${cut}/${s}/${d}`,length,s,d,first,cut,count);
for(const count of [w-1,w,w+1,2*w+1]){const required=Math.ceil(count/w)*u;for(const displacement of [-9,-4,-1,0,1,4,9])for(const first of [0,1,w-1,w,w+1,count+3])for(const cut of [0,1,w+1,U])add(entry,`overlap/${count}/${displacement}/${first}/${cut}`,required+48,24,24+displacement,first,cut,count,163);}
const alias=[[0,0,0],[1,1,1],[w-1,7,w+1],[w+1,w,2*w-1],[0,U,w],[2*w+1,1,1]];
for(let index=0;index<alias.length;index++){const [f,k,n]=alias[index];for(const high of [1n,0x7fffffffn,U])for(const field of ["first","cut","nbits","all"]){const v=(x,key)=>BigInt(x)|((field===key||field==="all")?high<<32n:0n);add(entry,`raw-alias/${index}/${high}/${field}`,72,3,11,v(f,"first"),v(k,"cut"),v(n,"nbits"),37);}}
for(let byte=0;byte<256;byte++)add(entry,`dirty-padded-tail/${byte}`,2*u+3,0,u+1,0,1,1,85,byte);
const boundary=[
["zero-no-arena",0,0,0,0,0,0],["zero-source-one-past",8,8,0,0,U,0],["zero-source-keep-missing",8,8,0,1,0,0],["zero-destination-one-past",8,0,8,0,0,0],["zero-destination-last-word",64,64,64-u,0,0,0],["zero-needs-whole-word",u-1,0,0,0,0,0],["first-beyond-prefix",64,0,24,2*w+1,1,1],["first-beyond-logical-tail",64,0,16,w+3,1,w+1],["first-aligned-beyond-prefix",64,64,0,w,U,0],["source-prefix-short",u,1,0,0,1,1],["destination-prefix-short",u,0,1,0,1,1],["destination-first-short",2*u,0,u,w,0,1],["source-keep-short",2*u,u,0,w+1,0,1],["source-keep-not-needed",2*u,u,0,w,0,1],["full-nbits",4096,0,0,0,1,32768],["max-overlap-backward",4097,0,1,1,1,32768],["max-overlap-forward",4097,1,0,1,1,32768],["max-disjoint-backward",8192,0,4096,1,1,32768],["max-disjoint-forward",8192,4096,0,1,1,32768],["max-cut",8192,4096,4096,0,U,32768],["first-after-prefix-extra-word",8192,0,0,32768,1,32768],["first-at-arena-end",8192,0,0,65535,U,0],["first-past-arena-end",8192,0,0,65536,0,0],["first-full-u32",64,0,0,U,0,1],["nbits-cap-refusal",8192,0,0,0,0,32769],["arena-cap-before-zero",8193,0,0,0,0,0],["source-offset-full-u32",64,U,0,0,0,0],["destination-offset-full-u32",64,0,U,0,0,0],["both-offsets-full-u32",64,U,U,0,0,0],["nbits-zero-high-alias",32,0,8,1,1,0xffffffff00000000n],["cut-zero-high-alias",32,0,8,1,0xffffffff00000000n,1],["first-zero-high-alias",32,0,8,0xffffffff00000000n,1,1]];
for(const [label,len,s,d,f,k,n]of boundary)add(entry,"boundary/"+label,len,s,d,f,k,n,201);
for(const count of [1,w+1,2*w+1]){const req=Math.ceil(count/w)*u;for(const first of [0,1,w-1,w]){const suffix=Math.max(0,req-Math.floor(first/w)*u)*8;for(const k of [0,7,8,Math.max(0,suffix-1),suffix,suffix+1,U])add(entry,`shift-boundary/${count}/${first}/${k}`,48,2,5,first,k,count,19);}}
for(let i=0;i<4;i++)add(entry,"intentional-identical-duplicate",24,0,1,1,1,33,111);
}return out;}

function cutLayout(width,length,packedWord,firstWord,cutWord,countWord){const M=0xffffffffn,packed=BigInt(packedWord),first=Number(BigInt(firstWord)&M),cut=Number(BigInt(cutWord)&M),count=Number(BigInt(countWord)&M),source=Number(packed&M),destination=Number(packed>>32n),unit=width/8,extent=Math.ceil(count/width)*unit,firstByte=Math.floor(first/width)*unit,remainder=first%width;const gates=[[length<=8192,"arena-cap"],[count<=32768,"nbits-cap"],[source<=length,"source-offset"],[destination<=length,"destination-offset"],[extent<=length-source,"source-prefix"],[extent<=length-destination,"destination-prefix"],[firstByte+unit<=length-destination,"destination-first-word"],[remainder===0||firstByte+unit<=length-source,"source-keep-word"]];return {width,length,source,destination,first,cut,count,unit,extent,firstByte,remainder,reason:gates.find(x=>!x[0])?.[1]??null};}

function cutPerBit(width,initialHex,packed,first,cut,count){const f=cutLayout(width,initialHex.length/2,packed,first,cut,count),before=Uint8Array.from(initialHex.match(/../g)||[],x=>parseInt(x,16)),out=before.slice(),bit=(v,i)=>(v[Math.floor(i/8)]>>(i%8))&1,set=(v,i,b)=>{const p=Math.floor(i/8),m=1<<(i%8);v[p]=b?v[p]|m:v[p]&~m;};if(f.reason)return {status:"18446744073709551594",hex:initialHex,reason:f.reason};const keep=[];for(let j=0;j<f.remainder;j++)keep.push(bit(before,(f.source+f.firstByte)*8+j));for(let j=0;j<f.extent;j++)out[f.destination+j]=before[f.source+j];if(f.firstByte<f.extent&&f.cut){const origin=out.slice(),suffix=(f.extent-f.firstByte)*8;for(let j=0;j<suffix;j++){const from=j+f.cut,b=from<suffix?bit(origin,(f.destination+f.firstByte)*8+from):0;set(out,(f.destination+f.firstByte)*8+j,b);}}
for(let j=0;j<f.remainder;j++)set(out,(f.destination+f.firstByte)*8+j,keep[j]);return {status:"0",hex:Array.from(out,v=>v.toString(16).padStart(2,"0")).join(""),reason:null};}

function hiaShape(source){let fn="",types={},blocks={},edges=[],typedMax=0,physicalMax=0,blockCounts={},instructions=0,stores=0;const checks=[];function ck(name,ok){if(!ok)throw Error(name);checks.push({name,pass:true});}
for(const line of source.split("\n")){if(line.startsWith("fn ")){fn=line.slice(3).split("(")[0];blockCounts[fn]=0;}else if(line.startsWith("block ")){const m=/^block (\w+)\(([^()]*)\)$/.exec(line);ck("block syntax "+fn+" "+m?.[1],!!m);const ps=m[2]?m[2].split(",").map(p=>p.split(":")):[];types=Object.fromEntries(ps);const kinds=ps.map(x=>x[1]),physical=kinds.reduce((s,k)=>s+(["readbuf","mutbuf"].includes(k)?2:1),0);typedMax=Math.max(typedMax,kinds.length);physicalMax=Math.max(physicalMax,physical);ck("block cap "+fn+" "+m[1],ps.length<=16&&physical<=16&&Object.keys(types).length===ps.length);blocks[fn+"/"+m[1]]=kinds;blockCounts[fn]++;}else if(line.startsWith("  ")){instructions++;const x=line.trim();if(x.includes(" = ")){const [target,instruction]=x.split(" = ");if(target==="_"){const match=/^buffer.store\(([^()]*)\)$/.exec(instruction);ck("exact discarded store syntax "+fn+" "+stores,!!match);const ks=match[1].split(",").map(x=>types[x]);ck("exact store operand types "+fn+" "+stores,JSON.stringify(ks)===JSON.stringify(["mutbuf","usize","u8"]));stores++;}else{const [n,k]=target.split(":");ck("local unique "+fn+" "+n,!(n in types)&&!!k);types[n]=k;}}if(/^(jump|branch) /.test(x)){for(const m of x.matchAll(/(\w+)\(([^()]*)\)/g)){const names=m[2]?m[2].split(","):[],kinds=names.map(n=>types[n]);ck("jump known/cap "+fn+" "+m[1],kinds.every(Boolean)&&kinds.length<=16&&kinds.reduce((s,k)=>s+(["readbuf","mutbuf"].includes(k)?2:1),0)<=16);edges.push({destination:fn+"/"+m[1],types:kinds});}}}}
for(const [i,e]of edges.entries())ck("typed destination "+i,JSON.stringify(blocks[e.destination])===JSON.stringify(e.types));const shape={functions:Object.keys(blockCounts).length,blocks:Object.keys(blocks).length,instructions,edges:edges.length,max_typed:typedMax,max_physical:physicalMax,blocks_per_function:blockCounts,discarded_store_instructions:stores};ck("frozen complete HIA shape",shape.functions===2&&shape.blocks===74&&instructions===456&&typedMax===11&&physicalMax===12&&Object.values(blockCounts).every(n=>n===37));return {shape,checks};}

function func(text,name){const re=new RegExp("^def "+name+"\\(","m"),m=re.exec(text);if(!m)throw Error("missing "+name);const st=m.index,n=/^(?:def |class |@)/gm;n.lastIndex=st+1;const z=n.exec(text);return text.slice(st,z?z.index:text.length);}

function lexicalBalance(text){let mode=null,esc=false,stack=[],line=1,comments=false;const pairs={")":"(","]":"[","}":"{"};for(let i=0;i<text.length;i++){const c=text[i];if(c==="\n"){line++;comments=false;}if(comments)continue;if(mode){if(esc){esc=false;continue;}if(c==="\\"){esc=true;continue;}if(mode.length===3){if(text.slice(i,i+3)===mode){mode=null;i+=2;}}else if(c===mode)mode=null;continue;}if(c==="#"){comments=true;continue;}if(c==="'"||c==='"'){mode=text.slice(i,i+3)===c.repeat(3)?c.repeat(3):c;if(mode.length===3)i+=2;continue;}if("([{".includes(c))stack.push({c,line});else if(")]}".includes(c)){const v=stack.pop();if(!v||v.c!==pairs[c])throw Error("delimiter "+line);}}if(mode||stack.length)throw Error("unclosed lexical item");return {lines:line,strings_and_delimiters_balanced:true,not_a_Python_AST_parse:true};}

function checkBitmapCutAdapterCore(textByGit, H) {
  const checks = [], literal_facts = [];
  function ck(name, pass) { if (!pass) throw Error(name); checks.push({name,pass:true}); }
  function need(sha) { const t=textByGit[sha]; ck("complete input "+sha, typeof t==="string" && H.identity(t).git_blob===sha); return t; }
  function same(a,b) { return H.canonical(a)===H.canonical(b); }
  function checkId(text,pin,name) { const i=H.identity(text,pin.mode??420); ck(name, i.bytes===pin.bytes && i.sha256===pin.sha256 && i.git_blob===(pin.git_blob??pin.git_blob_sha) && (pin.mode===undefined||i.mode===pin.mode)); }
  const original=JSON.parse(need("77e5711f0b6ccdccde668fef710ef5ee64e465a6")).files;
  const bundle=JSON.parse(need("237d86b3cf0221f539bc0eefae4fcc77ce2b3421"));
  const files=Object.fromEntries(bundle.files.map(row=>[row.path,{...row,content:row.text}])), manifest=JSON.parse(need("02b2b1b60f0e42fd9a420ca4357aaae8a92daa75"));
  ck("original 47 and candidate 58",Object.keys(original).length===47&&Object.keys(files).length===58);
  ck("manifest count and unique paths",manifest.files.length===58&&new Set(manifest.files.map(x=>x.path)).size===58);
  for(const p of manifest.files) { ck("manifest path exists "+p.path,!!files[p.path]); checkId(files[p.path].content,p,"whole file "+p.path); checkId(files[p.path].content,files[p.path],"bundle identity "+p.path); }
  for(const [path,row] of Object.entries(original)) ck("original complete bytes retained "+path,files[path].content===row.content && ["bytes","sha256","git_blob","mode"].every(k=>files[path][k]===row[k]));
  ck("58 total bytes",manifest.total_bytes===Object.values(files).reduce((n,r)=>n+r.bytes,0)&&manifest.total_bytes===2185133);
  const F="tests/fixtures/linux_bitmap_cut_native_adapter/";
  const text=path=>{ck("source present "+path,typeof files[path]?.content==="string");return files[path].content;};
  const adapter=text("tests/linux_bitmap_cut_native_cases.py");
  const controls=text("tests/test_linux_bitmap_cut_native_cases.py");
  const priv=text(F+"linux_time64_native.private.py.txt");
  const shared=text(F+"linux_time64_native.shared27.py.txt");
  function proof(role,path,parent,current,count,keys,currentKey) {
    const p=JSON.parse(text(path)); ck(role+" edit count",p.edits.length===count);
    checkId(parent,p.parent_identity,role+" complete parent identity");
    checkId(current,p[currentKey],role+" complete candidate identity");
    let forward=parent;
    for(let i=0;i<p.edits.length;i++){
      const e=p.edits[i]; ck(role+" exact edit fields "+i,same(Object.keys(e).sort(),keys.slice().sort()));
      ck(role+" nonempty unique exact original "+i,typeof e.old==="string"&&e.old.length>0&&typeof e.new==="string"&&e.new.length>0&&Number.isSafeInteger(e.position)&&forward.indexOf(e.old)===e.position&&forward.split(e.old).length===2);
      if(keys.includes("count")) ck(role+" exact count one "+i,Number.isInteger(e.count)&&e.count===1);
      forward=forward.slice(0,e.position)+e.new+forward.slice(e.position+e.old.length);
    }
    ck(role+" complete forward equality",forward===current);
    let reverse=current;
    for(const e of p.edits.slice().reverse()) {ck(role+" reverse positioned region "+e.label,reverse.slice(e.position,e.position+e.new.length)===e.new);reverse=reverse.slice(0,e.position)+e.old+reverse.slice(e.position+e.new.length);}
    ck(role+" complete reverse equality",reverse===parent);
    for(const name of p.unchanged_helpers??p.unchanged_functions??[]) ck(role+" whole function "+name,func(parent,name)===func(current,name));
    return p;
  }
  const ap=proof("adapter",F+"adapter-whole-inverse.json",text(F+"linux_bitmap_range_native_cases.py.txt"),adapter,8,["label","position","old","new","count"],"current_identity");
  const cp=proof("controls",F+"controls-whole-inverse.json",text(F+"test_linux_bitmap_range_native_cases.py.txt"),controls,3,["label","position","old","new"],"current_identity");
  const pp=proof("private",F+"private-runner-proposal.json",shared,priv,4,["label","position","old","new"],"candidate_identity");
  ck("12 complete control helpers",cp.unchanged_helpers.length===12);
  ck("36 complete native functions",pp.unchanged_functions.length===36);
  function classSpan(source,name){const start=source.indexOf("class "+name);if(start<0)throw Error("class absent");const tail=source.slice(start+1),next=/^(?:def |class |@)/m.exec(tail);return source.slice(start,next?start+1+next.index:source.length);}
  ck("complete GuardedRoot retained",classSpan(shared,"GuardedRoot")===classSpan(priv,"GuardedRoot"));
  ck("strict observer complete body",func(shared,"validate_observation")===func(priv,"validate_observation"));
  const methods=[...controls.matchAll(/^    def (test_[A-Za-z0-9_]+)\(/gm)].map(m=>m[1]);
  ck("16 uniquely named complete methods",methods.length===16&&new Set(methods).size===16&&same(methods,cp.complete_test_method_names));
  function jsonConstant(source,name){const start=source.indexOf(name+" = ");if(start<0)throw Error(name);const marker="json.loads(r'''",a=source.indexOf(marker,start),b=source.indexOf("'''",a+marker.length);return JSON.parse(source.slice(a+marker.length,b));}
  const frozen=jsonConstant(controls,"FROZEN_INPUTS"),pins=jsonConstant(adapter,"AUTHOR_DATA_PINS");
  ck("55 full frozen inputs",frozen.length===55);
  for(const pin of frozen)checkId(text(pin.path),pin,"frozen input "+pin.path);
  ck("36 whole author data pins",pins.length===36&&new Set(pins.map(x=>x.path)).size===36);
  for(const pin of pins)checkId(text(pin.path),pin,"author pin "+pin.path);
  const lock=JSON.parse(text("compatibility/native-linux-bitmap-cut-v1-linux-source-lock.json"));
  ck("actual flat eight-key lock",same(Object.keys(lock).sort(),["schema","repository","commit","selected_functions","scope","files","definitions","exact_source_notes"].sort()));
  ck("fixed Linux source",lock.repository==="gregkh/linux"&&lock.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d");
  ck("23 original Linux file rows",lock.files.length===23);
  for(const row of lock.files){ck("six Linux row fields "+row.upstream_path,same(Object.keys(row).sort(),["bytes","sha256","git_blob","mode","local_path","upstream_path"].sort()));checkId(text(row.local_path),row,"Linux full bytes "+row.local_path);}
  ck("12 complete source definitions",lock.definitions.length===12);
  for(const row of lock.definitions){
    ck("seven definition fields "+row.first_line,same(Object.keys(row).sort(),["upstream_path","first_line","text","bytes","sha256","git_blob","mode"].sort()));
    checkId(row.text,row,"complete definition identity "+row.first_line);
    const upstream=text("tests/linux_reference/bitmap_cut_locked/"+row.upstream_path);
    const lines=upstream.match(/[^\n]*\n|[^\n]+$/g)||[],prefix=lines.slice(0,row.first_line-1).join("");
    ck("definition exact original position "+row.first_line,upstream.slice(prefix.length,prefix.length+row.text.length)===row.text);
  }
  const abi=JSON.parse(text("compatibility/native-linux-bitmap-cut-v1-abi.json"));
  ck("two original exports",abi.exports.length===2&&abi.export_count===2);
  for(const e of abi.exports){ck("one arena ABI "+e.name,same(e.parameter_codes,[7,1,1,1,1])&&e.scalar_register_words===6&&e.result_code===1&&e.effect_mask===14&&e.output_argument_index===0);}
  ck("672 metadata",abi.expected_metadata_bytes===672);
  ck("unchanged execution and parser limits",abi.source_interpreter_bounds.instruction_fuel===65536&&abi.source_interpreter_bounds.block_fuel===8192&&abi.source_interpreter_bounds.blocks_per_function===40);
  const shape=hiaShape(text("src/linux_bitmap_cut_v1.hepta"));checks.push(...shape.checks);
  const literalSource=text("tests/fixtures/linux_bitmap_cut_v1/literal-goldens.py.txt");
  const literalRows=literalSource.split("\n").filter(x=>/^\s*\("native_linux_bitmap_cut(?:32|64)_v1",/.test(x));
  ck("128 original complete literal rows",literalRows.length===128);
  const literalStats={success:0,refused:0};
  for(let i=0;i<literalRows.length;i++){
    const m=/^\s*\("(native_linux_bitmap_cut(32|64)_v1)", "([0-9a-f]*)", (\d+), (\d+), (\d+), (\d+), (\d+), "([0-9a-f]*)"\),\s*$/.exec(literalRows[i]);
    ck("eight-field literal exact lexical grammar "+i,!!m);
    const computed=cutPerBit(Number(m[2]),m[3],m[4],m[5],m[6],m[7]);
    ck("complete independent bit-addressed fact "+i,computed.status===m[8]&&computed.hex===m[9]);
    literalStats[computed.status==="0"?"success":"refused"]++;
    literal_facts.push({index:i,entry:m[1],complete_original_literal_text:literalRows[i].trim(),numeric_tokens:m.slice(4,9),initial_bytes:m[3].length/2,status:m[8],whole_arena_equal:true});
  }
  ck("114 successful and 14 refusal facts",literalStats.success===114&&literalStats.refused===14);
  const guardMatch=/^GUARD = (\d+)$/m.exec(shared); ck("complete original guard length",!!guardMatch&&guardMatch[1]==="32"); const guardBytes=Number(guardMatch[1]);
  const rows=cutCorpusCensus(),per_export={},labels=new Map(),reasons={},seen=new Set();let payload=0,roots=0;
  ck("all4544 original corpus metadata rows",rows.length===4544);
  for(let i=0;i<rows.length;i++){const r=rows[i],width=r.entry.includes("32")?32:64;labels.set(r.label,(labels.get(r.label)||0)+1);const id=String(i).padStart(6,"0")+"/"+r.label;ck("lossless unique ordinal ID "+i,!seen.has(id));seen.add(id);const q=per_export[r.entry]??={cases:0,payload_bytes:0,success:0,refused:0};q.cases++;q.payload_bytes+=r.length;payload+=r.length;const a=cutLayout(width,r.length,r.packed,r.first,r.cut,r.nbits),reason=a.reason??"success";q[a.reason?"refused":"success"]++;reasons[reason]=(reasons[reason]||0)+1;for(let alignment=0;alignment<8;alignment++)roots+=guardBytes+alignment+r.length+guardBytes;}
  ck("planned calls and complete root bytes",rows.length*8===36352&&payload===276928&&roots===4669184&&2*roots===9338368);
  ck("original4534 distinct labels retained",labels.size===4534);
  ck("corpus two2272 counts",Object.values(per_export).every(x=>x.cases===2272));
  ck("complete admission totals",reasons.success===2846&&rows.length-reasons.success===1698);
  const lexical=[["adapter",adapter],["controls",controls],["private",priv]].map(([role,t])=>({role,...lexicalBalance(t)}));
  return {schema:"heptakernel.bitmap-cut-adapter-static-reproduction.v1",status:"STATIC_ONLY_NOT_SOURCE16",checks,literal_facts,shape:shape.shape,methods,corpus:{source_rows:rows.length,unique_original_labels:labels.size,per_export,payload_bytes_per_one_alignment:payload,native_calls:rows.length*8,roots:rows.length*8,one_state_full_root_bytes:roots,two_state_full_root_bytes:roots*2,admission_counts:reasons},lexical,project_executions:0,H_calls:0,producer_starts:0,main_writes:0};
}
checkBitmapCutAdapterCore
