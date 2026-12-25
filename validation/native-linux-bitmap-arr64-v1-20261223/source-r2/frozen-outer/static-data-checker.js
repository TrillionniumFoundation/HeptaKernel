({
  verify: function verifyArr64OuterData(input,I){
 const checks=[];const check=(ok,label,details)=>{const row={label,pass:!!ok};if(details!==undefined)row.details=details;checks.push(row);if(!ok)throw Error(label);};
 const same=(a,b)=>I.canonical(a)===I.canonical(b),ident=(s)=>I.identity(s),fields=r=>Object.fromEntries(["bytes","sha256","git_blob","mode"].map(k=>[k,r[k]]));
 const files=input.files,sel=input.selection,by=new Map(files.map(f=>[f.path,f]));
 check(files.length===58&&by.size===58,"58 exact unique complete source files");
 for(const f of files)check(same(ident(f.content),fields(f)),"complete source bytes "+f.path);
 check(files.reduce((n,f)=>n+f.bytes,0)===1677139,"complete source body bytes 1677139");
 check(same(sel.files.map(f=>[f.path,fields(f)]),files.map(f=>[f.path,fields(f)])),"all selected58 identities unchanged");
 const lock=JSON.parse(input.lock),abi=JSON.parse(input.abi);
 check(same(Object.keys(lock).sort(),["commit","definitions","exact_source_notes","files","repository","schema","scope","selected_functions"]),"actual flat lock eight top-level keys");
 check(lock.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"&&lock.repository==="https://github.com/gregkh/linux","fixed complete Linux source provenance");
 check(lock.files.length===29&&lock.definitions.length===32,"29 full Linux files and32 exact definitions");
 for(const r of lock.files){check(same(Object.keys(r).sort(),["bytes","git_blob","local_path","mode","sha256","upstream_path"]),"Linux six-key row "+r.upstream_path);check(r.local_path==="tests/linux_reference/bitmap_arr64_locked/"+r.upstream_path&&same(fields(r),fields(by.get(r.local_path))),"full original Linux file pin "+r.upstream_path);}
 for(const r of lock.definitions){const s=by.get("tests/linux_reference/bitmap_arr64_locked/"+r.upstream_path).content,p=s.indexOf(r.text);check(same(Object.keys(r).sort(),["bytes","first_line","git_blob","mode","sha256","text","upstream_path"])&&p>=0&&s.indexOf(r.text,p+1)<0&&s.slice(0,p).split("\n").length===r.first_line&&same(fields(r),ident(r.text)),"complete fixed definition and first line "+r.upstream_path+":"+r.first_line);}
 const jsonAssign=name=>{const re=new RegExp("^"+name+" = json\\.loads\\(r'''([\\s\\S]*?)'''\\)","m"),m=input.author.match(re);check(!!m,"one literal JSON author assignment "+name);return JSON.parse(m[1]);};
 const pins=jsonAssign("PINS");check(same(pins,sel.author_pins)&&pins.length===40,"full40 author pins equal selection");
 for(const p of pins)check(same(fields(p),fields(by.get(p.path))),"author complete data identity "+p.path);
 const textAssign=name=>{const triple=input.author.match(new RegExp("^"+name+" = (?:r)?'''([\\s\\S]*?)'''","m"));if(triple){check(true,"full literal source assignment "+name);return triple[1];}const line=input.author.match(new RegExp("^"+name+" = (\\\".*\\\")$","m"));check(!!line,"full JSON-quoted Python source assignment "+name);return JSON.parse(line[1]);};
 check(textAssign("PUBLIC_SOURCE")===input.hia,"whole source author literal");
 check(textAssign("ABI_BYTES")===input.abi,"whole ABI author literal");
 check(textAssign("LINUX_LOCK_BYTES")===input.lock,"whole Linux lock author literal");
 check(same(abi,sel.abi_expected),"complete ABI selection equals actual original");
 check(abi.exports.length===4&&abi.expected_metadata_bytes===1312&&abi.exports.every(x=>same(x.parameter_codes,[6,7,1])&&x.output_argument_index===1&&x.effect_mask===14&&x.scalar_register_words===5),"all four full directional captured-view ABI records");
 const counts={functions:4,blocks:48,instructions:278};check(same(abi.source_counts,counts),"ABI source counts exact");
 check(abi.source_interpreter_bounds.instruction_fuel===65536&&abi.source_interpreter_bounds.block_fuel===8192,"original VM budgets unchanged");
 const regions=new Map([...input.hia.matchAll(/^fn ([a-z][a-z_0-9]*)\([^\n]*\n.*?^end\n/gms)].map(m=>[m[1],m[0]]));
 check(regions.size===4&&same([...regions.keys()],sel.export_order),"four complete HIA regions and exact export order");
 let blocks=0,edges=0,maxTyped=0,maxPhysical=0;
 for(const [entry,text] of regions){
  let scope={};for(const line of text.split("\n")){
   const b=line.match(/^block ([a-z][a-z_0-9]*)\(([^()]*)\)$/);if(b){blocks++;const ps=b[2]?b[2].split(",").map(p=>p.split(":")):[];scope=Object.fromEntries(ps);const phys=ps.reduce((n,p)=>n+(["readbuf","mutbuf"].includes(p[1])?2:1),0);check(ps.length<=16&&phys<=16,"fixed compiler block typed/physical16 "+entry+":"+b[1],{typed:ps.length,physical:phys});maxTyped=Math.max(maxTyped,ps.length);maxPhysical=Math.max(maxPhysical,phys);continue;}
   const a=line.match(/^  ([a-z][a-z_0-9]*):(u64|usize|u8|bool) = /);if(a){scope[a[1]]=a[2];continue;}
   const j=line.match(/^  jump ([a-z][a-z_0-9]*)\(([^()]*)\)$/),br=line.match(/^  branch [a-z][a-z_0-9]* ([a-z][a-z_0-9]*)\(([^()]*)\) ([a-z][a-z_0-9]*)\(([^()]*)\)$/);
   const ts=j?[[j[1],j[2]]]:br?[[br[1],br[2]],[br[3],br[4]]]:[];
   for(const [target,args]of ts){edges++;const xs=args?args.split(","):[],phys=xs.reduce((n,x)=>n+(["readbuf","mutbuf"].includes(scope[x])?2:1),0);check(xs.every(x=>scope[x])&&xs.length<=16&&phys<=16,"fixed compiler edge typed/physical16 "+entry+"->"+target,{typed:xs.length,physical:phys});}
  }
 }
 check(blocks===48&&edges===80&&maxTyped===7&&maxPhysical===9,"complete48 blocks/80 edges and observed maxima7/9");
 const model=input.model,literals=[];
 for(const line of input.literals.split("\n")){
  if(!line.startsWith("    ("))continue;
  const m=line.match(/^    \(("(?:[^"\\]|\\.)*"), ("(?:[^"\\]|\\.)*"), ("[0-9a-f]*"), ("[0-9a-f]*"), ([0-9]+), ([0-9]+), ("[0-9a-f]*"), (None|[0-9]+), (None|[0-9]+)\),$/);
  check(!!m,"strict lexical literal nine-field shape "+literals.length);
  const [label,entry,source,dest]=[1,2,3,4].map(i=>JSON.parse(m[i])),count=m[5],status=m[6],output=JSON.parse(m[7]),inp=m[8]==="None"?null:Number(m[8]),out=m[9]==="None"?null:Number(m[9]);
  const math=model(entry,source,dest,count,true),integer=model(entry,source,dest,count,false);
  check(same(math,integer)&&math.result===status&&math.hex===output&&math.input===inp&&math.output===out,"complete literal dictionary "+label);
  literals.push({label,entry,raw_count_decimal:count,result_decimal:status,input_required_bytes:inp,required_bytes:out,output_sha256:I.sha256(new Uint8Array(output.match(/../g)?.map(x=>parseInt(x,16))||[])),pass:true});
 }
 check(literals.length===128&&new Set(literals.map(x=>x.label)).size===128,"128 distinct full original literal dictionaries");
 const mutation=[];
 for(const row of sel.mutation_plan){
  const region=regions.get(row.entry);check(region&&region.split(row.old).length===2,"numeric unique original source region "+row.label);
  const changed=input.hia.replace(region,region.replace(row.old,row.new));check(same(ident(changed),row.mutated_source),"complete numeric mutant identity "+row.label);
  const m=model(row.entry,row.captured_hex,row.initial_hex,row.raw_nbits_decimal,true);
  const bytes=new Uint8Array(m.hex.match(/../g)?.map(x=>parseInt(x,16))||[]);
  check(m.result===row.correct_result_decimal&&m.input===row.correct_input_required_bytes&&m.output===row.correct_required_bytes&&I.sha256(bytes)===row.correct_output_sha256,"complete correct mutation dictionary "+row.label);
  check(row.correct_result_decimal!==row.predicted_mutant_result_decimal||row.correct_output_sha256!==row.predicted_mutant_output_sha256,"reviewed numeric witness distinguishes full result "+row.label);
  mutation.push({label:row.label,entry:row.entry,correct_result_decimal:m.result,input_required_bytes:m.input,required_bytes:m.output,complete_original_expected_dictionary:true});
 }
 check(mutation.length===96,"96 exact numeric expectations");
 for(const row of sel.parser_plan){const reg=row.entry?regions.get(row.entry):input.hia;check(reg.split(row.old).length===2,"parser unique original region "+row.label);check(same(ident(input.hia.replace(reg,reg.replace(row.old,row.new))),row.mutated_source),"parser exact full mutated bytes "+row.label);}
 check(sel.parser_plan.length===48,"48 exact parser descriptors");
 const methods=[...input.controls.matchAll(/^    def (test_[a-z_0-9]+)\(/gm)].map(m=>m[1]);check(methods.length===20&&same(methods,sel.test_methods),"complete20 method names exact");
 check(!/\block\["linux"\]|\bself\.lock\["linux"\]/.test(input.prepare+input.controls),"active lock consumers do not assume nonexistent nested linux object");
 check(input.prepare.includes('set(lock) == {"schema", "repository", "commit", "scope", "files", "definitions"')&&input.prepare.includes('len(lock["files"]) == 29')&&input.prepare.includes('len(lock["definitions"]) == 32'),"PREP binds actual flat lock counts/schema");
 check(input.prepare.includes('bundle["component"] == "linux_bitmap_arr64_v1"')&&input.prepare.includes('bundle["file_count"] == 58'),"PREP consumes actual original bundle schema");
 check(input.prepare.includes('all and only58 immutable Git text inputs')&&input.prepare.includes('sum(map(len, source_data.values())) == 1677139'),"PREP exact58 body-byte census");
 check(input.prepare.includes('source_bytes, output_bytes = ((array_bytes, bitmap_bytes)')&&input.prepare.includes('array_bytes = ((count + 63) // 64) * 8'),"PREP independent64array /32or64bitmap extents");
 check(input.prepare.includes('if output_bytes > len(initial) or source_bytes > len(capture):\n        return invalid, None, None, initial'),"PREP full rejection optional extents correct");
 check(input.prepare.includes('len(facts) == 128')&&input.prepare.includes('len(semantic_descriptors) == 96')&&input.prepare.includes('len(parser_descriptors) == 48'),"PREP all current literals/mutations/parser rows admitted before import");
 check(input.prepare.includes('sys.addaudithook(no_machine)')&&!input.prepare.includes('importlib.import_module(')&&!input.prepare.includes('vm.run(')&&!input.prepare.includes('module.main('),"PREP no project import/call/VM");
 check(input.auditor.includes('module.main()')&&input.auditor.split('module.main()').length===2&&!input.auditor.includes('vm.run('),"SOURCE calls original suite exactly once and no added VM run");
 check(input.auditor.includes('"CORPUS_OBSERVATIONS"')&&input.auditor.includes('"REFUSAL_OBSERVATIONS"')&&input.auditor.includes('raw.count(b"\\n")')&&input.auditor.includes('dict(module.vm.COUNTERS)'),"SOURCE retains actual six raw streams and actual counters");
 check(input.auditor.includes('"parses": 153, "calls": 12992, "returns": 12980')&&input.auditor.includes('== 12 and'),"original12 controlled nonreturns are not fabricated returns");
 check(input.auditor.includes('row["after"] == "3c" + "a5" * 7')&&input.auditor.includes('experimental_nonreturn_may_store_first_byte'),"block-fuel first-byte exception retained");
 check(input.prepare.includes('base / "source-controls-r2"')&&input.bootstrap.includes('BASE / "review-r2"')&&input.bootstrap.includes('BASE / "preparation-r2"'),"three freshR2 phase paths consistent");
 return {checks,literal_facts:literals,mutation_facts:mutation,compiler:{blocks,edges,max_typed:maxTyped,max_physical:maxPhysical},qualification:"AUTHOR_STATIC_DATA_AND_TEXT_ONLY_NO_PROJECT_OR_COMPILER_EXECUTION"};
},
  mathematics: function arr64Expected(entry,sourceHex,destinationHex,rawDecimal,perBit=false){const n=Number(BigInt(rawDecimal)&4294967295n),S=sourceHex.length/2,D=destinationHex.length/2,E="18446744073709551594",width=entry.endsWith("_32_v1")?32:64,from=entry.includes("_from_");if(D>4096||S>4096)return{result:E,hex:destinationHex,input:null,output:null};if(n===0)return{result:"0",hex:destinationHex,input:0,output:0};if(n>32768)return{result:E,hex:destinationHex,input:null,output:null};const A=Math.ceil(n/64)*8,B=Math.ceil(n/width)*(width/8),input=from?A:B,output=from?B:A;if(D<output||S<input)return{result:E,hex:destinationHex,input:null,output:null};const bytes=sourceHex.match(/../g)?.map(x=>parseInt(x,16))||[],out=new Array(output).fill(0);if(perBit){for(let j=0;j<n;j++)if((bytes[j>>3]>>(j&7))&1)out[j>>3]|=1<<(j&7);}else{let z=0n;for(let j=bytes.length-1;j>=0;j--)z=(z<<8n)|BigInt(bytes[j]);z%=1n<<BigInt(n);for(let j=0;j<output;j++){out[j]=Number(z&255n);z>>=8n;}}return{result:"0",hex:out.map(b=>b.toString(16).padStart(2,"0")).join("")+destinationHex.slice(output*2),input,output};}
})
