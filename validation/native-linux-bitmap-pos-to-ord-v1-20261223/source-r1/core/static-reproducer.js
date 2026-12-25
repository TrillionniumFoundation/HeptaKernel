function verifyBitmapPosToOrdCandidate(bundleText,I,forbiddenLiterals) {
if(!Array.isArray(forbiddenLiterals)||forbiddenLiterals.length===0||forbiddenLiterals.some(x=>typeof x!=="string"||x.length===0))throw Error("explicit nonempty forbiddenLiterals required");
const B=JSON.parse(bundleText),F="tests/fixtures/linux_bitmap_pos_to_ord_v1/",checks=[];
function need(ok,label){checks.push({label,pass:!!ok});if(!ok)throw Error(label);}
const files=B.files,read=p=>{need(!!files[p],"present "+p);return files[p].content;};
need(B.state==="UNEXECUTED"&&B.source_count===61&&Object.keys(files).length===61,"complete unexecuted61");
for(const[p,r]of Object.entries(files)){const a=I.identity(r.content);for(const k of ["bytes","sha256","git_blob","mode"])need(a[k]===r[k],p+" "+k);need(forbiddenLiterals.every(value=>!r.content.includes(value)),"public source only "+p);}
const hia=read("src/linux_bitmap_pos_to_ord_v1.hepta"),abi=JSON.parse(read("compatibility/native-linux-bitmap-pos-to-ord-v1-abi.json")),lock=JSON.parse(read("compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json")),author=read("tools/author_linux_bitmap_pos_to_ord_v1.py"),control=read("tests/test_linux_bitmap_pos_to_ord_v1.py"),vm=read("tests/linux_bitmap_pos_to_ord_v1_text.py");
const inspect=eval("("+read(F+"static-source-shape.js.txt").trim()+")");
const shape=inspect(hia);
need(JSON.stringify(shape.counts)===JSON.stringify({functions:2,blocks:38,instructions:250}),"complete HIA shape");
need(shape.typed_edges===48&&shape.functions.every(x=>x.maximum_typed_parameters===15&&x.maximum_physical_parameters===16&&x.maximum_block_instructions===16&&x.blocks===19),"original compiler caps and48edges");
const build=eval("("+read(F+"hia-text-builder.js.txt").trim()+")");
need(build(read(F+"parent-predicates.hepta.txt"),I)===hia,"complete donor-derived HIA");
const pinJSON=author.match(/^PINS = json.loads\(r'''([\s\S]*?)'''\)/m);need(!!pinJSON,"one author pin table");
const pins=JSON.parse(pinJSON[1]);need(pins.length===50&&new Set(pins.map(x=>x.path)).size===50,"complete50unique pins");
for(const p of pins){need(!!files[p.path],"pin exists "+p.path);for(const k of ["bytes","sha256","git_blob","mode"])need(p[k]===files[p.path][k],"pin "+p.path+" "+k);}
const core=author.match(/^CORE_PATHS = \(([\s\S]*?)^\)/m)[1].trim().split("\n").map(x=>JSON.parse(x.trim().replace(/,$/,"")));
need(core.length===11&&new Set([...core,...pins.map(p=>p.path)]).size===61,"exact core plus pin closure");
for(const[n,want]of [["PUBLIC_SOURCE",hia],["ABI_BYTES",files["compatibility/native-linux-bitmap-pos-to-ord-v1-abi.json"].content],["LINUX_LOCK_BYTES",files["compatibility/native-linux-bitmap-pos-to-ord-v1-linux-source-lock.json"].content]]){
const m=author.match(new RegExp("^"+n+" = (\".*\")$","m"));need(!!m&&JSON.parse(m[1])===want,"author complete literal "+n);}
for(const k of ["bytes","sha256","git_blob"])need(abi.source_identity[k]===I.identity(hia)[k],"ABI source "+k);
need(abi.export_count===2&&abi.expected_metadata_bytes===672&&abi.exports.every(x=>JSON.stringify(x.parameter_codes)==="[6,1,1]"&&x.scalar_register_words===4&&x.effect_mask===10&&x.output_argument_index===null),"complete readonly public ABI");
need(lock.files.length===31&&lock.definitions.length===29&&lock.commit==="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d","complete fixed Linux source closure");
for(const r of lock.files){need(!!files[r.local_path],"Linux file "+r.upstream_path);for(const k of ["bytes","sha256","git_blob","mode"])need(files[r.local_path][k]===r[k],"Linux identity "+r.upstream_path+" "+k);}
for(const r of lock.definitions){const path=lock.files.find(x=>x.upstream_path===r.upstream_path).local_path,full=files[path].content,tail=full.split("\n").slice(r.first_line-1).join("\n");need(tail.startsWith(r.text),"whole fixed definition "+r.upstream_path+":"+r.first_line);for(const k of ["bytes","sha256","git_blob"])need(I.identity(r.text)[k]===r[k],"definition "+r.first_line+" "+k);}
const lineages=[
["hia","parent-predicates.hepta.txt","src/linux_bitmap_pos_to_ord_v1.hepta",1],
["typed","parent-cut-typed.py.txt","tests/linux_bitmap_pos_to_ord_v1_text.py",7],
["reference","parent-cut-reference.py.txt","tests/linux_bitmap_pos_to_ord_v1_reference.py",1],
["cases","parent-cut-cases.py.txt","tests/linux_bitmap_pos_to_ord_v1_cases.py",1],
["author","parent-cut-author.py.txt","tools/author_linux_bitmap_pos_to_ord_v1.py",7],
["controls","parent-cut-controls.py.txt","tests/test_linux_bitmap_pos_to_ord_v1.py",1]];
for(const[name,parentPath,currentPath,count]of lineages){const q=JSON.parse(read(F+name+"-whole-inverse.json")),old=read(F+parentPath),candidate=read(currentPath);need(q.edits.length===count,"inverse count "+name);for(const [txt,id]of [[old,q.parent_identity],[candidate,q.candidate_identity]])for(const k of ["bytes","sha256","git_blob","mode"])need(I.identity(txt)[k]===id[k],"inverse identity "+name+" "+k);let f=old;for(const e of q.edits){need(Number.isInteger(e.position)&&e.position>=0&&e.position<=f.length&&f.slice(e.position,e.position+e.old.length)===e.old,"exact forward position "+name);f=f.slice(0,e.position)+e.new+f.slice(e.position+e.old.length);}need(f===candidate,"whole forward "+name);let b=candidate;for(const e of [...q.edits].reverse()){need(b.slice(e.position,e.position+e.new.length)===e.new,"exact inverse position "+name);b=b.slice(0,e.position)+e.old+b.slice(e.position+e.new.length);}need(b===old,"whole reverse "+name);}
function functions(t){const starts=[...t.matchAll(/^(?:def (\w+)\(|class |if __name__)/gm)];const out={};for(let i=0;i<starts.length;i++)if(starts[i][1])out[starts[i][1]]=t.slice(starts[i].index,i+1<starts.length?starts[i+1].index:t.length).trimEnd();return out;}
for(const[parent,now,names]of [[read(F+"parent-cut-typed.py.txt"),vm,["require","annotation","parameters","arguments","checked_value"]],[read(F+"parent-cut-author.py.txt"),author,["require","identity","verify_pin","read_pin","source_paths","derive_source","abi_contract","annotation","parameters","arguments","main"]],[read(F+"parent-cut-controls.py.txt"),control,["identity","snapshot","replace_once","scoped_replace","full_inverse","streamed_identity"]]]){
const a=functions(parent),b=functions(now);for(const n of names)need(a[n]===b[n],"complete preserved helper "+n);}
const anchor="    limit = INSTRUCTION_FUEL[entry]";need(read(F+"parent-cut-typed.py.txt").split(anchor)[1]===vm.split(anchor)[1],"whole original VM execution body");
const meth=[...control.matchAll(/^    def (test_\w+)\(/gm)].map(x=>"test_linux_bitmap_pos_to_ord_v1.Controls."+x[1]);need(meth.length===20&&new Set(meth).size===20,"20fully qualified methods");
function mutation(r){const a=hia.indexOf("fn "+r.entry+"("),z=hia.indexOf("\nend\n",a)+5,t=hia.slice(a,z);need(t.split(r.old).length===2,"unique scoped mutation "+r.label);return hia.slice(0,a)+t.replace(r.old,r.new)+hia.slice(z);}
const mutants=JSON.parse(read(F+"semantic-mutants.json")).mutants,parser=JSON.parse(read(F+"parser-refusals.json")).mutants;
need(mutants.length===34&&mutants.filter(x=>x.expected_checked_shift_exception).length===2,"32 normal plus2shift mutants");
for(const r of mutants){inspect(mutation(r));need(true,"static admissible mutant "+r.label);}
need(parser.length===32,"32 parser mutations");for(const r of parser){let rejected=false;try{inspect(mutation(r));}catch(_){rejected=true;}need(rejected,"static rejected parser "+r.label);}
const L=(1n<<32n)-1n,M=(1n<<64n)-1n,E=M-21n,rows=[...read(F+"literal-goldens.py.txt").matchAll(/^    \("([^"]+)", "([0-9a-f]*)", ([0-9]+), ([0-9]+), ([0-9]+), "([0-9a-f]*)"\),$/gm)];
need(rows.length===128,"128complete literal rows");let ranks=0,refusals=0,notSet=0;
for(const [,entry,hex,pr,nr,wanted,after]of rows){const w=entry.includes("32_")?32:64,u=w/8,d=Array.from({length:hex.length/2},(_,i)=>parseInt(hex.slice(2*i,2*i+2),16)),p=Number(BigInt(pr)&L),n=Number(BigInt(nr)&L);let bit,whole;if(d.length>4096||n>32768){bit=whole=E;}else if(p>=n){bit=whole=M;}else if((Math.floor(p/w)+1)*u>d.length){bit=whole=E;}else{bit=((d[p>>3]>>(p&7))&1)?BigInt(Array.from({length:p},(_,i)=>(d[i>>3]>>(i&7))&1).reduce((a,b)=>a+b,0)):M;let x=0n;for(let i=d.length-1;i>=0;i--)x=(x<<8n)|BigInt(d[i]);if(((x>>BigInt(p))&1n)===0n)whole=M;else{let y=x&((1n<<BigInt(p))-1n),c=0n;while(y){y&=y-1n;c++;}whole=c;}}need(bit===whole&&whole===BigInt(wanted)&&after===hex,"complete independent literal "+entry+"/"+pr+"/"+nr);if(whole===E)refusals++;else if(whole===M)notSet++;else ranks++;}
need(ranks===69&&refusals===15&&notSet===44,"literal outcome census");
const cost=JSON.parse(read(F+"resource-bound-proof.json"));for(const [i,w]of [32,64].entries()){const x=cost.profiles[i],u=w/8;need(x.maximum.instructions===64+10*u+45*1024&&x.maximum.blocks===11+u+4*1024&&x.maximum.loads===u+4096&&x.maximum.stores===0,"exact maximum "+w);need(x.maximum.instructions<=65536&&x.maximum.blocks<=8192,"unchanged fuel "+w);}
const planned={streams:[5316,1024,508,34,32,310],parses:67,calls:6886,returns:6880,nonreturns:6,exception_instructions:32,exception_blocks:12};
need(2*4*2*2+2*7+2*9*3+2*7*4+2*8+2*2*8+2+2*11*2+2*64*2+2===508,"complete property loop census");
need(2*(12+5+4+2)+2*32+50*4===310,"complete refusal loop census");
need(5316+1024+508+34+4===6886&&6886-6===6880&&1+34+32===67,"exact future counter census");
return {schema:"heptakernel.bitmap-pos-to-ord-static-reproducer-result.v1",state:"UNEXECUTED",checks:checks.length,all_passed:checks.every(x=>x.pass),source_count:61,shape,methods:meth,planned,results:checks,no_HIA_VM_or_project_execution:true,no_compiler_native_or_guest_execution:true};
}
