
function audit(source){
const errors=[],functions={},imports={},exports=(source.match(/^exports\(([^\n]*)\)$/m)||[])[1]?.split(",")||[];
const args=s=>s?s.split(",").map(x=>{const [name,type]=x.split(":");return {name,type};}):[];
for(const m of source.matchAll(/^import (\w+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\)$/gm))imports[m[1]]={args:m[2]?m[2].split(",").map(type=>({type})):[],result:m[3],effects:m[4]?m[4].split(","):[]};
for(const m of source.matchAll(/^fn (\w+)\(([^)]*)\) -> \(([^)]*)\) effects\(([^)]*)\) entry\((\w+)\)\n([^]*?)^end$/gm)){
const f={name:m[1],args:args(m[2]),result:m[3],effects:m[4]?m[4].split(","):[],entry:m[5],body:m[0],blocks:{}};
for(const b of m[6].matchAll(/^block (\w+)\(([^)]*)\)\n([^]*?)(?=^block |$(?![^]))/gm)) f.blocks[b[1]]={name:b[1],args:args(b[2]),lines:b[3].trimEnd().split("\n").filter(Boolean)};
functions[f.name]=f;
}
const all={...imports,...functions};const wordCount=ps=>ps.reduce((n,p)=>n+(/buf$/.test(p.type)?2:1),0);
const counts={functions:Object.keys(functions).length,blocks:0,instructions:0,calls:0,branches:0,loans:0,loan_ends:0,max_function_words:0,max_block_words:0,max_call_words:0};const edges=[],borrows=[],constants=[];
const issue=(f,b,msg)=>errors.push(f+"/"+b+": "+msg);
for(const f of Object.values(functions)){
counts.max_function_words=Math.max(counts.max_function_words,wordCount(f.args));
if(wordCount(f.args)>6)issue(f.name,"signature","more than 6 ABI words");
if(!f.blocks[f.entry]||JSON.stringify(f.blocks[f.entry].args)!==JSON.stringify(f.args))issue(f.name,"entry","signature mismatch");
const seen=new Set();
for(const b of Object.values(f.blocks)){
counts.blocks++;counts.max_block_words=Math.max(counts.max_block_words,wordCount(b.args));
const vars=new Map(b.args.map(p=>[p.name,p.type])),vals=new Map(),loans=new Map();let terminal=false;
for(const p of b.args){if(seen.has(p.name))issue(f.name,b.name,"duplicate SSA parameter "+p.name);seen.add(p.name);}
const use=(v)=>{if(!vars.has(v))issue(f.name,b.name,"unbound "+v);return vars.get(v);};
const match=(v,t)=>{if(use(v)!==t)issue(f.name,b.name,"type "+v+" requires "+t);};
const dest=(name,vs)=>{const d=f.blocks[name];if(!d||d.args.length!==vs.length){issue(f.name,b.name,"target arity "+name);return;}vs.forEach((v,i)=>match(v,d.args[i].type));};
for(const raw of b.lines){
const line=raw.trim();if(!line)continue;if(terminal)issue(f.name,b.name,"instruction after terminator");
let m;if(m=line.match(/^ret\(([^)]*)\)$/)){if(f.result)match(m[1],f.result);else if(m[1])issue(f.name,b.name,"void return");terminal=true;continue;}
if(m=line.match(/^jump (\w+)\(([^)]*)\)$/)){dest(m[1],m[2]?m[2].split(","):[]);terminal=true;continue;}
if(m=line.match(/^branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)$/)){match(m[1],"bool");dest(m[2],m[3]?m[3].split(","):[]);dest(m[4],m[5]?m[5].split(","):[]);counts.branches++;terminal=true;continue;}
m=line.match(/^(?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?$/);
if(!m){issue(f.name,b.name,"cannot parse "+line);continue;}
const [,name,type,discard,op,argv,json]=m,vs=argv?argv.split(","):[],meta=json?JSON.parse(json):{};counts.instructions++;
const same=(expected)=>{if(type!==expected&&!discard)issue(f.name,b.name,op+" result expected "+expected);};
for(const v of vs)use(v);
if(name){if(seen.has(name))issue(f.name,b.name,"duplicate SSA "+name);seen.add(name);}
if(op==="const"){const token=json.match(/"value":([^}]+)/)?.[1];if(type==="bool"){if(!["true","false"].includes(token))issue(f.name,b.name,"bad bool");}else{try{const n=BigInt(token),bits={u8:8,u32:32,u64:64,usize:64}[type];if(!bits||n<0n||n>=(1n<<BigInt(bits)))issue(f.name,b.name,"constant out of range");vals.set(name,n);constants.push({function:f.name,block:b.name,name,type,value:n.toString()});}catch(e){issue(f.name,b.name,"bad int constant");}}}
else if(op==="call"){counts.calls++;const callee=all[meta.function];if(!callee)issue(f.name,b.name,"unknown callee "+meta.function);else{if(vs.length!==callee.args.length)issue(f.name,b.name,"call arity "+meta.function);else vs.forEach((v,i)=>match(v,callee.args[i].type));same(callee.result);for(const ef of callee.effects)if(!f.effects.includes(ef))issue(f.name,b.name,"missing effect "+ef);counts.max_call_words=Math.max(counts.max_call_words,wordCount(callee.args));}edges.push({from:f.name,block:b.name,to:meta.function,arguments:vs});}
else if(op==="buffer.len"){if(!/buf$/.test(use(vs[0])))issue(f.name,b.name,"len nonbuffer");same("usize");}
else if(op==="buffer.load"){if(!/buf$/.test(use(vs[0])))issue(f.name,b.name,"load nonbuffer");match(vs[1],"usize");same("u8");if(!f.effects.includes("read"))issue(f.name,b.name,"load effect");}
else if(op==="buffer.store"){match(vs[0],"mutbuf");match(vs[1],"usize");match(vs[2],"u8");if(!f.effects.includes("write"))issue(f.name,b.name,"store effect");}
else if(op.startsWith("borrow.")){if(!/buf$/.test(use(vs[0])))issue(f.name,b.name,"borrow nonbuffer");if(op==="borrow.mut_range")match(vs[0],"mutbuf");same(op.includes(".mut")?"mutbuf":"readbuf");match(vs[1],"usize");match(vs[2],"usize");const lo=vals.get(vs[1]),len=vals.get(vs[2]);if(lo===undefined||len===undefined)issue(f.name,b.name,"nonliteral borrow");for(const l of loans.values())if(l.root===vs[0]&&(l.type==="mutbuf"||type==="mutbuf")&&lo<l.lo+l.len&&l.lo<lo+len)issue(f.name,b.name,"overlapping sibling loans");const item={function:f.name,block:b.name,name,root:vs[0],type,offset:Number(lo),bytes:Number(len)};borrows.push(item);loans.set(name,{root:vs[0],lo,len,type});counts.loans++;}
else if(op==="loan.end"){if(!loans.has(vs[0]))issue(f.name,b.name,"ending absent loan");loans.delete(vs[0]);counts.loan_ends++;}
else if(op==="select"){match(vs[0],"bool");if(use(vs[1])!==use(vs[2]))issue(f.name,b.name,"select types");same(use(vs[1]));}
else if(op.startsWith("compare.")){if(use(vs[0])!==use(vs[1]))issue(f.name,b.name,"compare types");same("bool");}
else if(op.startsWith("bool.")){vs.forEach(v=>match(v,"bool"));same("bool");}
else if(op==="int.cast"){if(!["u8","u32","u64","usize"].includes(type)||!["u8","u32","u64","usize"].includes(use(vs[0])))issue(f.name,b.name,"cast types");}
else if(op.startsWith("int.")||op.startsWith("bit.")){vs.forEach(v=>match(v,type));}
else issue(f.name,b.name,"unknown operation "+op);
if(name)vars.set(name,type);
}
if(!terminal)issue(f.name,b.name,"missing terminator");
if(loans.size)issue(f.name,b.name,"loan crosses block boundary "+[...loans.keys()]);
}
}
const reachable=new Set();function walk(n){if(reachable.has(n)||!functions[n])return;reachable.add(n);for(const e of edges)if(e.from===n)walk(e.to);}
exports.forEach(walk);if(reachable.size!==Object.keys(functions).length)errors.push("unreachable: "+Object.keys(functions).filter(n=>!reachable.has(n)).join(","));
const outside=edges.filter(e=>imports[e.to]);if(/x86\.|syscall|atomic\.|pointer\./.test(source))errors.push("unexpected privileged or pointer operation/name");
return {status:errors.length?"TEXT_REVIEW_ERRORS":"TEXT_SIGNATURES_AND_LITERAL_LOANS_CHECKED",counts,exports,imports,external_call_sites:outside,reachable_functions:[...reachable],borrows,call_edges:edges,constants,errors,qualification:"Hosted JavaScript text audit only; not parser/compiler/native qualification, no subject execution."};
}
export {audit};
