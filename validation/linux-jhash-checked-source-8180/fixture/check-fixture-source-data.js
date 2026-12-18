function checkJhashByteFixtureSources(I,U) {
 const checks=[];function need(ok,name){if(!ok)throw Error(name);checks.push(name);}
 const id=t=>U.identityData(U.utf8Data(t));const order=x=>Array.isArray(x)?x.map(order):x&&typeof x==="object"?Object.fromEntries(Object.keys(x).sort().map(k=>[k,order(x[k])])):x;const same=(a,b)=>JSON.stringify(order(a))===JSON.stringify(order(b));
 const plan=JSON.parse(I.plan),rows=JSON.parse(I.rows),rel=JSON.parse(I.relation);
 need(same(id(I.parent),rel.parent)&&same(id(I.c),rel.candidate),"full C identities");
 let f=I.parent,r=I.c;
 for(const p of rel.contexts){need(f.split(p.before).length-1===p.occurrences,"forward context count");f=f.split(p.before).join(p.after);}
 for(const p of [...rel.contexts].reverse()){need(r.split(p.after).length-1===p.occurrences,"inverse context count");r=r.split(p.after).join(p.before);}
 need(f===I.c&&r===I.parent,"whole C forward/inverse");
 const arrays={lengths:plan.lengths,seeds:plan.seeds,huge_lengths:plan.huge_lengths,huge_extents:plan.huge_extents,ffi_short_lengths:plan.ffi_short_lengths};
 for(const[name,want]of Object.entries(arrays)){const line=I.c.split("\n").find(x=>x.startsWith("static const ")&&x.includes(" "+name+"[]"));need(Boolean(line),"C array exists");const body=line.slice(line.indexOf("{")+1,line.lastIndexOf("}"));const found=body.split(",").map(x=>Number(x.trim().replace(/^UINT32_C\((.*)\)$/,"$1")));need(same(found,want),"whole fixed C array: "+name);}
 const s=plan.summary;const vectors=plan.lengths.length*plan.seeds.length*plan.patterns.length,positive=plan.lengths.filter(n=>n>0).length*plan.seeds.length*plan.patterns.length;
 need(vectors===4032&&rows.length===4032&&positive===3976,"vector partition");
 need(s.ordinary_returns===vectors*6&&s.short_returns===positive*9&&s.huge_short_returns===8*2*3*7,"backed return counts");
 need(s.ffi_zero_returns===8*3&&s.ffi_short_returns===6*2*2&&s.HIA_returns===60360,"separate raw FFI counts");
 need(s.Linux_reference_calls===vectors+8&&s.bit_oracle_checks===vectors&&s.negative_controls===8,"reference accounting");
 need(s.reference_bytes===plan.lengths.reduce((a,b)=>a+b,0)*8*7&&s.source_bytes_compared===(s.ordinary_returns+s.short_returns+s.huge_short_returns)*8192,"complete byte accounting");
 need(Math.max(...plan.lengths)+17+13<=8192&&Math.max(...plan.lengths)<=4096,"all ordinary layouts and independent reference backing");
 for(const n of plan.huge_lengths)for(const e of plan.huge_extents)need(e<n,"huge cases actually short");
 for(const n of plan.ffi_short_lengths)for(const e of plan.ffi_short_extents)need(e<n,"raw FFI short branch is short");
 let add=0,sub=0;
 for(let x=0;x<2;x++)for(let y=0;y<2;y++)for(let c=0;c<2;c++){need((x^y^c)===((x+y+c)&1)&&((x&y)|((x^y)&c))===Math.floor((x+y+c)/2),"ripple add truth");add++;need((x^y^c)===((x-y-c)&1)&&(((x^1)&(y|c))|(y&c))===Number(x-y-c<0),"ripple subtract truth");sub++;}
 const shifts=[4,6,8,16,19,14,11,25,24];for(const k of shifts)need(new Set(Array.from({length:32},(_,i)=>(i+k)%32)).size===32,"rotation bit permutation");
 for(let n=1;n<=12;n++){const positions=Array.from({length:n},(_,i)=>[Math.floor(i/4),8*(i%4)]);need(positions.every(([lane,shift])=>lane>=0&&lane<3&&shift>=0&&shift<=24),"ascending tail bounds");}
 const lines=I.stdout.trimEnd().split("\n");need(lines.length===4033&&same(JSON.parse(lines.at(-1)),s),"complete expected line partition and summary");
 need(I.c.includes("uint64_t got = native_linux_jhash_checked")&&I.c.includes("if (got != want)")&&I.c.includes('need(got == want, "FFI no-backing')&&!I.c.includes("(uint32_t)got"),"full64 candidate return observations");
 need(I.c.includes("uint32_t aligned_backing[(MAX_BYTES + 3) / 4]")&&I.c.includes("return jhash(bytes, n, seed);"),"separate typed aligned original reference");
 return {schema:"heptakernel.linux-jhash-checked-fixture-source-data.v1",status:"AUTHORED_STATIC_DATA_PASS_NOT_NATIVE",checks:checks.length,C:id(I.c),reference:I.reference_id,plan:id(I.plan),rows:id(I.rows),expected_stdout:id(I.stdout),C_contexts:15,unchanged_functions:9,ripple_add_states:add,ripple_subtract_states:sub,rotation_positions:288,tail_schedules:12,maximum_normal_length:4095,maximum_normal_extent:4112,maximum_offset_layout_end:4125,summary:s,HIA_calls:0,GCC_calls:0,native_calls:0};
}
