function reviewIntegerFixtureData(x,u){
 const need=(ok,m)=>{if(!ok)throw Error(m);},id=s=>u.identityData(u.utf8Data(s)),c=x.source,p=x.corpus,r=x.root,l=x.limb;
 let f=x.original,b=c;
 for(const a of x.relation.complete_contexts){need(f.split(a.before).length===2,"forward context");f=f.replace(a.before,a.after);}
 for(const a of [...x.relation.complete_contexts].reverse()){need(b.split(a.after).length===2,"inverse context");b=b.replace(a.after,a.before);}
 need(f===c&&b===x.original&&x.relation.complete_contexts.length===2,"whole C inverse");
 need(c.includes('extern uint32_t native_linux_hash_32_mix(uint32_t value);')&&c.includes('extern uint64_t observed_native_linux_hash_32_mix(uint32_t value)\n    __asm__("native_linux_hash_32_mix");'),"logical ABI and machine observer");
 need(c.includes("actual = observed_native_linux_hash_32_mix((uint32_t)value);")&&!c.includes("actual = native_linux_hash_32_mix("),"full raw observation");
 need(c.includes("uint64_t oracle = INVALID_STATUS, reference, actual;")&&c.includes("if (actual != reference || actual != oracle)")&&c.includes("fingerprint_word(actual);"),"all actual bits");
 const arrays={};
 for(const name of ["edge32","edge64","invalid32","invalid64"]){
  const m=c.match(new RegExp("static const uint(?:32|64)_t "+name+"\\[\\] = \\{([\\s\\S]*?)\\n\\};"));need(m,"array");
  const a=[...m[1].matchAll(/UINT(?:32|64)_C\(([^)]+)\)/g)].map(v=>BigInt(v[1]).toString());
  need(JSON.stringify(a)===JSON.stringify(p[name].map(v=>BigInt(v).toString())),"array equality");arrays[name]=a.length;
 }
 need(JSON.stringify(arrays)===JSON.stringify({edge32:24,edge64:27,invalid32:11,invalid64:11}),"array lengths");
 const byGroup=[
  {raw:24,v32:24*32,b32:24*11,v64:27*64,b64:27*11},
  {raw:2*65536,v32:65536,b32:0,v64:65536,b64:0},
  {raw:32*3,v32:32*3*32,b32:32*3,v64:64*3*64,b64:64*3},
  {raw:65536,v32:65536,b32:65536/64,v64:65536,b64:65536/64}
 ];
 const sum={raw:0,v32:0,b32:0,v64:0,b64:0};
 for(const g of byGroup)for(const k of Object.keys(sum))sum[k]+=g[k];
 const groups=byGroup.map(g=>Object.values(g).reduce((a,b)=>a+b,0));
 const counts={returns:groups.reduce((a,b)=>a+b,0),raw32:sum.raw,checked32:sum.v32+sum.b32,checked64:sum.v64+sum.b64,valid_checked32:sum.v32,invalid_checked32:sum.b32,valid_checked64:sum.v64,invalid_checked64:sum.b64,defined_Linux_comparisons:sum.raw+sum.v32+sum.v64,adapter_status_comparisons:sum.b32+sum.b64};
 for(const k of Object.keys(counts))need(counts[k]===p.planned_counts[k]&&counts[k]===r.counts[k]&&counts[k]===l.counts[k],"count "+k);
 for(let i=0;i<4;i++)need(groups[i]===p.groups[i].planned_calls&&groups[i]===r.groups[i].calls&&groups[i]===l.groups[i]&&r.groups[i].fingerprint===l.group_fingerprints[i],"group "+i);

 const mod=1n<<64n;let a=BigInt(p.rng.multiplier),d=BigInt(p.rng.increment),aa=1n,dd=0n,n=p.rng.iterations;
 need(n===65536&&c.includes("rng = rng * UINT64_C("+a+") + UINT64_C("+d+");")&&c.includes("static uint64_t rng = UINT64_C("+p.rng.seed+");"),"RNG source");
 while(n){if(n%2){dd=(a*dd+d)%mod;aa=a*aa%mod;}d=(a*d+d)%mod;a=a*a%mod;n=Math.floor(n/2);}
 const terminal=(aa*BigInt(p.rng.seed)+dd)%mod;
 need(terminal===BigInt(r.final_rng_state)&&terminal===BigInt("0x"+l.rng_final),"affine RNG terminal");
 const C32=0x61c88647n,C64=0x61c8864680b583ebn,M32=(1n<<32n)-1n;
 const controls=[
 ["wrong-mix32-factor",C32,C32-1n],
 ["bits-used-as-shift",C32>>31n,C32>>1n],
 ["hash64-narrow-before-shift",(C64>>32n)&M32,(C64&M32)>>32n],
 ["hash64-omitted-u32-return",C64&M32,C64],
 ["invalid-status-aliased-zero",1n<<32n,0n]
 ].map(([name,good,bad])=>{need(good!==bad&&c.includes('"'+name+'"'),"negative control");return{name,good:String(good),bad:String(bad),rejected:true};});
 const neg=c.slice(c.indexOf("static void check_negative_controls(void)"),c.indexOf("static void observe("));
 need(neg&&!neg.includes("native_linux_")&&[...neg.matchAll(/\n    negative_control\(/g)].length===5,"five oracle-only controls");
 for(const name of ["__hash_32_generic","hash_32","hash_64_generic"]){
  const whole=x.upstream.match(new RegExp("static (?:inline|__always_inline) u32 "+name+"\\([^]*?\\n\\}"));
  need(whole&&x.reference.includes(whole[0]),"whole Linux body");
 }
 for(const width of [32,64])need(x.reference.includes("\tif (bits == 0 || bits > "+width+")\n\t\treturn UINT64_C(4294967296);"),"invalid reference guard");
 const print=c.match(/\n    printf\(([\s\S]*?),\n           (count\.returns,[\s\S]*?)\);\n    return 0;/);need(print,"whole printf");
 const args=print[2].replace(/\s+/g,"").split(","),names=["count.returns","count.raw32","count.checked32","count.checked64","count.linux_defined","count.adapter_invalid","count.valid32","count.invalid32","count.valid64","count.invalid64","count.wide64","count.truncating64","negative_controls","groups[0]","groups[1]","groups[2]","groups[3]","fingerprint","rng"];
 need(JSON.stringify(args)===JSON.stringify(names),"all19 actual expressions");
 const tokens=print[1].match(/"(?:[^"\\]|\\.)*"|PRIu64|PRIx64/g);need(!print[1].replace(/"(?:[^"\\]|\\.)*"|PRIu64|PRIx64/g,"").trim(),"format tokens");
 const format=tokens.map(v=>v==="PRIu64"?"u":v==="PRIx64"?"x":JSON.parse(v)).join("");
 const values=[counts.returns,counts.raw32,counts.checked32,counts.checked64,counts.defined_Linux_comparisons,counts.adapter_status_comparisons,counts.valid_checked32,counts.invalid_checked32,counts.valid_checked64,counts.invalid_checked64,l.valid_hash64_bits_above32,l.nonzero_high_bits_discarded_by_u32_return,5,...groups,BigInt("0x"+r.fingerprint),terminal];
 let at=0;const stdout=format.replace(/%016x|%u/g,t=>{const value=values[at++];return t==="%016x"?value.toString(16).padStart(16,"0"):String(value);});
 need(at===19&&stdout===x.expected&&u.utf8Data(stdout).length===360,"entire stdout");
 return {schema:"heptakernel.hash-integer-independent-corrected-fixture-data.v1",status:"CORRECTED_SOURCE_DATA_PASS_NOT_C_EXECUTION",original_fixture:id(x.original),corrected_fixture:id(c),whole_C_contexts:2,logical_raw_u32_preserved:true,raw_machine_observer:"uint64_t GNU asm-label alias; static C observation only",arrays,independent_algebraic_groups:byGroup,group_counts:groups,counts,saved_model_counts_and_group_fingerprints_equal:true,saved_math_corpora_reexecuted:false,independent_RNG_terminal:terminal.toString(16).padStart(16,"0"),RNG_method:"Affine exponentiation by squaring",original_Linux_bodies:3,negative_controls:controls,printf_actual_expressions:args,printf_integer_arguments:19,JSON_top_level_keys:Object.keys(JSON.parse(stdout)).length,complete_stdout:id(stdout),wide64:l.valid_hash64_bits_above32,truncating64:l.nonzero_high_bits_discarded_by_u32_return,wide_and_truncating_provenance:"Retained limb-model result; C extraction/discard logic reviewed, no new full corpus run",compiler_calls:0,C_calls:0,native_calls:0,guest_calls:0};
}
