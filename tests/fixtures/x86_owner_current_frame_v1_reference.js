(function currentFrameObservationModel(input){
 "use strict";
 const MAX=(1n<<64n)-1n,LIMIT=1n<<30n;
 const u=(x,n)=>{if(typeof x!=="string"||!/^(0|[1-9][0-9]*)$/.test(x))throw Error("u64 syntax "+n);const v=BigInt(x);if(v>MAX)throw Error("u64 range "+n);return v;};
 const c=u(input.current,"current"),t=u(input.stack_top,"stack_top"),lo=u(input.code_begin,"code_begin"),hi=u(input.code_end,"code_end"),task=u(input.task_index,"task_index");
 if(!Array.isArray(input.frame_words)||input.frame_words.length!==20)throw Error("exact20words");
 const w=input.frame_words.map((x,i)=>u(x,"frame"+i)),events=[];
 const done=(ret,reason,admitted)=>({return_value:String(ret),numeric_domain_admitted:admitted,reason,cas_observations:events,atomic_read_modify_write_attempts:events.length,same_value_writebacks:events.filter(e=>e.expected_zero_matched).length,stable_words_before:[...input.frame_words],stable_words_after:[...input.frame_words]});
 if(task>1n||lo===0n||lo>=hi||hi>LIMIT)return done(0,"numeric_task_or_code",false);
 if(c===0n||(c&15n)!==0n||(t&7n)!==0n||t<=16376n||t>LIMIT||c<t-16376n||c>t||t-c<160n)return done(0,"numeric_f9_geometry",false);
 if(c!==t-160n)return done(0,"numeric_exact_current",false);
 const read=off=>{const value=w[off/8];events.push({offset:off,address:String(c+BigInt(off)),observed:String(value),expected:"0",replacement:"0",expected_zero_matched:value===0n});return value;};
 const rip=read(120);if(rip<lo||rip>=hi)return done(0,"saved_rip",true);
 if(read(144)!==t)return done(0,"saved_rsp",true);
 if(read(128)!==24n)return done(0,"saved_cs",true);
 if(read(152)!==16n)return done(0,"saved_ss",true);
 if((read(136)&512n)!==512n)return done(0,"saved_if",true);
 const base=task===0n?1048577n:2097153n;
 for(let j=0;j<15;j++)if(read(112-8*j)!==base+273n*BigInt(j))return done(0,"gpr_"+j,true);
 return done(1,"all_current_frame_conditions",true);
})
