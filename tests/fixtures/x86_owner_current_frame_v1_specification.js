(function currentFrameSpecification(input){
 "use strict";
 const MAX=(1n<<64n)-1n,LIMIT=1n<<30n;
 const u=(x,n)=>{if(typeof x!=="string"||!/^(0|[1-9][0-9]*)$/.test(x))throw Error("u64 syntax "+n);const v=BigInt(x);if(v>MAX)throw Error("u64 range "+n);return v;};
 const c=u(input.current,"current"),t=u(input.stack_top,"stack_top"),lo=u(input.code_begin,"code_begin"),hi=u(input.code_end,"code_end"),task=u(input.task_index,"task_index");
 if(!Array.isArray(input.frame_words)||input.frame_words.length!==20)throw Error("exact20words");
 const w=input.frame_words.map((x,i)=>u(x,"frame"+i));
 const domain=task<=1n&&lo>0n&&lo<hi&&hi<=LIMIT&&c>0n&&c%16n===0n&&t%8n===0n&&t>16376n&&t<=LIMIT&&c>=t-16376n&&c+160n<=t&&c===t-160n;
 const base=task===0n?1048577n:2097153n;
 const data=domain&&w[15]>=lo&&w[15]<hi&&w[18]===t&&w[16]===24n&&w[19]===16n&&(w[17]&512n)===512n&&Array.from({length:15},(_,j)=>w[14-j]===base+273n*BigInt(j)).every(Boolean);
 return {return_value:data?"1":"0",numeric_domain_admitted:domain,stable_words_before:[...input.frame_words],stable_words_after:[...input.frame_words]};
})
