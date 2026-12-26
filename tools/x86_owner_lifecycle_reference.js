#!/usr/bin/env node
/* SPDX-License-Identifier: GPL-2.0-only
 * Execute both existing independent stable specifications on predicted state.
 * No native return, post-state or recorded actual result is supplied to either.
 */
"use strict";
const fs=require("fs"),path=require("path");
const root=path.resolve(process.argv[2]);
const specification=eval(fs.readFileSync(path.join(root,"tools/spec_x86_owner_registration_lease_v1.js"),"utf8"));
const model=eval(fs.readFileSync(path.join(root,"tools/model_x86_owner_registration_lease_v1.js"),"utf8"));
const input=JSON.parse(fs.readFileSync(0,"utf8"));
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const U=(1n<<64n)-1n,offsets={r:32n,e:144n,c:176n,t0:16608n,t1:33008n};
const resolve=(a,base)=>String(a.base==="constant"?BigInt(a.value):(base+offsets[a.base]+BigInt(a.delta))&U);
const output=[];
for(const c of input.cases){
    const base=BigInt(input.region_base)+BigInt(c.ordinal)*33056n;
    let registration=Array(10).fill("0"),epoch="0",triad=["0",String(base+offsets.t1-160n),"0"];
    const observations=[];
    for(let index=0;index<c.actions.length;index++){
        const action=c.actions[index];
        const before={registration_words:[...registration],epoch_value:epoch,triad_words:[...triad]};
        let result=null,args;
        if(action.kind==="write"){
            const value=resolve(action.value,base);args=[value];
            if(action.field==="r")registration[action.index]=value;
            else if(action.field==="e")epoch=value;
            else if(action.field==="c")triad[action.index]=value;
            else throw Error("Unknown fixture field");
        }else{
            args=action.arguments.map(a=>resolve(a,base));
            const hardware=input.hardware[action.mode];
            const test={action:action.export===19?"initialize":"step",arguments:args,
                registration_words:registration,epoch_value:epoch,triad_words:triad,hardware,perturbations:[]};
            const expected=specification(test);
            const reference=model(test,()=>{throw Error("No capture delegation is part of this sequence");},{});
            for(const key of ["return_u64","registration_words","epoch_value","triad_words"]){
                if(!same(expected[key],reference[key]))throw Error("Independent specifications disagree at "+c.id+"/"+index+"/"+key);
            }
            result=expected.return_u64;
            registration=expected.registration_words;epoch=expected.epoch_value;triad=expected.triad_words;
        }
        observations.push({action_index:index,kind:action.kind,arguments:args,before,
            after:{registration_words:[...registration],epoch_value:epoch,triad_words:[...triad]},
            expected_return_u64:result,reference_subject_executed:false});
    }
    output.push({ordinal:c.ordinal,id:c.id,observations});
}
process.stdout.write(JSON.stringify({schema:"heptakernel.owner-lifecycle-prediction.v1",status:"AGREED",
    independent_specifications:2,subject_executions:0,cases:output},null,2)+"\n");

