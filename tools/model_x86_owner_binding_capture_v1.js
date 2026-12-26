(function ownerBindingCaptureReference(input,I){
  "use strict";
  const U=(1n<<64n)-1n,L=1n<<30n,SPAN=16376n,FRAME=160n;
  const bi=x=>{const s=String(x);if(!/^(0|[1-9][0-9]*)$/.test(s))throw Error("non-canonical u64");const n=BigInt(s);if(n>U)throw Error("u64 overflow");return n;};
  const wordsHex=ws=>ws.map(x=>{let n=bi(x),s="";for(let i=0;i<8;i++){s+=(n&255n).toString(16).padStart(2,"0");n>>=8n;}return s;}).join("");
  const A=input.arguments.map(bi),[r,p,e,cur,q,out]=A,C=input.registration.map(bi),Q=input.request_words.map(bi),F=input.raw_words.map(bi),O=input.output_words.map(bi);
  if(A.length!==6||C.length!==10||Q.length!==38||F.length!==20||O.length!==78)throw Error("fixed reference shape");
  const mem=new Map(),events=[],mutations=[];
  function install(at,words){words.forEach((v,i)=>mem.set(at+8n*BigInt(i),v));}
  install(r,C);install(q,Q);install(out,O);
  mem.set(C[2],bi(input.epoch_value));mem.set(C[3],bi(input.owner_value));mem.set(C[4],bi(input.slot_values[0]));mem.set(C[5],bi(input.slot_values[1]));
  const active=Number(p&1n),target=1-active,frame=bi(input.slot_values[target]);
  install(frame,F);
  const before=new Map(mem);
  let published=false,stage="preflight",result=0n;
  function event(kind,v){events.push({kind,...Object.fromEntries(Object.entries(v).map(([a,b])=>[a,typeof b==="bigint"?String(b):b]))});}
  function cas(at,expected,replacement,tag){
    if(!mem.has(at))throw Error("unmapped word at "+at+" in "+tag);
    const old=mem.get(at);if(old===expected)mem.set(at,replacement);
    event("cmpxchg64",{tag,address:at,expected,replacement,observed:old,changed:old===expected&&old!==replacement});
    return old;
  }
  const read=(at,tag)=>cas(at,0n,0n,tag);
  const put=(at,v,tag)=>cas(at,0n,v,tag)===0n;
  const span=(at,n)=>at>0n&&!(at&7n)&&n<=L&&at<=L-n;
  const apart=(a,an,b,bn)=>a+an<=b||b+bn<=a;
  const window=(f,t)=>f>0n&&!(f&15n)&&!(t&7n)&&t>SPAN&&t<=L&&f>=t-SPAN&&f<=t&&t-f>=FRAME;
  function hook(name){
    for(const h of input.perturbations||[])if(h.phase===name){const at=bi(h.address),v=bi(h.value);if(!mem.has(at))throw Error("perturbation unmapped");const old=mem.get(at);mem.set(at,v);mutations.push({phase:name,address:String(at),before:String(old),after:String(v),source:"external-model-actor"});event("external_change",{phase:name,address:at,before:old,after:v});}
  }
  function hw(){
    const h=input.hardware,msr=bi(h.msr),apic=bi(h.apic_id),isr=bi(h.isr),lvt=bi(h.lvt);
    event("hardware_read",{register:"IA32_APIC_BASE",value:msr});
    if((msr&18446744073709550592n)!==4276094976n)return false;
    event("hardware_read",{register:"APIC_ID",value:apic});
    if((apic&4278190080n)!==0n)return false;
    event("hardware_read",{register:"APIC_ISR",value:isr});event("hardware_read",{register:"APIC_LVT",value:lvt});
    return (isr&131072n)===131072n&&(lvt&196863n)===131153n;
  }
  function snapshot(label){
    if(!hw())return 0n;
    const observed=cas(C[3],p,p,label+".owner-generation");
    if(observed!==p)return 0n;
    const chosenCell=C[4+target];
    event("selector",{phase:label,generation:p,cell:chosenCell,target_physical_slot:target});
    const av=read(C[4+active],label+".active-slot"),selected=read(chosenCell,label+".target-slot");
    if(av!==0n||!window(cur,C[8+active])||!window(selected,C[8+target]))return 0n;
    if(read(C[2],label+".binding-epoch")!==e)return 0n;
    return selected;
  }
  try{
    if(!(span(r,80n)&&span(q,304n)&&span(out,624n)&&span(cur,160n)&&p<=U-2n&&e!==0n))stage="preflight-refusal";
    else if(!hw())stage="hardware-refusal";
    else{
      stage="registration";
      const actualC=Array.from({length:10},(_,i)=>read(r+8n*BigInt(i),"registration["+i+"]"));
      if(actualC.some((v,i)=>v!==C[i]))throw Error("input memory does not preserve registration image");
      if(C[0]!==3544411269800087368n||C[1]!==1n)stage="registration-header-refusal";
      else if(!C.slice(2,6).every(a=>span(a,8n))||C[6]>1n||C[7]>1n||C[6]===C[7]||!C.slice(8,10).every(t=>!(t&7n)&&t>SPAN&&t<=L)||!apart(C[8]-SPAN,SPAN,C[9]-SPAN,SPAN))stage="registration-fields-refusal";
      else{
        const regions=[[r,80n],[q,304n],[out,624n],...C.slice(2,6).map(a=>[a,8n])],windows=[[C[8]-SPAN,SPAN],[C[9]-SPAN,SPAN]];
        const separate=regions.every((v,i)=>regions.slice(i+1).every(w=>apart(...v,...w))&&windows.every(w=>apart(...v,...w)));
        if(!separate)stage="separation-refusal";
        else{
          stage="snapshot";
          const selected=snapshot("before");
          if(!selected)stage="snapshot-refusal";
          else{
            hook("after_snapshot");
            stage="empty";
            let empty=true;
            for(let i=0;i<78;i++){if(read(out+8n*BigInt(i),"output-empty["+i+"]")!==0n){empty=false;break;}}
            if(!empty)stage="output-not-empty";
            else{
              const qm=read(q,"request.magic"),qv=read(q+8n,"request.version"),qs=read(q+32n,"request.selected"),qa=read(q+128n,"request.reserved0"),qb=read(q+136n,"request.reserved1");
              if(qm!==3544425563450458440n||qv!==1n||qs!==C[6+target]||qa!==0n||qb!==0n)stage="request-header-or-mapping-refusal";
              else{
                const frames=active===0?[cur,selected]:[selected,cur],values=active===0?[0n,selected]:[selected,0n];
                const B=[3552848952062857032n,1n,p,p,e,e,C[3],C[4],C[5],C[6],C[7],...frames,C[8],C[9],...values,p+1n,0n,0n];
                let okay=true;
                stage="fields";
                for(let i=1;i<20;i++)if(!put(out+8n*BigInt(i),B[i],"binding["+i+"]")){okay=false;break;}
                if(!okay)stage="field-CAS-refusal";
                else{
                  hook("after_fields");stage="request-copy";
                  for(let i=0;i<38;i++){const v=read(q+8n*BigInt(i),"request-copy["+i+"]");if(!put(out+160n+8n*BigInt(i),v,"binding-request["+i+"]")){okay=false;break;}}
                  if(!okay)stage="request-copy-CAS-refusal";
                  else{
                    hook("after_request_copy");stage="raw-capture";
                    for(let i=0;i<20;i++){
                      hook("raw_before_"+i);
                      const v=read(selected+8n*BigInt(i),"physical-frame["+i+"]"),want=read(out+304n+8n*BigInt(i),"captured-request-frame["+i+"]");
                      if(v!==want){okay=false;stage="raw-frame-mismatch";break;}
                      if(!put(out+464n+8n*BigInt(i),v,"raw-output["+i+"]")){okay=false;stage="raw-CAS-refusal";break;}
                      hook("raw_after_"+i);
                    }
                    if(okay){
                      hook("before_revalidate");event("mfence",{phase:"before-revalidate"});
                      const fresh=snapshot("after");
                      if(fresh!==selected)stage="late-state-refusal";
                      else{
                        hook("after_revalidate");event("mfence",{phase:"before-publish"});hook("before_publish");
                        if(!put(out,3552848952062857032n,"publish-magic"))stage="publication-CAS-refusal";
                        else{published=true;result=selected;stage="published";event("mfence",{phase:"after-publish"});}
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }catch(error){stage="MODEL_ADDRESS_OR_INPUT_ERROR";event("model_error",{message:String(error)});}
  const output=Array.from({length:78},(_,i)=>mem.get(out+8n*BigInt(i))??0n);
  const modified=[...mem].filter(([a,v])=>before.get(a)!==v).map(([a,v])=>({address:String(a),before:String(before.get(a)),after:String(v)}));
  const ownChanges=events.filter(x=>x.kind==="cmpxchg64"&&x.changed);
  const ownOutside=ownChanges.filter(x=>{const at=BigInt(x.address);return at<out||at>=out+624n;});
  const summary={return_u64:String(result),published,stage,binding_hex:wordsHex(output.slice(0,58)),raw_hex:wordsHex(output.slice(58)),output_hex:wordsHex(output),magic:String(output[0]),logical_changed_words:ownChanges.length,logical_changes_outside_private_output:ownOutside.length,cmpxchg_events:events.filter(x=>x.kind==="cmpxchg64").length,hardware_reads:events.filter(x=>x.kind==="hardware_read").length,fences:events.filter(x=>x.kind==="mfence").length,external_perturbations:mutations.length,events_identity:I.identity(I.canonical(events)),modified_identity:I.identity(I.canonical(modified)),physical_execution_proved:false};
  return {summary,events,modified,external_changes:mutations,model_scope:"Finite memory/event reference only; immutable registration reads are coalesced and this is not a HIA trace, VM, hardware execution or proof of a concurrent atomic snapshot."};
})
