(function taskConsumedSlotRearmModel(){
"use strict";
const MAX=(1n<<64n)-1n,PID_MAX=(1n<<31n)-1n,MAGIC=0x3130304c54414948n;
const status={OK:0n,EINVAL:MAX-21n,EIO:MAX-4n,ESTALE:MAX-10n,NOT_CONSUMED:MAX-113n,EOVERFLOW:MAX-74n};
function fromHex(s){if(typeof s!=="string"||s.length%2||!/^[0-9a-f]*$/.test(s))throw Error("canonical byte hex");return Uint8Array.from(s.match(/../g)||[],x=>parseInt(x,16));}
function hex(b){return Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");}
function word(b,at){if(at<0||at+8>b.length)throw Error("bounded word");let v=0n;for(let j=7;j>=0;j--)v=(v<<8n)|BigInt(b[at+j]);return v;}
function put(b,at,v){if(v<0n||v>MAX||at<0||at+8>b.length)throw Error("bounded u64 store");for(let j=0;j<8;j++){b[at+j]=Number(v&255n);v>>=8n;}}
function words(b){if(b.length%8)throw Error("word shape");return Array.from({length:b.length/8},(_,i)=>word(b,8*i));}
function encode(w){const b=new Uint8Array(w.length*8);w.forEach((v,i)=>put(b,8*i,BigInt(v)));return b;}
function canonical(w){
 if(w.length!==16||w.some(x=>typeof x!=="bigint"||x<0n||x>MAX))return false;
 if(w[0]!==MAGIC||w[1]!==1n||w[2]===0n||w[3]===0n||w[3]>PID_MAX||w[4]===0n||w[5]!==w[3]||w[10]>3n)return false;
 if(w[10]===0n)return w.slice(6).every(x=>x===0n);
 if(w[6]===0n||w[6]>PID_MAX||w[6]===w[3]||w[7]===0n||w[8]!==w[3]||w[9]!==w[4]||w[14]!==w[6])return false;
 if(w[10]===1n)return [11,12,13,15].every(i=>w[i]===0n);
 if((w[11]&~0xff00n)!==0n||w[12]===0n||w[12]>w[2]||![60n,231n].includes(w[15]))return false;
 return w[10]===2n?w[13]===0n:w[13]>w[12]&&w[13]<=w[2];
}
function requestFor(w,newPid=w[6]){return [1n,w[2],w[3],w[4],w[6],w[7],newPid,0n];}
function admit(q,w){
 if(q.length!==8||q[0]!==1n||q[7]!==0n||[1,3,5].some(i=>q[i]===0n)||[2,4,6].some(i=>q[i]===0n||q[i]>PID_MAX)||q[6]===q[2])return status.EINVAL;
 if(!canonical(w))return status.EIO;
 if([[1,2],[2,3],[3,4],[4,6],[5,7]].some(([x,y])=>q[x]!==w[y]))return status.ESTALE;
 if(w[10]!==3n)return status.NOT_CONSUMED;
 if(w[2]>MAX-3n||w[7]===MAX)return status.EOVERFLOW;
 return status.OK;
}
function transform(w,q){
 const next=w.slice();
 next[2]=w[2]+1n;next[6]=q[6];next[7]=w[7]+1n;next[8]=w[3];next[9]=w[4];next[10]=1n;
 next[11]=0n;next[12]=0n;next[13]=0n;next[14]=q[6];next[15]=0n;
 return {ledger:next,reply:[q[6],w[7]+1n,w[2]+1n,w[13]]};
}
function model(input){
 const r=fromHex(input.request_hex),l=fromHex(input.ledger_hex),p=fromHex(input.reply_hex);
 const before={request_hex:hex(r),ledger_hex:hex(l),reply_hex:hex(p)};
 let rc=status.EINVAL,ws=[];
 if(r.length===64&&l.length===128&&p.length===32){
  const q=words(r),w=words(l);rc=admit(q,w);
  if(rc===0n){const v=transform(w,q);for(const at of [48,56,64,72,80,88,96,104,112,120,16]){const val=v.ledger[at/8];for(let j=0;j<8;j++)ws.push({root:"ledger",offset:at+j,value:Number((val>>BigInt(8*j))&255n)});put(l,at,val);}
   for(let i=0;i<4;i++){const val=v.reply[i];for(let j=0;j<8;j++)ws.push({root:"reply",offset:8*i+j,value:Number((val>>BigInt(8*j))&255n)});put(p,8*i,val);}
  }
 }
 return {status_u64:String(rc),before,after:{request_hex:hex(r),ledger_hex:hex(l),reply_hex:hex(p)},modeled_ordered_stores:ws,actual_hia_or_native_execution:false};
}
// Separate record-level state-machine oracle. No instruction interpretation.
function recordOracle(q,w){
 const pid=x=>x>=1n&&x<=PID_MAX;
 const record={header:{magic:w[0],version:w[1],epoch:w[2]},parent:{pid:w[3],inc:w[4],tgid:w[5]},child:{pid:w[6],inc:w[7],parent:w[8],parentInc:w[9],state:w[10],status:w[11],event:w[12],consumed:w[13],tgid:w[14],kind:w[15]}};
 const x=record.child,p=record.parent,h=record.header;
 const requestOkay=q[0]===1n&&q[7]===0n&&q[1]>0n&&q[3]>0n&&q[5]>0n&&pid(q[2])&&pid(q[4])&&pid(q[6])&&q[6]!==q[2];
 if(!requestOkay)return{status:status.EINVAL};
 const parentOkay=h.magic===MAGIC&&h.version===1n&&h.epoch>0n&&pid(p.pid)&&p.inc>0n&&p.tgid===p.pid;
 let childOkay=false;
 if(x.state===0n)childOkay=Object.values(x).every(v=>v===0n);
 else if([1n,2n,3n].includes(x.state)&&pid(x.pid)&&x.pid!==p.pid&&x.inc>0n&&x.parent===p.pid&&x.parentInc===p.inc&&x.tgid===x.pid){
  if(x.state===1n)childOkay=[x.status,x.event,x.consumed,x.kind].every(v=>v===0n);
  else childOkay=x.status%256n===0n&&x.status<=65280n&&x.event>0n&&x.event<=h.epoch&&(x.kind===60n||x.kind===231n)&&(x.state===2n?x.consumed===0n:x.consumed>x.event&&x.consumed<=h.epoch);
 }
 if(!parentOkay||!childOkay)return{status:status.EIO};
 if(q[1]!==h.epoch||q[2]!==p.pid||q[3]!==p.inc||q[4]!==x.pid||q[5]!==x.inc)return{status:status.ESTALE};
 if(x.state!==3n)return{status:status.NOT_CONSUMED};
 if(MAX-h.epoch<3n||MAX-x.inc<1n)return{status:status.EOVERFLOW};
 const ledger=[h.magic,h.version,h.epoch+1n,p.pid,p.inc,p.tgid,q[6],x.inc+1n,p.pid,p.inc,1n,0n,0n,0n,q[6],0n];
 return{status:0n,ledger,reply:[q[6],x.inc+1n,h.epoch+1n,x.consumed]};
}
function normalCycle(w,rawCode=0n,kind=60n){
 if(!canonical(w)||w[10]!==1n||w[2]>MAX-2n)throw Error("model requires room for both original transitions");
 const event=w.slice();event[2]++;event[10]=2n;event[11]=(rawCode&255n)<<8n;event[12]=event[2];event[15]=kind;
 const consumed=event.slice();consumed[2]++;consumed[10]=3n;consumed[13]=consumed[2];
 return{event,consumed};
}
return{MAX,PID_MAX,MAGIC,status,hex,fromHex,word,put,words,encode,canonical,requestFor,admit,transform,model,recordOracle,normalCycle};
})