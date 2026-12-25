function fullPositionedInverse(parent,candidate,I,label){
const a=parent.match(/[^\n]*\n|[^\n]+$/g)||[],b=candidate.match(/[^\n]*\n|[^\n]+$/g)||[];
const d=Array.from({length:a.length+1},()=>new Uint16Array(b.length+1));
for(let i=a.length-1;i>=0;i--)for(let j=b.length-1;j>=0;j--)d[i][j]=a[i]===b[j]?1+d[i+1][j+1]:Math.max(d[i+1][j],d[i][j+1]);
let i=0,j=0,pos=0,old="",fresh="",state=parent;const edits=[];
function flush(){if(!old&&!fresh)return;const before=I.identity(state);if(state.slice(pos,pos+old.length)!==old)throw Error("exact forward span");state=state.slice(0,pos)+fresh+state.slice(pos+old.length);edits.push({label:label+" "+(edits.length+1),position:pos,old,new:fresh,state_before:before,state_after:I.identity(state)});pos+=fresh.length;old="";fresh="";}
while(i<a.length||j<b.length){if(i<a.length&&j<b.length&&a[i]===b[j]){flush();pos+=a[i].length;i++;j++;}else if(j<b.length&&(i===a.length||d[i][j+1]>=d[i+1][j]))fresh+=b[j++];else old+=a[i++];}
flush();if(state!==candidate)throw Error("whole forward");let back=candidate;
for(const e of [...edits].reverse()){if(I.identity(back).git_blob!==e.state_after.git_blob||back.slice(e.position,e.position+e.new.length)!==e.new)throw Error("exact reverse state/span");back=back.slice(0,e.position)+e.old+back.slice(e.position+e.new.length);if(I.identity(back).git_blob!==e.state_before.git_blob)throw Error("reverse full identity");}
if(back!==parent)throw Error("whole reverse");
return {schema:"heptakernel.bitmap-pos-to-ord.outer-whole-positioned-inverse.v1",state:"UNEXECUTED",parent_identity:I.identity(parent),candidate_identity:I.identity(candidate),edits,whole_forward_equal:true,whole_reverse_equal:true,position_unit:"UTF16 code units; these source texts are ASCII",empty_old_admission:"Only a precise in-bounds position with exact whole state_before/state_after identity is allowed."};
}
