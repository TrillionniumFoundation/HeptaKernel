function completeOuterTextInverse(parent,candidate,changes,I){
  let text=parent;const edits=[];
  for(const {label,old,new:textNew} of changes){
    if(typeof old!=="string"||!old||old===textNew||text.split(old).length!==2)throw Error("unique whole region "+label);
    const position=text.indexOf(old);edits.push({label,position,old,new:textNew,count:1});
    text=text.slice(0,position)+textNew+text.slice(position+old.length);
  }
  if(text!==candidate)throw Error("complete forward");
  let reverse=candidate;
  for(const e of [...edits].reverse()){
    if(reverse.slice(e.position,e.position+e.new.length)!==e.new)throw Error("complete reverse region");
    reverse=reverse.slice(0,e.position)+e.old+reverse.slice(e.position+e.new.length);
  }
  if(reverse!==parent)throw Error("complete reverse");
  return{schema:"heptakernel.bitmap-replace.outer-complete-positioned-text-inverse.v1",
    status:"UNEXECUTED",parent_identity:I.identity(parent),candidate_identity:I.identity(candidate),
    edits,forward_whole_equal:true,reverse_whole_equal:true};
}