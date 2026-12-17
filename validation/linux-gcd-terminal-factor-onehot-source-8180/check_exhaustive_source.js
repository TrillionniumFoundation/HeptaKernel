"use strict";
function verifyGcdOnehotSource(original,candidate,relation,plan,originalPlan,identity) {
  const need=(v,m)=>{if(!v)throw new Error(m);};
  const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const exact=(text,expected)=>{const actual=identity(text);for(const key of ["bytes","sha256","git_blob"])need(actual[key]===expected[key],"identity "+key);return actual;};
  function forms(text) {
    const tokens=[];let i=0;
    while(i<text.length){
      const c=text[i];if(/\s/.test(c)){i++;continue;}
      if(c===";"){while(i<text.length&&text[i]!=="\n")i++;continue;}
      if(c==="("||c===")"){tokens.push(c);i++;continue;}
      if(c==='"'){let value='"';i++;let done=false;while(i<text.length){const q=text[i++];value+=q;if(q==='"'){if(text[i]==='"'){value+=text[i++];continue;}done=true;break;}}need(done,"closed SMT string");tokens.push(value);continue;}
      const begin=i;while(i<text.length&&!/[\s();]/.test(text[i]))i++;need(i>begin,"atom progress");tokens.push(text.slice(begin,i));
    }
    let at=0;
    function one(){need(at<tokens.length,"complete expression");const token=tokens[at++];if(token!=="("){need(token!==")","unexpected close");return token;}const out=[];while(at<tokens.length&&tokens[at]!==")")out.push(one());need(tokens[at++]===")","balanced expression");return out;}
    const out=[];while(at<tokens.length)out.push(one());return out;
  }
  exact(original,relation.original_source);exact(candidate,relation.candidate_source);exact(candidate,plan.source);
  const patch=relation.full_file_literal_replacement;
  need(original.split(patch.before).length===2&&candidate.split(patch.after).length===2,"one whole replacement");
  need(original.replace(patch.before,patch.after)===candidate&&candidate.replace(patch.after,patch.before)===original,"whole bidirectional source equality");
  const oldAt=relation.original_query13.offset,oldEnd=relation.original_query13.end_offset;
  need(original.slice(oldAt,oldEnd)===patch.before,"original exact range");
  exact(original.slice(0,oldAt),relation.preserved_prefix);
  exact(original.slice(oldEnd),relation.preserved_suffix);
  need(candidate.slice(0,oldAt)===original.slice(0,oldAt)&&candidate.slice(oldAt+patch.after.length)===original.slice(oldEnd),"all other source bytes preserved");
  need(relation.original_word_width===64&&relation.branch_word_width===64&&!relation.remaining_variables_narrowed&&!relation.new_branch_preconditions,"full original word domain");
  const assertion=relation.original_query13_assertion.text;exact(assertion,relation.original_query13_assertion);
  const oldCommands=forms(patch.before),oldAssertion=forms(assertion)[0];
  need(oldCommands.length===5&&eq(oldCommands[2],oldAssertion),"exact original assertion command");
  need((assertion.match(/\bfactor\b/g)||[]).length===4,"four free variable occurrences");
  const constants=Array.from({length:64},(_,k)=>"#x"+(1n<<BigInt(k)).toString(16).padStart(16,"0"));
  need(new Set(constants).size===64&&eq(constants,relation.branch_generation.constants),"all64 exact onehot constants");
  const parts=[];let cursor=0;let unsat=0,sat=0;
  for(let i=0;i<plan.parts.length;i++){
    const p=plan.parts[i];need(p.index===i+1&&p.offset===cursor&&p.end_offset>cursor&&p.end_offset<=candidate.length,"consecutive bounded segment");
    const s=candidate.slice(cursor,p.end_offset);exact(s,p);cursor=p.end_offset;parts.push(s);
    if(i<83){need(p.query_ordinal===i+1&&s.endsWith("(pop 1)\n"),"complete query boundary");need(p.expected==="unsat"||p.expected==="sat","answer class");unsat+=p.expected==="unsat"?1:0;sat+=p.expected==="sat"?1:0;}
    else need(i===83&&p.query_ordinal===null&&s==="(exit)\n","retained exit");
  }
  need(parts.length===84&&cursor===candidate.length&&parts.join("")===candidate&&unsat===78&&sat===5,"complete83 query stream");
  function exactQuery(index,expectedAssertion){
    const p=plan.parts[index],cmd=forms(parts[index]);
    need(cmd.length===5,"only original query operation classes");
    need(eq(cmd[0],["echo",'"'+p.marker+'"'])&&eq(cmd[1],["push","1"])&&eq(cmd[2],expectedAssertion)&&eq(cmd[3],["check-sat"])&&eq(cmd[4],["pop","1"]),"whole query syntax and assertion");
    return cmd;
  }
  const coverage=["assert",["not",["=",["pow2","factor"],["or",...constants.map(c=>["=","factor",c])]]]];
  exactQuery(12,coverage);
  need(plan.parts[12].role==="onehot_bidirectional_coverage","coverage role");
  const cases=[];
  for(let k=0;k<64;k++){
    const row=relation.branches[k],p=plan.parts[13+k],constant=constants[k];
    need(row.bit_index===k&&row.factor_bits===constant&&row.factor_unsigned_decimal===(1n<<BigInt(k)).toString()&&row.assertion_substitutions===4,"branch metadata exact");
    const next=assertion.replace(/\bfactor\b/g,constant);
    exact(next,row.assertion_identity);exact(parts[13+k],row.segment_identity);
    need(next.split(constant).length===5&&next.split(constant).join("factor")===assertion,"whole four-token inverse");
    exactQuery(13+k,forms(next)[0]);
    need(p.bit_index===k&&p.original_query_ordinal===13&&p.role==="original13_constant_substitution","case complete mapping");
    cases.push({bit_index:k,constant,assertion:identity(next),whole_original_assertion_inverse:true});
  }
  need(relation.branches.length===64,"no omitted or extra branch");
  for(let i=0;i<12;i++){const old=originalPlan.parts[i];need(parts[i]===original.slice(old.offset,old.end_offset),"original prefix query unchanged");}
  for(let i=13;i<20;i++){const old=originalPlan.parts[i];need(parts[i+64]===original.slice(old.offset,old.end_offset),"original suffix query/exit unchanged");}
  need(new Set(plan.parts.slice(0,83).map(p=>p.marker)).size===83,"distinct exact query markers");
  return {status:"EXHAUSTIVE_SOURCE_RELATION_CHECK_PASS",original:identity(original),candidate:identity(candidate),original_query13:relation.original_query13,
    prefix_bytes:oldAt,suffix_bytes:original.length-oldEnd,coverage_is_bidirectional_exact64_case_AST:true,all_four_token_substitutions_and_inverses:true,
    cases,actual_source_check_execution:true,solver_executions:0,actual_solver_result:null,original_stream_result_not_changed:true};
}
