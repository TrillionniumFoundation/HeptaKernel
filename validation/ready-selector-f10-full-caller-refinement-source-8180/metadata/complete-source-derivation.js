function sourceStageTextRelations(before,after,sha256){
 const need=(p,m)=>{if(!p)throw Error(m);};
 need(typeof before==="string"&&typeof after==="string"&&before.endsWith("\n")&&after.endsWith("\n")&&/^[\x00-\x7f]*$/.test(before+after),"complete ASCII sources with final LF");
 const lines=s=>s.match(/[^\n]*\n/g)||[],a=lines(before),b=lines(after),n=a.length,m=b.length;
 need(n<2048&&m<2048,"bounded text derivation matrix");
 const dp=Array.from({length:n+1},()=>new Uint16Array(m+1));
 for(let i=n-1;i>=0;i--)for(let j=m-1;j>=0;j--)dp[i][j]=a[i]===b[j]?dp[i+1][j+1]+1:Math.max(dp[i+1][j],dp[i][j+1]);
 const offsets=x=>{const y=[0];for(const l of x)y.push(y.at(-1)+l.length);return y;},oa=offsets(a),ob=offsets(b),hunks=[];
 let i=0,j=0;
 while(i<n||j<m){
  if(i<n&&j<m&&a[i]===b[j]){i++;j++;continue;}
  const si=i,sj=j;
  while(i<n||j<m){
   if(i<n&&j<m&&a[i]===b[j])break;
   if(j<m&&(i===n||dp[i][j+1]>=dp[i+1][j]))j++;else i++;
  }
  hunks.push({before_byte:oa[si],after_byte:ob[sj],before_line:si+1,after_line:sj+1,before:a.slice(si,i).join(""),after:b.slice(sj,j).join("")});
 }
 const apply=(raw,reverse)=>{let p=0,out="";for(const h of hunks){const start=reverse?h.after_byte:h.before_byte,old=reverse?h.after:h.before,next=reverse?h.before:h.after;need(start>=p&&raw.slice(start,start+old.length)===old,"exact hunk preimage");out+=raw.slice(p,start)+next;p=start+old.length;}return out+raw.slice(p);};
 need(apply(before,false)===after&&apply(after,true)===before,"entire forward and inverse text equality");
 const definitions=s=>{
  const rows=[],names=new Set();
  for(const match of s.matchAll(/^(?:export )?function ([A-Za-z_][A-Za-z_0-9]*)\(/gm)){
   const start=match.index,nl=s.indexOf("\n",start),first=s.slice(start,nl);let end;
   if(first.endsWith("}"))end=nl+1;
   else {const close=s.indexOf("\n}",nl);need(close>=0,"column-zero function closure");end=s.indexOf("\n",close+1)+1;need(end>close,"complete function line");}
   const name=match[1];need(!names.has(name),"unique top-level function name");names.add(name);const text=s.slice(start,end);
   rows.push({name,start,end,bytes:text.length,sha256:sha256(text),text});
  }return rows;
 };
 const oldDefs=definitions(before),newDefs=definitions(after),byOld=new Map(oldDefs.map(x=>[x.name,x])),byNew=new Map(newDefs.map(x=>[x.name,x]));
 const relations=[];
 for(const x of newDefs){const old=byOld.get(x.name),base={name:x.name,after:{byte:x.start,bytes:x.bytes,sha256:x.sha256}};
  relations.push(old?{...base,before:{byte:old.start,bytes:old.bytes,sha256:old.sha256},relation:old.text===x.text?"EXACT_COMPLETE_TEXT_UNCHANGED":"EXPLICIT_COMPLETE_DEFINITION_CHANGED"}:{...base,relation:"NEW_COMPLETE_DEFINITION"});
 }
 for(const x of oldDefs)if(!byNew.has(x.name))relations.push({name:x.name,before:{byte:x.start,bytes:x.bytes,sha256:x.sha256},relation:"REMOVED_BASELINE_DEFINITION"});
 return {before:{bytes:before.length,sha256:sha256(before),lines:n},after:{bytes:after.length,sha256:sha256(after),lines:m},hunks,whole_forward_and_inverse_equal:true,
  definitions:relations,unchanged_definition_count:relations.filter(x=>x.relation==="EXACT_COMPLETE_TEXT_UNCHANGED").length,
  lexical_scope:"Column-zero complete function spans are recorded for author review. This is source-text provenance, not JavaScript AST execution or a semantic equivalence result."};
}
