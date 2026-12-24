function b64(raw) {
 const a=H.utf8(raw), alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
 let s=""; for(let i=0;i<a.length;i+=3){const n=(a[i]<<16)|((a[i+1]||0)<<8)|(a[i+2]||0);s+=alphabet[(n>>>18)&63]+alphabet[(n>>>12)&63]+(i+1<a.length?alphabet[(n>>>6)&63]:"=")+(i+2<a.length?alphabet[n&63]:"=");} return s;
}
function bytescmp(a,b){a=H.utf8(a);b=H.utf8(b);for(let i=0;i<Math.min(a.length,b.length);i++)if(a[i]!==b[i])return a[i]-b[i];return a.length-b.length;}
function descriptor(path,oid,kind,leaves,treeCount){
 const rows=leaves.slice().sort((a,b)=>bytescmp(a.path,b.path)).map(r=>[b64(r.path),r.mode,r.type,r.sha]);
 return {path,upstream_tree_sha:oid,selection_kind:kind,tracked_leaf_count:rows.length,tree_position_count:treeCount,leaf_identity_sha256:H.sha256(H.utf8(JSON.stringify(rows)))};
}
function derive(entries,root){
 const groups={},roots=entries.filter(r=>r.type==="tree"&&!r.path.includes("/")).sort((a,b)=>bytescmp(a.path,b.path));
 const leaves=entries.filter(r=>r.type!=="tree"),dirs=entries.filter(r=>r.type==="tree");
 const rootLeaves=leaves.filter(r=>!r.path.includes("/"));
 if(rootLeaves.length)groups["@root"]=[descriptor(".",root,"DIRECT_CHILD_LEAVES",rootLeaves,0)];
 for(const r of roots){
  const children=dirs.filter(x=>x.path.startsWith(r.path+"/")&&!x.path.slice(r.path.length+1).includes("/")).sort((a,b)=>bytescmp(a.path,b.path));
  groups[r.path]=children.map(x=>descriptor(x.path,x.sha,"SUBTREE",leaves.filter(l=>l.path.startsWith(x.path+"/")),dirs.filter(d=>d.path===x.path||d.path.startsWith(x.path+"/")).length));
  const direct=leaves.filter(l=>l.path.startsWith(r.path+"/")&&!l.path.slice(r.path.length+1).includes("/"));
  if(direct.length)groups[r.path].push(descriptor(r.path,r.sha,"DIRECT_CHILD_LEAVES",direct,0));
 }
 return groups;
}
