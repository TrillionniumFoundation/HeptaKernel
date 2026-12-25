(function originalNumericLexemes(raw,I){
 const out=[];
 function scan(s,depth){
  if(depth>24)throw Error("depth");try{JSON.parse(s);}catch{return;}
  const re=/"(?:\\.|[^"\\])*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/g;let m;
  while((m=re.exec(s))){
   if(m[0][0]!=='"'){out.push(m[0]);continue;}
   const v=JSON.parse(m[0]),isKey=/^\s*:/.test(s.slice(re.lastIndex));if(isKey)continue;
   const pre=s.slice(Math.max(0,m.index-160),m.index);
   if(/"data_base64"\s*:\s*$/.test(pre)){scan(I.utf8Decode(I.base64Decode(v)),depth+1);continue;}
   if(/"bytes_hex"\s*:\s*$/.test(pre)){const a=[];for(let j=0;j<v.length;j+=2)a.push(parseInt(v.slice(j,j+2),16));scan(I.utf8Decode(a),depth+1);continue;}
   if(v.trim().startsWith("{")||v.trim().startsWith("["))scan(v,depth+1);
  }
 }
 scan(raw,0);return out;
})
