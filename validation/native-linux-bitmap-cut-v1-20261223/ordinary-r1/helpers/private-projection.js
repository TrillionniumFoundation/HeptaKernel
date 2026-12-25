(function projectCapturedJson(raw, bindings, direction, I) {
 if(!["project","restore"].includes(direction))throw Error("direction");
 const pairs=Object.entries(bindings).map(([marker,value])=>{
  if(!/^<PRIVATE_[A-Z0-9_]+>$/.test(marker)||typeof value!=="string"||!value)throw Error("binding");
  return direction==="project"?[value,marker]:[marker,value];
 }).sort((a,b)=>b[0].length-a[0].length);
 const counts={plain:0,base64:0,hex:0,nested:0};
 const plain=s=>{let t=s;for(const [a,b]of pairs)t=t.split(a).join(b);return t;};
 const quote=s=>I.canonical(s).replace(/\n$/,"");
 function process(s,depth){
  if(depth>24)throw Error("depth");
  let isJson=false;try{JSON.parse(s);isJson=true;}catch{}
  if(!isJson){const t=plain(s);if(t!==s)counts.plain++;return t;}
  return s.replace(/"(?:\\.|[^"\\])*"/g,(token,offset)=>{
   const value=JSON.parse(token),key=/^\s*:/.test(s.slice(offset+token.length));
   let next;const prefix=s.slice(Math.max(0,offset-160),offset);
   if(!key&&/"data_base64"\s*:\s*$/.test(prefix)){
    const a=I.utf8Decode(I.base64Decode(value)),b=process(a,depth+1);next=b===a?value:I.base64Encode(b);if(next!==value)counts.base64++;
   }else if(!key&&/"bytes_hex"\s*:\s*$/.test(prefix)){
    if(!/^(?:[0-9a-f]{2})*$/.test(value))throw Error("hex");
    const a=[];for(let j=0;j<value.length;j+=2)a.push(parseInt(value.slice(j,j+2),16));
    const x=I.utf8Decode(a),y=process(x,depth+1);next=x===y?value:I.utf8(y).map(b=>b.toString(16).padStart(2,"0")).join("");if(next!==value)counts.hex++;
   }else{
    const t=value.trim();
    if(!key&&(t.startsWith("{")||t.startsWith("["))){next=process(value,depth+1);if(next!==value)counts.nested++;}
    else{next=plain(value);if(next!==value)counts.plain++;}
   }
   return next===value?token:quote(next);
  });
 }
 return {text:process(raw,0),counts};
})
