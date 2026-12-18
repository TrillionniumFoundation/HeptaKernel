function bytesFor(n,p){
 const a=new Uint8Array(8*Math.ceil(n/64));
 const set=j=>{a[j>>3]|=1<<(j&7)};
 if(p==="full"){a.fill(255);}
 else if(p==="first"&&n){set(0);}
 else if(p==="last"&&n){set(n-1);}
 else if(p==="alternating"){for(let j=0;j<a.length;j++){a[j]=j&1?170:85;}}
 else if(p==="sparse"){for(let j=0;j<n;j++){if(j%61===0||j%97===0){set(j);}}}
 else if(p==="padding"){for(let j=n;j<a.length*8;j++){set(j);}}
 return a;
}
