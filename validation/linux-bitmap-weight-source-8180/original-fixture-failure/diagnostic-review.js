function reviewWeightFixedData(H, get) {
 const need=(v,m)=>{if(!v)throw Error(m);}, eq=(a,b)=>a.bytes===b.bytes&&a.sha256===b.sha256&&a.git_blob===b.git_blob;
 const plan=JSON.parse(get("65794c1fc2afa8515dfda868870658be54bce05a")), encoded=get("8f4b4d8d86ba558338d53bc17a93e4a70063e5ed");
 need(encoded.endsWith("\n")&&!encoded.slice(0,-1).includes("\n"),"canonical one-line fixture transport");
 const b64=encoded.slice(0,-1),chunks=[];let n=0;
 for(let p=0;p<b64.length;p+=65536){const b=H.decode64Data(b64.slice(p,p+65536));chunks.push(b);n+=b.length;}
 const bytes=new Uint8Array(n);let at=0;for(const b of chunks){bytes.set(b,at);at+=b.length;}
 const identity=H.identityData(bytes);need(eq(identity,plan.fixture),"complete binary identity");
 const view=new DataView(bytes.buffer),get32=p=>view.getUint32(p,true);
 need(Array.from(bytes.slice(0,8)).join(",")==="66,87,71,84,48,49,0,0","fixture magic");
 need(get32(8)===1414&&get32(12)===8200&&plan.rows.length===1414,"fixture dimensions");
 const sizes=[...Array(193).keys(),255,256,257,4095,4096,4097,65535,65536,65537],patterns=["zero","full","first","last","alternating","sparse","padding"];
 need(JSON.stringify(plan.sizes)===JSON.stringify(sizes)&&JSON.stringify(plan.patterns)===JSON.stringify(patterns),"complete size and pattern Cartesian product");
 const out=["BITMAP_WEIGHT_GUARDED_V1"];let p=16,totalBits=0,largestCount=0;
 for(let i=0;i<1414;i++){
  need(p+16<=bytes.length,"complete row header");
  const [row,bits,extent,answer]=[get32(p),get32(p+4),get32(p+8),get32(p+12)],wanted=plan.rows[i];p+=16;
  need(row===i&&bits===sizes[Math.floor(i/7)]&&wanted.pattern===patterns[i%7],"exact Cartesian row order");
  need(bits===wanted.nbits&&extent===wanted.extent&&answer===wanted.expected&&extent===8*Math.ceil(bits/64)&&extent<=8200&&p+extent<=bytes.length,"whole row fields");
  const payload=bytes.slice(p,p+extent);p+=extent;need(eq(H.identityData(payload),wanted.payload),"complete payload identity");
  let count=0,fnv=14695981039346656037n;
  for(const b of payload)fnv=BigInt.asUintN(64,(fnv^BigInt(b))*1099511628211n);
  for(let bit=0;bit<extent*8;bit++){
   const value=(payload[bit>>3]>>(bit&7))&1,pat=patterns[i%7];
   let want=0;
   if(pat==="full")want=1;
   else if(pat==="first")want=Number(bits!==0&&bit===0);
   else if(pat==="last")want=Number(bits!==0&&bit===bits-1);
   else if(pat==="alternating")want=(((Math.floor(bit/8)&1)?0xaa:0x55)>>(bit&7))&1;
   else if(pat==="sparse")want=Number(bit<bits&&(bit%61===0||bit%97===0));
   else if(pat==="padding")want=Number(bit>=bits);
   need(value===want,"individual fixture recipe bit "+JSON.stringify({row:i,bit,bits,extent,pattern:pat,actual:value,wanted:want,byte:payload[bit>>3]}));
   if(bit<bits)count+=value;
  }
  const hash=fnv.toString(16).padStart(16,"0");
  need(count===answer&&count<=bits&&hash===wanted.fnv1a64,"independent scalar count and complete hash");
  largestCount=Math.max(largestCount,count);totalBits+=extent*8;
  for(let placement=0;placement<3;placement++)for(let fn=0;fn<2;fn++)out.push(["ROW",i,placement,fn,bits,extent,count,count,hash].join(","));
 }
 need(p===bytes.length,"full fixture EOF");
 for(let pointer=0;pointer<2;pointer++)for(let fn=0;fn<2;fn++)out.push("ZERO,"+pointer+","+fn+",0");
 out.push("DONE,1414,3,2,4,8488");const stdout=out.join("\n")+"\n";
 need(stdout===get("340c7ebd44ba7aa4eaeca98cf12044c7e365dae5"),"entire expected transcript");
 const relation=JSON.parse(get("11281fce9ccdcf9199ad7159da3bb4210bad9406")),fragments=relation.complete_C_fragments;
 const parents={macro:"ed685127a1073b175f8a15352b59749b790dd8d4",provider:"ed685127a1073b175f8a15352b59749b790dd8d4",wrapper:"7df1573a409c3c4959d119c337672965e27d5102",mask:"7df1573a409c3c4959d119c337672965e27d5102",hw:"657eab2725ceff50516fd807458620c5ea5a1b86",small:"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"};
 for(const [key,frag]of Object.entries(fragments)){need(eq(H.identityData(H.utf8Data(frag.raw)),frag),"exact C fragment identity");need(get(parents[key]).split(frag.raw).length===2,"one complete fragment in its original source");}
 const expectedHeader="/* Exact selected definitions from the fixed Linux sources; names are remapped only by the including harness. */\n"+["mask","small","hw","macro","provider","wrapper"].map(k=>fragments[k].raw).join("");
 need(expectedHeader===get("e1df9df03a9ac32845df3a9695b3a1ef9c1194c9"),"whole reference header inverse");
 const inverse=relation.reader_one_identifier_inverse;
 need(inverse.after===inverse.before.replace("fn linux_find_read_word(","fn linux_bitmap_read_word("),"reader only declaration name changed");
 need(get("e23078d8cf68932002bdc6d9ebf8673129fa2f88").includes(inverse.before)&&get("e1d091e162c5632fcd1a60e2b2f229aaa608c0ee").endsWith(inverse.after),"complete original and candidate reader bodies");
 return {schema:"heptakernel.bitmap-weight-root-fixed-data-review.v1",status:"SOURCE_AND_FIXED_DATA_REVIEW_PASS",fixture:identity,records:1414,sizes:202,patterns:7,individual_recipe_bits_checked:totalBits,largest_observed_expected_count:largestCount,expected_top_level_entries:8488,entire_expected_stdout:H.identityData(H.utf8Data(stdout)),full_reference_fragments:6,whole_selected_reference_inverse:true,whole_reader_one_identifier_inverse:true,subject_compiler_calls:0,subject_native_calls:0,kernel_activation:false,actual_object_identities:null,actual_native_qualification:null};
}
