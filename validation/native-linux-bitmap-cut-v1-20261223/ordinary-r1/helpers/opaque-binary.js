function restoreEnvelope(key,I,bindingsOverride){
 const o=JSON.parse(load(key+"-text")),all=bindingsOverride||load("root-current-private-bindings"),slots=o.private_slots?.map(x=>({...x,slot:x.slot??x.marker})),bindings={};
 if(!slots)throw Error("missing explicit private slots "+key);
 for(const s of slots){const v=all[s.slot];if(!v||(Object.hasOwn(s,"bytes")&&I.identity(v).bytes!==s.bytes)||I.identity(v).sha256!==s.sha256)throw Error("slot identity "+key);bindings[s.slot]=v;}
 const originalId=o.original_identity||o.original_capsule_identity||o.original_index_identity||o.original_MCP_response_identity;let raw;
 if(/opaque-binary/.test(o.schema)||o.schema==="heptakernel.binary-original-capture-safe-reversible-opaque-projection.v1"){raw=o.projection;for(const [m,v]of Object.entries(bindings))raw=raw.split(m).join(v);let forward=raw;for(const [m,v]of Object.entries(bindings).sort((a,b)=>b[1].length-a[1].length))forward=forward.split(v).join(m);if(forward!==o.projection)throw Error("literal exact inverse "+key);}
 else{const p=eval(load("projection-program-text")),n=eval(load("numeric-checker-text"));raw=p(o.projection,bindings,"restore",I).text;if(p(raw,bindings,"project",I).text!==o.projection||I.canonical(n(raw,I))!==I.canonical(n(o.projection,I)))throw Error("whole numeric inverse "+key);}
 if(I.canonical(I.identity(raw))!==I.canonical(originalId))throw Error("whole original hash "+key);store(key+"-restored-text",raw);store(key+"-restored",JSON.parse(raw));return{key,identity:originalId};
}