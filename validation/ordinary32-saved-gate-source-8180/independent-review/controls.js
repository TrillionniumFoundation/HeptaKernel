function verifySavedGateSource(oldSource,source,policyText,dependencyText,lockText,H){
 const checks=[],need=(ok,name)=>{if(!ok)throw Error(name);checks.push({name,pass:true});},id=s=>H.identityData(H.utf8Data(s));
 const policy=JSON.parse(policyText),dependency=JSON.parse(dependencyText),lock=JSON.parse(lockText);
 need(id(oldSource).git_blob==="cfe67d0cf5d92272e5de6b38964b859c5afbdd2b","whole initial source identity");
 need(id(source).git_blob==="adb5038a528cba02d2a40e669b198abd69ac6269","whole final source identity");
 need(id(policyText).git_blob==="a2eaacd66c1429e9d9a5da5caf63feffa0270964","whole retained policy identity");
 const embedded=/POLICY = json\.loads\(r'''([\s\S]*?)'''\)/.exec(source);
 need(embedded&&JSON.stringify(JSON.parse(embedded[1]))===JSON.stringify(policy),"embedded and retained whole policy agree");
 for(const [role,basename] of [["object","gate.o"],["shared","gate.so"]]){
  const row=dependency.mandatory_selection.gates.find(g=>g.archive_member.endsWith("/"+basename));
  need(row&&policy[role].bytes===row.bytes&&policy[role].sha256===row.sha256,"fixed original dependency member: "+role);
 }
 need(id(lockText).git_blob===policy.lock.git_blob&&id(lockText).sha256===policy.lock.sha256,"whole original gate lock identity");
 need(policy.object.sha256===lock.object_sha256&&policy.complete_text_sha256===lock.text_sha256,"whole object/text lock bindings");
 need(policy.profile===lock.profile&&policy.locked_source.path===lock.source&&policy.locked_source.sha256===lock.source_sha256,"original HIA gate source and profile bindings");
 for(const field of ["object_capacity","input_magic","output_magic","output_bytes","workspace_bytes"])need(policy[field]===lock[field],"exact locked gate contract: "+field);
 need(policy.source_only===true&&policy.actual_gate_binary_parsed===false&&policy.actual_gate_loaded===false&&policy.gate_calls===0,"policy remains binary-unobserved source only");
 need(JSON.stringify(source.split("\n").filter(l=>/^(?:from|import) /.test(l)))===JSON.stringify(["from __future__ import annotations","import argparse","import hashlib","import json","import os","from pathlib import Path","import stat","import struct","import sys"]),"exact standard-library imports");
 need(!/\b(?:Popen|CDLL|PyDLL|subprocess|__import__|eval|exec|os\.system|os\.exec\w*|os\.spawn\w*)\s*\(/.test(source),"no process/native loading call spellings");
 const defs=s=>{const m=[...s.matchAll(/^def (\w+)\(/gm)];return Object.fromEntries(m.map((v,i)=>[v[1],s.slice(v.index,i+1<m.length?m[i+1].index:s.length)]));};
 const before=defs(oldSource),after=defs(source);
 need(JSON.stringify(Object.keys(before))===JSON.stringify(Object.keys(after)),"same complete top-level function set/order");
 const changed=Object.keys(before).filter(k=>before[k]!==after[k]);
 need(JSON.stringify(changed)===JSON.stringify(["parse_elf","check_hash_tables"]),"only ELF phentsize and hash-table functions changed");
 for(const name of Object.keys(before).filter(k=>!changed.includes(k)))need(before[name]===after[name],"whole unchanged function: "+name);
 let forward=oldSource,reverse=source;
 for(const name of changed){
  need(forward.split(before[name]).length===2,"unique whole-function forward relation: "+name);
  forward=forward.replace(before[name],after[name]);
  need(reverse.split(after[name]).length===2,"unique whole-function reverse relation: "+name);
  reverse=reverse.replace(after[name],before[name]);
 }
 need(forward===source&&reverse===oldSource,"complete final/initial source recovered by exact two-function relation");
 const binding='need(section["flags"] == 2 and mapped_file(parsed, section["address"], section["bytes"]) == section["offset"],';
 need(after.check_hash_tables.split(binding).length===3,"both dynamic hash tables bind exact readonly mapped bytes");
 need(after.check_hash_tables.includes("for bucket_index in range(buckets):")&&after.check_hash_tables.includes("for bucket_index, start in enumerate(bucket_values):"),"both complete bucket sets traversed before lookup");
 need(after.check_hash_tables.split('need(covered == {row["index"] for row in exports.values()}').length===3,"both complete chain sets equal exported symbols");
 need(after.parse_elf.includes('need(entry == phoff == phnum == 0 and phsize in (0, 56)'),"unused ET_REL phentsize leaves entry/offset/count zero");
 return {schema:"heptakernel.ordinary32-saved-gate-independent-controls.v1",status:"PURE_SOURCE_DATA_RELATIONS_PASS",checks,total:checks.length,identities:{initial:id(oldSource),source:id(source),policy:id(policyText),dependency:id(dependencyText),lock:id(lockText)},changed_functions:changed,unchanged_function_count:Object.keys(before).length-changed.length,executions:{Python:0,actual_ELF_parse:0,archive:0,gate_load:0,gate_calls:0,compiler:0,linker:0,native_fixture:0,guest:0},limitations:["Byte/string/JSON/source relations only; no Python or actual gate binary executed or parsed.","Fixed original binary/profile compatibility and loaded-image behavior remain unobserved."]};
}
