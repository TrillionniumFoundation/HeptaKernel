function ordinary32IndependentSourceControls(S,H) {
  const checks=[];
  const need=(ok,name)=>{if(!ok)throw Error(name);checks.push({name,pass:true});};
  const id=text=>H.identityData(H.utf8Data(text));
  const expected={
    restorer_initial:"84be73438bfecc6beceaf0faea29241d347450fc",
    restorer_final:"7b880acb714de1066904e7f674702347de89a18f",
    preparer_before_pin:"a44c7a0b8232c26a183c24a53c66d01e5975c360",
    preparer_final:"79534e50f993217433cdca75b7caad6ffbaebe85",
    emitter:"584cacc73d402eac27b28ea53a2f88b74acad48a",
    original:"8b466524c0346981b10e721d7d4ce69a27fbafaf",
    restorer_relation:"350cec0b47b359f6cf9a0e462c33ecedda1f5db2",
    restorer_ready:"57c4ecb373055008da1d07900c2abccd52f6c340",
    preparer_ready:"5db3e2e11010d01f05846a4fee736d91e4b00c4f",
    restorer_contract:"b28fb8390840d95a61745c8f05ee85b1eb44146f",
    restorer_manifest:"68aa2761855ccfe2c5e73009a07691dd82f8264e",
    preparer_manifest:"fc2bebca7595a3bdd1df2837f0b0d946c560350b",
    source_relation_result:"60aedd24d1490f345cfabb1d7ad79705d69115c5"
  };
  const identities={};
  for(const [role,blob] of Object.entries(expected)){
    identities[role]=id(S[role]);
    need(identities[role].git_blob===blob,"complete source/document identity: "+role);
  }
  const relation=JSON.parse(S.restorer_relation);
  let forward=S.restorer_initial;
  relation.patches.forEach((patch,i)=>{
    need(forward.split(patch.before).length===2,"unique restorer forward patch "+i);
    forward=forward.replace(patch.before,patch.after);
  });
  need(forward===S.restorer_final,"complete final restorer forward byte equality");
  let inverse=S.restorer_final;
  [...relation.patches].reverse().forEach((patch,i)=>{
    need(inverse.split(patch.after).length===2,"unique restorer reverse patch "+i);
    inverse=inverse.replace(patch.after,patch.before);
  });
  need(inverse===S.restorer_initial,"complete initial restorer inverse byte equality");
  const pin=[
    ['"bytes": 31745, "sha256": "c35ea2bfdbd300404ad77fa3f471ee7ffd090940a1ae5d4475c1284b6284f194"',
     '"bytes": 31752, "sha256": "c3dc3e91f0e3e0c46825ee5869c7efaaa80e161ea7c31fec80e373aabf6289a5"'],
    ['"git_blob": "e734e0d212106e56e68026c98dd1e7ea33f490a5"',
     '"git_blob": "7b880acb714de1066904e7f674702347de89a18f"']
  ];
  let fixed=S.preparer_before_pin;
  pin.forEach(([before,after],i)=>{
    need(fixed.split(before).length===2,"unique preparer identity patch "+i);
    fixed=fixed.replace(before,after);
  });
  need(fixed===S.preparer_final,"whole preparer differs only by frozen restorer identity");
  let old=S.preparer_final;
  [...pin].reverse().forEach(([before,after],i)=>{
    need(old.split(after).length===2,"unique preparer identity reverse patch "+i);
    old=old.replace(after,before);
  });
  need(old===S.preparer_before_pin,"whole preparer reverse pin equality");
  const functions=source=>{
    const marks=[...source.matchAll(/^def ([a-zA-Z0-9_]+)\(/gm)];
    return Object.fromEntries(marks.map((m,i)=>[m[1],source.slice(m.index,i+1<marks.length?marks[i+1].index:source.length)]));
  };
  const oldR=functions(S.restorer_initial),newR=functions(S.restorer_final);
  need(JSON.stringify(Object.keys(oldR))===JSON.stringify(Object.keys(newR)),"restorer complete top-level function order retained");
  const changedR=Object.keys(oldR).filter(k=>oldR[k]!==newR[k]);
  need(JSON.stringify(changedR)===JSON.stringify(["write_copy","restore","main"]),"only three restorer function bodies changed");
  for(const k of Object.keys(oldR).filter(k=>!changedR.includes(k)))
    need(oldR[k]===newR[k],"restorer whole unchanged function: "+k);
  const oldP=functions(S.preparer_before_pin),newP=functions(S.preparer_final);
  need(JSON.stringify(oldP)===JSON.stringify(newP),"all18 preparer functions unchanged by final pin");
  const imports={
    restorer_final:["from __future__ import annotations","import argparse","import hashlib","import json","import lzma","import os","from pathlib import Path","import re","import stat","import sys","import time"],
    preparer_final:["from __future__ import annotations","import argparse","import hashlib","import json","import os","from pathlib import Path, PurePosixPath","import re","import stat","import struct","import sys"],
    emitter:["from __future__ import annotations","import hashlib","import random","import struct"]
  };
  for(const [role,wanted] of Object.entries(imports)){
    const got=S[role].split("\n").filter(line=>/^(?:from|import) /.test(line));
    need(JSON.stringify(got)===JSON.stringify(wanted),"exact standard-library imports: "+role);
    need(!/\b(?:Popen|CDLL|PyDLL|cffi|subprocess|__import__|eval|exec|os\.system|os\.exec\w*|os\.spawn\w*|os\.popen)\s*\(/.test(S[role]),
      "no process/native loading call spellings: "+role);
  }
  const start=S.original.indexOf("        for variant in ('populated','empty-first'):");
  const end=S.original.indexOf("        trace.close()",start);
  need(start>=0&&end>start,"unique original complete case-body extent");
  const body=S.original.slice(start,end);
  const reduced=body.split("\n").map(line=>line.startsWith("    ")?line.slice(4):line).join("\n");
  const begin="    # BEGIN exact original main-case body with one indentation level removed.\n";
  const finish="    # END exact original main-case body.\n";
  need(S.emitter.split(begin).length===2&&S.emitter.split(finish).length===2,"unique preserved emitter body markers");
  need(S.emitter.slice(S.emitter.indexOf(begin)+begin.length,S.emitter.indexOf(finish))===reduced,"complete original body forward indentation equality");
  need(reduced.split("\n").map((line,i,all)=>i===all.length-1&&line===""?line:"    "+line).join("\n")===body,"complete original body inverse indentation equality");
  const rr=JSON.parse(S.restorer_ready),pr=JSON.parse(S.preparer_ready),rc=JSON.parse(S.restorer_contract);
  const same=(row,whole)=>row.bytes===whole.bytes&&row.sha256===whole.sha256&&row.git_blob===whole.git_blob;
  need(same(rr.source,identities.restorer_final)&&same(rc.source,identities.restorer_final),"restorer READY and contract bind exact final source");
  need(same(pr.source,identities.preparer_final)&&same(pr.required_runtime_source,identities.restorer_final)&&same(pr.emitter,identities.emitter),"preparer READY binds exact source, required restorer and emitter");
  const rm=JSON.parse(S.restorer_manifest),pm=JSON.parse(S.preparer_manifest);
  need(JSON.stringify(rm.entries)===JSON.stringify(rr.entries.filter(row=>row.path!==rr.source_manifest.path)),"whole restorer manifest/READY lists match");
  need(JSON.stringify(pm.files)===JSON.stringify(pr.files.filter(row=>row.path!==pr.manifest.path)),"whole preparer manifest/READY lists match");
  need(rm.files===rm.entries.length&&rm.bytes===rm.entries.reduce((sum,row)=>sum+row.bytes,0),"restorer manifest totals exact");
  need(pm.file_count===pm.files.length&&pm.total_bytes===pm.files.reduce((sum,row)=>sum+row.bytes,0),"preparer manifest totals exact");
  const sr=JSON.parse(S.source_relation_result);
  need(same(sr.identities.preparer,identities.preparer_final)&&same(sr.identities.emitter,identities.emitter),"saved32 source controls bind exact final sources");
  need(pr.qualification.actual_candidate_identity_observed===false&&pr.qualification.model_binding==="MODELS_NOT_BOUND"&&pr.qualification.gate_ELF_NX_qualified===false,"final READY keeps candidate/model/gate qualification boundaries");
  return {
    schema:"heptakernel.ordinary32-independent-source-controls.v1",
    status:"PURE_SOURCE_DATA_RELATIONS_PASS",
    checks,total:checks.length,all_pass:true,identities,
    restorer_changed_functions:changedR,
    restorer_unchanged_function_count:Object.keys(oldR).length-changedR.length,
    preparer_final_pin_unchanged_function_count:Object.keys(oldP).length,
    case_body:{original:id(body),transformed:id(reduced)},
    execution:{python_syntax_or_runtime:0,archive_decompression:0,member_ELF_parse:0,model_calls:0,compiler:0,linker:0,gate:0,native:0,guest:0},
    limitation:"String, JSON and complete byte relations only. This method neither parses Python syntax nor executes any Python source or binary artifact."
  };
}
