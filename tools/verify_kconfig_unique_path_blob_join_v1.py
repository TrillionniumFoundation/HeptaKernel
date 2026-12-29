#!/usr/bin/env python3
"""Read-only unique path and blob join. Never opens source or executes config."""
import argparse,hashlib,io,json,os,subprocess,tarfile
from pathlib import Path
COMMIT="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d";TREE="d07c331ebf5acbde9ebf9caea9eac6e33b07ad77"
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def uniq(rows,key="oid"):
 out={}
 for r in rows:
  p=r["path"];assert p not in out;out[p]=r[key]
 return out
def lexical(p):return p.rsplit("/",1)[-1]=="Kconfig" or p.rsplit("/",1)[-1].startswith("Kconfig.")
def git(repo,*args):return subprocess.run(["git","-C",str(repo),"-c","protocol.allow=never",*args],check=True,capture_output=True,env=dict(os.environ,GIT_NO_LAZY_FETCH="1")).stdout
def main():
 ap=argparse.ArgumentParser()
 for n in ("evidence","linux-metadata","manifest","output"):ap.add_argument("--"+n,type=Path,required=True)
 ap.add_argument("--expected-tree",default=TREE);a=ap.parse_args()
 assert a.expected_tree==TREE and git(a.linux_metadata,"rev-parse",COMMIT+"^{tree}").decode().strip()==TREE
 pins=json.loads(a.manifest.read_bytes());assert len(pins["files"])==11
 for x in pins["files"]:
  raw=(a.evidence/x["path"]).read_bytes();assert sha(raw)==x["sha256"] and blob(raw)==x["blob"]
 d=a.evidence/"validation";r6=d/"linux-kconfig-evaluated-inventory-r6-20261224";rep=json.loads((r6/"report.json").read_bytes());m=json.loads((r6/"member-sha256.json").read_bytes());z=(r6/"tables.tar.xz").read_bytes();assert sha(z)==m["archive_sha256"]
 with tarfile.open(fileobj=io.BytesIO(z)) as t: raw=t.extractfile("union.json").read()
 assert sha(raw)==m["members"]["union.json"]==rep["union_sha256"];union=uniq(json.loads(raw));assert len(union)==rep["counts"]["union_parsed_files"]==1897
 r7=json.loads((d/"linux-kconfig-evaluated-inventory-r7-20261224/report.json").read_bytes());assert r7["counts"]["union_parsed_files"]==len(union) and r7["counts"]["evaluated_profiles"]==69
 res=uniq(json.loads((d/"linux-kconfig-lexical-residual-classification-20261224/report.json").read_bytes())["source_rows"],"git_blob");assert len(res)==42 and not set(res)&set(union)
 held={};held_members=[]
 for arch in ("hexagon","xtensa"):
  folder=d/f"linux-kconfig-evaluated-{arch}-hold-20261224";m=json.loads((folder/"member-sha256.json").read_bytes());z=b"".join(f.read_bytes() for f in sorted(folder.glob("evidence.tar.xz.part-*")));assert sha(z)==m["archive_sha256"] and len(z)==m["archive_bytes"]
  with tarfile.open(fileobj=io.BytesIO(z)) as t:
   for profile in ("allmodconfig","allnoconfig","defconfig"):
    path=f"{arch}/{profile}/evaluated-dependencies.json";b=t.extractfile(path).read();assert sha(b)==m["members"][path];q=uniq(json.loads(b))
    for k,v in q.items():
     assert k not in held or held[k]==v
     held[k]=v
    held_members.append({"arch":arch,"profile":profile,"member":path,"sha256":sha(b),"unique_paths":len(q)})
 tree={}
 for item in git(a.linux_metadata,"ls-tree","-r","-z",COMMIT).split(b"\0"):
  if not item:continue
  m,p=item.split(b"\t",1);mode,kind,oid=m.decode().split();p=p.decode()
  if lexical(p) or p in union or p in res or p in held:assert p not in tree;tree[p]=(mode,kind,oid)
 for scope in (union,res,held):
  assert all(tree[p][1:]==("blob",oid) for p,oid in scope.items())
 lex={p for p in tree if lexical(p)};assert len(lex)==1942
 held_only=set(held)-set(union);assert len(held_only)==4 and set(res)==lex-set(union)-set(held)
 o=json.loads((d/"linux-kconfig-observed-architecture-inventory-20261224/report.json").read_bytes())
 assert o["observed_original_config_counts"]["union_parsed_files"]==len(set(union)|set(held))==1901
 assert o["qualified_target_counts"]["union_parsed_files"]==len(union)
 result={"schema":"kconfig-unique-path-blob-metadata-join-v1","status":"PASS_FIXED_ARCHIVED_UNION_PATH_BLOB_JOIN_ONLY","linux_commit":COMMIT,"linux_tree":TREE,"input_manifest_sha256":sha(a.manifest.read_bytes()),"prior_remote_commit":pins["remote_commit"],"counts":{"original_lexical_roster":len(lex),"qualified_historical_r6_union":len(union),"qualified_lexical_paths":len(set(union)&lex),"nonlexical_qualified":len(set(union)-lex),"held_observed_only":len(held_only),"observed_path_union":len(set(union)|set(held)),"residual_classified_not_observed":len(res),"tree_path_blob_mismatches":0},"held_only":[{"path":p,"git_blob":tree[p][2]} for p in sorted(held_only)],"nonlexical_qualified":[{"path":p,"git_blob":tree[p][2]} for p in sorted(set(union)-lex)],"held_dependency_text_members":held_members,"fixed_lexical_and_nonlexical_tree_rows_sha256":sha((json.dumps(sorted((p,*tree[p]) for p in tree),separators=(",",":"))+"\n").encode()),"qualified_unique_path_blob_sha256":sha((json.dumps(sorted(union.items()),separators=(",",":"))+"\n").encode()),"residual_unique_path_blob_sha256":sha((json.dumps(sorted(res.items()),separators=(",",":"))+"\n").encode()),"source_blobs_opened":0,"config_evaluations":0,"target_executions":0,"inventory_complete":False,"full_rewrite_complete":False,"limit":"R6 qualified unique union and held observation-only union plus prior 42 residual paths; R7 profile and union counts checked only, not R7 membership reconstruction. No residual unreachability claim or target/core/kernel qualification. Only pinned source tree metadata and archived dependency tables; no source contents or actual configuration evaluated."}
 a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result["counts"],sort_keys=True))
if __name__=="__main__":main()
