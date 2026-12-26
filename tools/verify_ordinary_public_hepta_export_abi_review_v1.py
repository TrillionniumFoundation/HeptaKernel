#!/usr/bin/env python3
"""Verify pinned public source bytes and exact anchors; not a compiler/linker test."""
import argparse,hashlib,json,os,subprocess
from pathlib import Path
def blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode()+data).hexdigest()
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("manifest",type=Path)
    parser.add_argument("public_source_root",type=Path)
    parser.add_argument("--public-git-metadata",type=Path,required=True)
    a=parser.parse_args(); m=json.loads(a.manifest.read_text())
    env=dict(os.environ,GIT_NO_LAZY_FETCH="1")
    meta=["git","-C",str(a.public_git_metadata)]
    def git(*args):
        return subprocess.check_output(meta+list(args),env=env,text=True)
    commit=m["commit"]; tree=git("cat-file","-p",commit).splitlines()[0]
    assert tree=="tree "+m["tree"]
    results=[]
    for r in m["checked_files"]:
        path=r["path"]; raw=(a.public_source_root/path).read_bytes()
        ident=blob(raw); assert ident==r["sha"]==r["computed_blob_sha1"] and len(raw)==r["bytes"]
        mode,sep,name=git("ls-tree","-r",commit,"--",path).strip().partition("\t")
        assert sep and name==path and mode.split()[2]==ident
        lines=raw.decode("utf-8").split("\n")
        for anchor in r["anchors"]: assert lines[anchor["line"]-1]==anchor["exact"]
        results.append({"path":path,"blob":ident,"sha256":hashlib.sha256(raw).hexdigest(),
                        "bytes":len(raw),"anchors":len(r["anchors"])})
    previous=m["previous_qualified_profile"]
    by_path={r["path"]:r for r in results}
    assert by_path["docs/HIA_CORE_JSON_CLI_NATIVE.md"]["blob"]==previous["core_doc_blob_unchanged"]
    assert by_path["tools/hia_selfhost_exports.py"]["blob"]==previous["export_author_blob_unchanged"]
    assert len(results)==m["source_review_count"]==14
    print(json.dumps({"status":m["status"],"public_commit":commit,"public_tree":m["tree"],
      "scope":"Read-only source identity and documented producer/consumer distinction; no new producer compiled or run.",
      "manifest_sha256":hashlib.sha256(a.manifest.read_bytes()).hexdigest(),"source_tree_matches":len(results),
      "exact_anchors":sum(x["anchors"] for x in results),"source_bytes":sum(x["bytes"] for x in results),
      "old_qualified_doc_and_export_author_exact_unchanged":True,"actual_new_producer_executions":0,
      "actual_new_machine_objects":0,"actual_original_symbol_replacements":0,"files":results},indent=2,sort_keys=True))
if __name__=="__main__": main()
