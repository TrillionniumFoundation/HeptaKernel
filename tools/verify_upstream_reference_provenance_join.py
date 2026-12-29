#!/usr/bin/env python3
"""Join exact independently published lane provenance against the frozen whole-tree denominator."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def stable(x): return (json.dumps(x,sort_keys=True,ensure_ascii=True,indent=2)+"\n").encode()
def oid(x):
    if not isinstance(x,str) or not re.fullmatch(r"[0-9a-f]{40}",x):raise ValueError("invalid exact object ID")
    return x
def git(repo,*args):
    return subprocess.run(["git","-C",str(repo),"-c","protocol.allow=never",*args],env=dict(os.environ,GIT_NO_LAZY_FETCH="1",GIT_TERMINAL_PROMPT="0"),check=True,capture_output=True).stdout
def require(ok,message):
    if not ok:raise ValueError(message)


def audit(candidate,linux,manifest):
    require(manifest.get("schema")=="hepta-reference-provenance-join-v1-input","manifest schema")
    refs=manifest["receipts"]
    require(collections.Counter(x["role"] for x in refs)=={"baseline":1,"lib":1,"sched":1,"block_rows":4,"block_sources":3},"missing/duplicate receipt role")
    grouped=collections.defaultdict(list); seen=set()
    for ref in refs:
        commit,path,blob=oid(ref["ref"]),ref["path"],oid(ref["sha"])
        require(path.startswith(("validation/","compatibility/")) and ".." not in path.split("/"),"invalid receipt path")
        require((commit,path) not in seen,"duplicate receipt identity");seen.add((commit,path))
        require(git(candidate,"rev-parse",commit+":"+path).decode().strip()==blob,"receipt Git tree identity differs")
        raw=git(candidate,"cat-file","blob",blob)
        require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,"receipt bytes do not match Git blob")
        grouped[ref["role"]].append(json.loads(raw))
    rev=oid(manifest["linux_commit"]);tree=oid(manifest["linux_tree"])
    require(git(linux,"rev-parse",rev+"^{tree}").decode().strip()==tree,"upstream tree identity differs")
    upstream={}
    for entry in git(linux,"ls-tree","-r","-z",rev).split(b"\0"):
        if not entry:continue
        meta,name=entry.split(b"\t",1);path=name.decode("utf8","surrogateescape")
        require(path not in upstream,"duplicate upstream leaf")
        upstream[path]=oid(meta.decode().split()[-1])
    require(len(upstream)==manifest["linux_leaf_count"],"upstream leaf denominator differs")
    source_pairs=set(); indexed={}
    def source(path,blob):
        require(upstream.get(path)==oid(blob),"upstream path/blob mismatch")
        source_pairs.add((path,blob))
    def add(pr,path,blob,cls):
        key=(pr,path);require(key not in indexed,"duplicate lane path")
        indexed[key]=(oid(blob),cls)
    l=grouped["lib"][0];require(l["linux_revision"]==rev and len(l["records"])==131,"library receipt scope differs")
    for row in l["records"]:
        cls=row["classification"]
        require(cls in {"exact_whole_blob","exact_contiguous_excerpt_not_whole","derived_exact_excerpt_concatenation_not_whole","authored_hia_template_not_upstream","derived_verified_roster_or_tree_metadata_not_source"},"unknown lib classification")
        if "upstream_path" in row or "upstream_git_blob" in row:source(row["upstream_path"],row["upstream_git_blob"])
        if cls=="exact_whole_blob":require(row["retained_git_blob"]==row["upstream_git_blob"],"lib whole blob differs")
        add(438,row["path"],row["retained_git_blob"],cls)
    s=grouped["sched"][0];require(len(s["rows"])==118 and s["unresolved_bytes_total"]==0,"scheduler receipt scope differs")
    for row in s["rows"]:
        cls=row["classification"];require(cls in {"whole_blob","contiguous_exact_excerpt","concatenated_exact_excerpts","profile_specialized_derived_excerpt"},"unknown scheduler classification")
        for seg in row["segments"]:
            if "upstream_path" in seg or "upstream_blob" in seg:
                source(seg["upstream_path"],seg["upstream_blob"])
        add(439,row["reference_path"],row["fixture_blob"],cls)
    block_sources={}
    for shard in grouped["block_sources"]:
        for path,identity in shard:
            require(path not in block_sources,"duplicate block full-source path")
            b=identity["git_blob_sha1"];source(path,b);block_sources[path]=b
    require(len(block_sources)==83,"block full-source denominator differs")
    block_n=0
    for shard in grouped["block_rows"]:
        for row in shard:
            require(row["classification"]=="EXACT_LOCKED_EXCERPT_NOT_WHOLE_SOURCE" and row["byte_reconstruction_verified"] is True and row["original_tree_path_identity_verified"] is True and row["whole_source_blob_match"] is False,"block excerpt not proven")
            require(row["fixture_identity"]["git_blob_sha1"]==row["pr_git_blob"] and all(x in block_sources for x in row["source_paths"]),"block source or retained identity differs")
            add(440,row["path"],row["pr_git_blob"],row["classification"]);block_n+=1
    require(block_n==69,"block reference denominator differs")
    baseline=grouped["baseline"][0]
    require(baseline["linux_commit"]==rev and baseline["linux_tree"]==tree and baseline["linux_leaf_count"]==len(upstream),"baseline tree binding differs")
    out=[];counts=collections.Counter();seen=set()
    for row in baseline["rows"]:
        p=(row["pr"],row["path"]);b=oid(row["git_blob"])
        require(p not in seen,"duplicate frozen baseline path");seen.add(p)
        lane=indexed.get(p)
        if lane:require(lane[0]==b,"cross-lane retained blob mismatch")
        if row["status"]=="WHOLE_BLOB_IDENTITY":
            require(row["upstream_whole_paths"],"whole blob missing source path")
            for path in row["upstream_whole_paths"]:source(path,b)
            require(lane is None or lane[1] in {"whole_blob","exact_whole_blob"},"whole blob classification conflict")
            cls="whole_blob_identity"
        else:
            require(row["status"]=="NON_WHOLE_BLOB_UNCLASSIFIED" and lane is not None,"unresolved frozen reference")
            cls=lane[1];require(cls not in {"whole_blob","exact_whole_blob"},"nonwhole incorrectly promoted")
        counts[cls]+=1;out.append({"pr":p[0],"path":p[1],"retained_git_blob":b,"classification":cls})
    expected={"whole_blob_identity":137,"exact_contiguous_excerpt_not_whole":5,"derived_exact_excerpt_concatenation_not_whole":5,"authored_hia_template_not_upstream":2,"derived_verified_roster_or_tree_metadata_not_source":4,"contiguous_exact_excerpt":61,"concatenated_exact_excerpts":49,"profile_specialized_derived_excerpt":1,"EXACT_LOCKED_EXCERPT_NOT_WHOLE_SOURCE":69}
    require(dict(counts)==expected and len(out)==333,"frozen reference classification counts differ")
    return {"schema":"hepta-reference-provenance-join-v1-receipt","manifest_sha256":hashlib.sha256(stable(manifest)).hexdigest(),"linux_commit":rev,"linux_tree":tree,"upstream_leaf_count":len(upstream),"independent_receipt_count":len(refs),"fixed_reference_paths":len(out),"whole_blob_rows":137,"nonwhole_classified_rows":196,"unclassified_rows":0,"retained_blob_mismatches":0,"upstream_path_blob_checks_distinct":len(source_pairs),"classification_counts":dict(counts),"rows":sorted(out,key=lambda x:(x["pr"],x["path"])),"scope":"All rows in frozen baseline are classified using exact remote lane receipts and original tree identities. Nonwhole entries remain excerpts, generated metadata, or authored templates; this joins recorded reconstruction evidence, does not recreate all sources or qualify original execution, production, or kernel compatibility."}


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--candidate-repo",type=Path,required=True);p.add_argument("--linux-repo",type=Path,required=True);p.add_argument("--manifest",type=Path,required=True);p.add_argument("--expected",type=Path);a=p.parse_args()
    try:
        r=stable(audit(a.candidate_repo,a.linux_repo,json.loads(a.manifest.read_bytes())))
        if a.expected is not None:require(a.expected.read_bytes()==r,"exact join receipt differs")
    except (ValueError,KeyError,TypeError,OSError,subprocess.CalledProcessError) as e:
        print("reference provenance join failed: "+str(e),file=sys.stderr);return 1
    sys.stdout.buffer.write(r);return 0

if __name__=="__main__":sys.exit(main())
