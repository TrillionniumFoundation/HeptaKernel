#!/usr/bin/env python3
"""Read-only successor provenance census for fixed seven draft trees; no source-coverage claim."""
import argparse,collections,hashlib,json,os,re,subprocess
from pathlib import Path
V1='4efad05fa29e0982687262fe91cdb24a096adac205ebece386e04bf0e7524b40'
V2='49d972db91145ac8a07ff1666f05dd7f971ae029d1825f2076396334be055155'
LIB='09a2ca8574e2d23cb501f27b760f440def2365bb76771d167edeb91359d7b150'
LINUX='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d';TREE='d07c331ebf5acbde9ebf9caea9eac6e33b07ad77'
def sha(b):return hashlib.sha256(b).hexdigest()
def checked(path,pin):
 b=path.read_bytes();assert sha(b)==pin;return json.loads(b)
def git(repo,*args):
 return subprocess.run(['git','-C',str(repo),'-c','protocol.allow=never',*args],env=dict(os.environ,GIT_NO_LAZY_FETCH='1',GIT_TERMINAL_PROMPT='0'),capture_output=True,check=True).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('linux-repo','previous-join','new-tree','lib-provenance','report'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();old=checked(a.previous_join,V1);new=checked(a.new_tree,V2);lib=checked(a.lib_provenance,LIB)
 assert old['linux_commit']==new['linux_commit']==lib['linux_revision']==LINUX and old['linux_tree']==new['linux_tree']==TREE
 assert git(a.linux_repo,'rev-parse',LINUX+'^{tree}').decode().strip()==TREE
 up={}
 for entry in git(a.linux_repo,'ls-tree','-r','-z',LINUX).split(b'\0'):
  if entry:
   meta,path=entry.split(b'\t',1);up[path.decode('utf8','surrogateescape')]=meta.decode().split()[-1]
 assert len(up)==96081
 prior={(r['pr'],r['path']):r for r in old['rows']};latest={(r['pr'],r['path']):r for r in new['rows']};librows={r['path']:r for r in lib['records']}
 assert len(prior)==333 and len(latest)==415 and len(librows)==197 and set(prior)<=set(latest)
 assert all(prior[key]['retained_git_blob']==latest[key]['git_blob'] for key in prior)
 assert len(set(latest)-set(prior))==82
 counts=collections.Counter();newcounts=collections.Counter();rows=[];linked=collections.Counter()
 for key,r in sorted(latest.items()):
  pr,path=key;b=r['git_blob'];assert re.fullmatch(r'[0-9a-f]{40}',b)
  previous=prior.get(key);l=librows.get(path) if pr==438 else None
  if l:
   assert l['retained_git_blob']==b
   if 'upstream_path' in l or 'upstream_git_blob' in l:assert up[l['upstream_path']]==l['upstream_git_blob']
   linked['latest_lib']+=1
  if r['status']=='WHOLE_BLOB_IDENTITY':
   assert r['upstream_whole_paths'] and all(up[path]==b for path in r['upstream_whole_paths'])
   if l:assert l['classification']=='exact_whole_blob' and l['upstream_git_blob']==b
   kind='whole_blob_identity'
  else:
   assert r['status']=='NON_WHOLE_BLOB_UNCLASSIFIED'
   if l:kind=l['classification'];assert kind!='exact_whole_blob'
   else:assert previous and previous['classification']!='whole_blob_identity';kind=previous['classification']
  if previous:assert kind==previous['classification']
  counts[kind]+=1
  if not previous:newcounts[kind]+=1
  rows.append({'pr':pr,'path':path,'retained_git_blob':b,'classification':kind,'present_in_previous_frozen_census':previous is not None})
 assert linked['latest_lib']==197 and counts['whole_blob_identity']==187 and sum(counts.values())==415
 assert newcounts['whole_blob_identity']==50 and sum(newcounts.values())==82
 assert dict(counts)=={'whole_blob_identity':187,'exact_contiguous_excerpt_not_whole':27,'derived_exact_excerpt_concatenation_not_whole':15,'authored_hia_template_not_upstream':2,'derived_verified_roster_or_tree_metadata_not_source':4,'contiguous_exact_excerpt':61,'concatenated_exact_excerpts':49,'profile_specialized_derived_excerpt':1,'EXACT_LOCKED_EXCERPT_NOT_WHOLE_SOURCE':69}
 out={'schema':'hepta-seven-draft-reference-provenance-successor-v2','linux_commit':LINUX,'linux_tree':TREE,'upstream_leaf_count':96081,'previous_join_sha256':V1,'new_tree_receipt_sha256':V2,'latest_438_provenance_sha256':LIB,'latest_438_provenance_git_blob':'c2fff0a40a6b7dd18bb330a8249394a8efed6264','latest_438_provenance_fixed_commit':'568ed53c6399d1341dd068c5ffa87523ed49edd3','previous_rows_unchanged':333,'new_reference_rows':82,'total_reference_rows':415,'whole_blob_rows':187,'classified_nonwhole_rows':228,'unclassified_rows':0,'retained_blob_mismatches':0,'classification_counts':dict(counts),'new_classification_counts':dict(newcounts),'rows':rows,'scope':'Only Git metadata and prior exact independent classification receipts for paths under tests/linux_reference/ changed against frozen explicit baseline trees at fixed seven draft heads. Not all references elsewhere, not source family coverage, not original execution/kernel acceptance. Nonwhole remains excerpts/derived/template/metadata, never whole-source promotion.'}
 b=(json.dumps(out,sort_keys=True,ensure_ascii=True,indent=2)+'\n').encode();a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_bytes(b);print(json.dumps({k:out[k] for k in ('previous_rows_unchanged','new_reference_rows','total_reference_rows','whole_blob_rows','classified_nonwhole_rows','unclassified_rows')}))
if __name__=='__main__':main()
