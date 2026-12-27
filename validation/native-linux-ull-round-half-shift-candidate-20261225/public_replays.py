"""Rewrite only absolute local map keys in raw replay output to fixed source identities."""
import pathlib,json,hashlib
p=pathlib.Path(__file__).resolve().parent
for i in (1,2):
 path=p/f'replay{i}.json';raw=path.read_bytes();r=json.loads(raw);r['raw_private_replay_sha256']=hashlib.sha256(raw).hexdigest()
 def label(k):
  if k.endswith('/hk_ull_half_shift_20261225/candidate.hepta'):return 'candidate.hepta'
  if '/repo/' in k:return k.split('/repo/',1)[1]
  raise ValueError('unexpected source key')
 for key in ['objects','source_blobs']:r[key]={label(k):v for k,v in r[key].items()}
 (p/f'replay-public{i}.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
