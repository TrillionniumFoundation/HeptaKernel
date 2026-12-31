import hashlib, json, os, pathlib, sys
root = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])
m = json.loads((root / 'validation/runtime105-restored-guest-complete-20261231-a10c/publication-manifest.json').read_text())
parts = sorted((r for r in m['files'] if r['kind'] == 'archive_part'), key=lambda r: r['offset'])
tmp = out.with_name(out.name + '.partial')
whole = hashlib.sha256()
count = 0
with tmp.open('xb') as target:
    for row in parts:
        if row['offset'] != count: raise ValueError('noncontiguous archive')
        data = (root / row['path']).read_bytes()
        if len(data) != row['bytes']: raise ValueError('part size mismatch')
        if hashlib.sha256(data).hexdigest() != row['sha256']: raise ValueError('part SHA256 mismatch')
        header = ('blob ' + str(len(data)) + '\0').encode('ascii')
        if hashlib.sha1(header + data).hexdigest() != row['sha']: raise ValueError('Git blob SHA1 mismatch')
        target.write(data); whole.update(data); count += len(data)
    target.flush(); os.fsync(target.fileno())
if count != m['archive']['bytes']: raise ValueError('archive size mismatch')
if whole.hexdigest() != m['archive']['sha256']: raise ValueError('archive SHA256 mismatch')
os.link(tmp, out)
tmp.unlink()
print('Verified original archive:', out, count, whole.hexdigest())
