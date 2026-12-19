import json, os, stat
from pathlib import Path
root=Path("/tmp/heptakernel-8180-f10-public-wrapper-l-02")
paths=["data-01/begin.json","data-01/wrapper-data-result.json","data-01/failure.json","admission-failure.json","wrapper-01.stdout","wrapper-01.stderr"]
rows=[]
for relative in paths:
    p=root/relative
    if not os.path.lexists(p):
        rows.append({"relative_path":relative,"absent":True})
        continue
    s=os.lstat(p)
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:
        raise ValueError("not single-link regular data: "+relative)
    rows.append({"relative_path":relative,"absent":False,"stat":{k:str(getattr(s,k)) for k in ["st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"]}})
print(json.dumps({"schema":"heptakernel.wrapper-revision03-output-preservation-inventory.v1","rows":rows,"data_directory_names":sorted(os.listdir(root/"data-01")),"subject_or_AST_calls":0},sort_keys=True))
