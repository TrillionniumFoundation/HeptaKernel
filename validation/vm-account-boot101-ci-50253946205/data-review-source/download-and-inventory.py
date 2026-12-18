import hashlib, json, os, pathlib, stat, sys, urllib.request, zipfile
ROOT = pathlib.Path("/tmp/heptakernel-8180-boot101-custody-50253946205")
MAX_FILE = 64 * 1024 * 1024
MAX_ALL = 128 * 1024 * 1024
EXPECTED_SIZE = 4940691
EXPECTED_SHA = "4e9de798b20387adad5507a60450c837479f5360b0c5b6aa5739930b4d28bb4f"
def need(ok, why):
    if not ok:
        raise ValueError(why)
def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
def safe(name):
    path = pathlib.PurePosixPath(name)
    need(name and not name.startswith("/") and "\\" not in name and "\0" not in name and
         all(x not in ("", ".", "..") for x in name.rstrip("/").split("/")) and
         path.as_posix() == name.rstrip("/"), "safe ZIP name")
    return name
def save(path, raw, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "xb") as f:
        f.write(raw)
    os.chmod(path, mode)
    need(path.read_bytes() == raw, "whole saved byte readback")
req = json.loads(sys.stdin.read())
os.umask(0o077)
need(not ROOT.exists() and not ROOT.is_symlink(), "fresh custody root")
ROOT.mkdir(mode=0o700)
save(ROOT / "download-and-inventory.py", req["source"].encode("utf-8"))
save(ROOT / "official-artifact.json", (json.dumps(req["artifact"], indent=2) + "\n").encode())
save(ROOT / "official-jobs.json", (json.dumps(req["jobs"], indent=2) + "\n").encode())
part = ROOT / "original-artifact.partial"
with urllib.request.urlopen(req["download_url"], timeout=60) as response, open(part, "xb") as out:
    count = 0
    while True:
        data = response.read(65536)
        if not data:
            break
        count += len(data)
        need(count <= EXPECTED_SIZE, "official ZIP size cap")
        out.write(data)
raw_zip = part.read_bytes()
need(len(raw_zip) == EXPECTED_SIZE and hashlib.sha256(raw_zip).hexdigest() == EXPECTED_SHA,
     "complete official ZIP size and digest")
zip_path = ROOT / "original-artifact.zip"
part.rename(zip_path)
inventory, seen, total, notable = {}, set(), 0, {}
with zipfile.ZipFile(zip_path) as archive:
    infos = archive.infolist()
    need(0 < len(infos) <= 512, "bounded ZIP inventory")
    for item in infos:
        safe(item.filename)
        need(item.filename not in seen, "duplicate ZIP path")
        seen.add(item.filename)
        mode = item.external_attr >> 16
        kind = stat.S_IFMT(mode)
        need(kind in (0, stat.S_IFREG, stat.S_IFDIR), "no ZIP special files or links")
        need(not item.flag_bits & 1, "no encrypted ZIP")
        if item.is_dir():
            continue
        need(item.file_size <= MAX_FILE and item.file_size >= 0, "per ZIP member")
        total += item.file_size
        need(total <= MAX_ALL, "all ZIP original bytes bounded")
        raw = archive.read(item)
        need(len(raw) == item.file_size, "whole member CRC/extent")
        inventory[item.filename] = {**identity(raw), "ZIP_mode": stat.S_IMODE(mode),
                                    "CRC32": item.CRC, "compressed_bytes": item.compress_size}
        path = ROOT / "original-files" / item.filename
        save(path, raw)
        if item.filename.endswith("/failure.json") or item.filename.endswith("/run/report.json"):
            notable[item.filename] = json.loads(raw)
receipt = {"schema": "heptakernel.boot101-official-artifact-initial-custody.v1",
           "status": "ALL_ORIGINAL_ZIP_MEMBERS_READ_AND_PRESERVED",
           "run_id": 50253946205, "artifact_id": 17209775675,
           "artifact_name": req["artifact"]["name"],
           "official_digest": "sha256:" + EXPECTED_SHA,
           "ZIP": identity(raw_zip), "ZIP_paths": len(seen), "regular_members": len(inventory),
           "expanded_original_member_bytes": total, "members": inventory,
           "all_member_CRC_and_whole_bytes_checked": True,
           "stored_copy_modes": "0600 data custody; historical modes retained in ZIP and original receipts",
           "new_subjects": 0, "original_job_conclusion": req["jobs"]["jobs"][0]["conclusion"]}
receipt_raw = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
save(ROOT / "initial-custody.json", receipt_raw)
print(json.dumps({"root": str(ROOT), "ZIP": identity(raw_zip), "regular_members": len(inventory),
                  "original_bytes": total, "receipt": identity(receipt_raw),
                  "notable": notable}, indent=2, sort_keys=True))
