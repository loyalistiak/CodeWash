#!/usr/bin/env bash
# Assemble a development distribution. Qualification is a separate measured gate.
set -euo pipefail
test "$#" -eq 1 || { echo 'Usage: packaging/release.sh NEW_DIRECTORY' >&2; exit 2; }
test "$(uname -sm)" = 'Linux x86_64' || { echo 'Linux x86_64 required' >&2; exit 2; }
cd "$(dirname "$0")/.."
cargo build --release --bins --locked --offline
cargo run --release --bin codewash-schema --locked --offline -- --check
python3 - "$1" <<'PY'
import gzip,hashlib,json,os,pathlib,shutil,subprocess,sys,tarfile
root=pathlib.Path.cwd();out=pathlib.Path(sys.argv[1]).absolute()
if out.exists():raise SystemExit('distribution destination already exists')
out.mkdir(mode=0o700,parents=True)
name='codewash-0.1.0-dev-x86_64-unknown-linux-gnu';stage=out/name;stage.mkdir(mode=0o700)
def copy(src,dst):
    if src.is_symlink() or not src.is_file():raise SystemExit('unsupported distribution member')
    dst.parent.mkdir(mode=0o700,parents=True,exist_ok=True);shutil.copyfile(src,dst)
    dst.chmod(0o755 if os.access(src,os.X_OK) else 0o644)
for binary in ['codewash','codewash-model-bridge','codewash-runner-probe','codewash-schema']:
    copy(root/'target/release'/binary,stage/'bin'/binary)
for item in ['README.md','Cargo.toml','Cargo.lock','rust-toolchain.toml']:
    copy(root/item,stage/item)
for directory in ['src','schemas','packaging','assets']:
    for path in sorted((root/directory).rglob('*')):
        if '__pycache__' in path.parts:continue
        if path.is_symlink():raise SystemExit('symlink in distribution input')
        if path.is_file():copy(path,stage/path.relative_to(root))
metadata=json.loads(subprocess.check_output(['cargo','metadata','--format-version=1','--locked','--offline','--filter-platform','x86_64-unknown-linux-gnu']))
notices=[]
for package in sorted(metadata['packages'],key=lambda p:(p['name'],p['version'])):
    if package['name']=='codewash':continue
    source=pathlib.Path(package['manifest_path']).parent
    notice_paths=set()
    for pattern in ['LICENSE*','LICENCE*','COPYING*','NOTICE*','license*','licence*','copying*','notice*']:
        notice_paths.update(p for p in source.glob(pattern) if p.is_file())
    if package.get('license_file'):notice_paths.add(source/package['license_file'])
    saved=[]
    for path in sorted(notice_paths):
        if path.is_symlink() or not path.is_file() or path.stat().st_size>1048576:raise SystemExit('unsupported dependency notice')
        destination=pathlib.Path('third-party')/(package['name']+'-'+package['version'])/path.name
        copy(path,stage/destination);saved.append(destination.as_posix())
    notices.append({'name':package['name'],'version':package['version'],'license_expression':package['license'],'repository':package['repository'],'notice_files':saved})
(stage/'third-party/dependencies.json').write_text(json.dumps(notices,sort_keys=True,separators=(',',':'))+'\n')
assets=stage/'model-assets'
subprocess.run([stage/'bin/codewash-schema','--model-assets',assets],check=True)
status={'schema_version':'0.1.0','distribution':'development','release_qualified':False,
        'required_release_evidence':['both-real-model-matrices','three-cold-configurations','independent-interactive-review-export']}
(stage/'release-status.json').write_text(json.dumps(status,sort_keys=True,separators=(',',':'))+'\n')
files=[]
for path in sorted(stage.rglob('*')):
    if path.is_file():files.append({'path':path.relative_to(stage).as_posix(),'sha256':hashlib.sha256(path.read_bytes()).hexdigest(),'bytes':path.stat().st_size})
(stage/'distribution-manifest.json').write_text(json.dumps({'schema_version':'0.1.0','files':files},sort_keys=True,separators=(',',':'))+'\n')
for entry in files:
    path=stage/entry['path']
    assert path.stat().st_size==entry['bytes'] and hashlib.sha256(path.read_bytes()).hexdigest()==entry['sha256']
for binary,args in [('codewash',['--help']),('codewash',['--version']),('codewash-model-bridge',['--version']),('codewash-runner-probe',['--version']),('codewash-schema',['--check',str(stage/'schemas/0.1.0')])]:
    result=subprocess.run([stage/'bin'/binary,*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
    if result.returncode:raise SystemExit('distribution smoke check failed: '+binary)
epoch=int(os.environ.get('SOURCE_DATE_EPOCH','0'))
archive=out/(name+'.tar.gz')
with archive.open('xb') as raw,gzip.GzipFile(filename='',fileobj=raw,mode='wb',mtime=epoch) as zipped,tarfile.open(fileobj=zipped,mode='w') as tar:
    for path in [stage,*sorted(stage.rglob('*'))]:
        info=tar.gettarinfo(str(path),arcname=name+('/'+path.relative_to(stage).as_posix() if path!=stage else ''))
        info.uid=info.gid=0;info.uname=info.gname='';info.mtime=epoch
        if path.is_file():
            with path.open('rb') as f:tar.addfile(info,f)
        else:tar.addfile(info)
with tarfile.open(archive) as tar:
    members=tar.getmembers();assert len(members)==len(list(stage.rglob('*')))+1
    for entry in files:
        f=tar.extractfile(name+'/'+entry['path']);assert f and hashlib.sha256(f.read()).hexdigest()==entry['sha256']
(out/'SHA256SUMS').write_text(hashlib.sha256(archive.read_bytes()).hexdigest()+'  '+archive.name+'\n')
print(archive)
PY
