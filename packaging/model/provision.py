#!/usr/bin/env python3
"""Build a pinned managed-model bundle from explicitly supplied local assets.

Only setup may build/pull images. No source workspace or application state is
mounted in the serving namespace. This tool does not qualify the resulting model.
"""
from __future__ import annotations
import argparse, hashlib, json, os, pathlib, re, shutil, subprocess, tarfile, time

PODMAN='/usr/bin/podman'
RUNTIME_ENV=None
PROFILES={'cw-qwen-coder-small-v1':('1.5b-instruct-q4_K_M',4294967296),
          'cw-qwen-coder-standard-v1':('7b-instruct-q4_K_M',8589934592)}
def digest(path):
    with pathlib.Path(path).open('rb') as f:return 'sha256:'+hashlib.file_digest(f,'sha256').hexdigest()
def raw_digest(data):return 'sha256:'+hashlib.sha256(data).hexdigest()
def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def run(args,**kwargs):
    return subprocess.run([PODMAN,'--remote=false',*args],check=True,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=kwargs.pop('timeout',120),env=RUNTIME_ENV,**kwargs).stdout

def checked_file(path,limit):
    p=pathlib.Path(path);m=p.lstat()
    if not p.is_file() or p.is_symlink() or m.st_nlink!=1 or m.st_size>limit:raise ValueError('unsupported setup input')
    return p

def write(path,data,mode=0o400):
    with path.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
    path.chmod(mode)

def clone_blob(source,destination,expected):
    source=checked_file(source,12*1024**3)
    if digest(source)!=expected:raise ValueError('model blob digest mismatch')
    with source.open('rb') as src,destination.open('xb') as dst:
        shutil.copyfileobj(src,dst,1024*1024);dst.flush();os.fsync(dst.fileno())
    destination.chmod(0o400)
    if digest(destination)!=expected:raise ValueError('copied model blob differs')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--profile',choices=PROFILES,required=True);p.add_argument('--profile-version',default='0.1.0')
    p.add_argument('--model-store',type=pathlib.Path,required=True);p.add_argument('--tokenizer',type=pathlib.Path,required=True)
    p.add_argument('--assets',type=pathlib.Path,required=True);p.add_argument('--seccomp',type=pathlib.Path,required=True)
    p.add_argument('--output',type=pathlib.Path,required=True)
    group=p.add_mutually_exclusive_group(required=True);group.add_argument('--image');group.add_argument('--ollama-archive',type=pathlib.Path)
    p.add_argument('--archive-sha256');p.add_argument('--bridge',type=pathlib.Path);p.add_argument('--probe',type=pathlib.Path)
    p.add_argument('--allow-network-build',action='store_true')
    a=p.parse_args()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',a.profile_version):p.error('invalid profile version')
    if os.geteuid()==0:p.error('run setup as the selected rootless Podman user')
    output=a.output.absolute();output.mkdir(mode=0o700);output=output.resolve(strict=True)
    runtime_home=output/'runtime-home';runtime_home.mkdir(mode=0o700)
    image_transfer=None
    if a.image:
        image_transfer=output/'image-transfer.tar'
        run(['save','--format=oci-archive','--output',str(image_transfer),a.image],timeout=600)
        image_transfer.chmod(0o600)
    global RUNTIME_ENV
    runtime_dir=os.environ.get('XDG_RUNTIME_DIR')
    if not runtime_dir or not pathlib.Path(runtime_dir).is_dir():p.error('private XDG_RUNTIME_DIR is required')
    RUNTIME_ENV={'PATH':'/usr/bin:/bin','HOME':str(runtime_home),'XDG_RUNTIME_DIR':runtime_dir,'LANG':'C.UTF-8','LC_ALL':'C.UTF-8'}
    info=json.loads(run(['info','--format=json']))
    if not info['host']['security']['rootless'] or info['host']['cgroupVersion']!='v2':p.error('rootless cgroup v2 runtime required')
    if image_transfer:
        run(['load','--input',str(image_transfer)],timeout=600);image_transfer.unlink()
    config=output/'config';config.mkdir(mode=0o700)
    for name in ['request-template.json','response-schema.json','chat-template.txt','environment.json','probe-fixture.json','build.json']:
        write(config/name,checked_file(a.assets/name,33554432).read_bytes())
    write(config/'tokenizer.json',checked_file(a.tokenizer,33554432).read_bytes())
    write(config/'seccomp.json',checked_file(a.seccomp,1048576).read_bytes());write(config/'resolv.conf',b'')
    image=a.image
    if a.ollama_archive:
        if not a.allow_network_build:p.error('building the pinned base image requires explicit --allow-network-build setup authorization')
        if not a.archive_sha256 or not re.fullmatch(r'[0-9a-f]{64}',a.archive_sha256):p.error('supply the independently selected archive SHA-256')
        archive=checked_file(a.ollama_archive,4*1024**3)
        if digest(archive)!='sha256:'+a.archive_sha256:raise ValueError('Ollama archive digest mismatch')
        context=output/'image-context';context.mkdir(mode=0o700);payload=context/'payload';payload.mkdir(mode=0o700)
        total=0
        with tarfile.open(archive) as tar:
            for member in tar:
                name=pathlib.PurePosixPath(member.name.removeprefix('./'))
                if name.is_absolute() or '..' in name.parts:raise ValueError('unsafe archive member')
                allowed=str(name)=='bin/ollama' or (name.parts[:2]==('lib','ollama') and len(name.parts)==3 and (name.name.startswith('libggml') or name.name.startswith('libgomp') or name.name.startswith('libollama')))
                if not allowed:continue
                if member.isdir():continue
                if not member.isfile():raise ValueError('setup archive contains unsupported links/special files')
                total+=member.size
                if total>4*1024**3:raise ValueError('expanded archive exceeds setup bound')
                target=payload/pathlib.Path(*name.parts);target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                with tar.extractfile(member) as src,target.open('xb') as dst:shutil.copyfileobj(src,dst,1024*1024)
                target.chmod(0o755 if str(name)=='bin/ollama' else 0o644)
        if not a.bridge or not a.probe:p.error('--bridge and --probe are required for image construction')
        write(context/'codewash-model-bridge',checked_file(a.bridge,134217728).read_bytes(),0o755)
        write(context/'codewash-probe',checked_file(a.probe,134217728).read_bytes(),0o755)
        write(context/'probe-fixture.json',(config/'probe-fixture.json').read_bytes())
        shutil.copyfile(pathlib.Path(__file__).with_name('Containerfile'),context/'Containerfile')
        run(['build','--pull=always','--iidfile',str(output/'image.id'),str(context)],timeout=1200)
        image=(output/'image.id').read_text().strip()
    if not re.fullmatch(r'sha256:[0-9a-f]{64}',image or ''):raise ValueError('immutable local image digest required')
    run(['image','exists',image])
    tag,memory=PROFILES[a.profile]
    store=output/'models';(store/'blobs').mkdir(mode=0o700,parents=True)
    manifest_path=pathlib.Path('manifests/registry.ollama.ai/library/qwen2.5-coder')/tag
    original=checked_file(a.model_store/manifest_path,1048576).read_bytes();manifest=json.loads(original)
    if manifest.get('schemaVersion')!=2 or not isinstance(manifest.get('layers'),list) or len(manifest['layers'])>32:raise ValueError('unsupported Ollama manifest')
    descriptors=[manifest['config'],*manifest['layers']]
    model_paths=[]
    for d in descriptors:
        value=d['digest']
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',value):raise ValueError('invalid model descriptor digest')
        name=value.replace(':','-');target=store/'blobs'/name
        if not target.exists():clone_blob(a.model_store/'blobs'/name,target,value)
        if d['mediaType']=='application/vnd.ollama.image.model':model_paths.append(pathlib.Path('blobs')/name)
    if len(model_paths)!=1:raise ValueError('one complete GGUF model layer required')
    original_path=store/'blobs'/raw_digest(original).replace(':','-')
    if not original_path.exists():write(original_path,original)
    # Keep all original manifest/blob bytes, including license layers. A derived
    # manifest replaces only the serving template, system and generation options.
    layers=[d for d in manifest['layers'] if d['mediaType'] not in ('application/vnd.ollama.image.template','application/vnd.ollama.image.system','application/vnd.ollama.image.params')]
    for media,data in [('template',(config/'chat-template.txt').read_bytes()),('params',encoded({'stop':['<|im_start|>','<|im_end|>']}))]:
        value=raw_digest(data);target=store/'blobs'/value.replace(':','-')
        if not target.exists():write(target,data)
        layers.append({'mediaType':'application/vnd.ollama.image.'+media,'digest':value,'size':len(data)})
    manifest['layers']=layers;derived=encoded(manifest);target=store/manifest_path;target.parent.mkdir(mode=0o700,parents=True);write(target,derived)
    for directory,dirs,files in os.walk(store,topdown=False):pathlib.Path(directory).chmod(0o500)
    assets={'schema_version':'0.1.0','files':[{'path':str(f.relative_to(store)),'digest':digest(f),'size_bytes':str(f.stat().st_size)} for f in sorted(store.rglob('*')) if f.is_file()]}
    write(config/'weights.json',encoded(assets))
    identifier='codewash-model-setup-'+os.urandom(16).hex()
    base=['--network=none','--read-only','--read-only-tmpfs=false','--cap-drop=ALL','--security-opt=no-new-privileges','--security-opt=seccomp='+str(config/'seccomp.json'),'--userns=keep-id:uid=1000,gid=1000','--user=1000:1000','--pid=private','--ipc=private','--uts=private','--cgroupns=private','--no-hosts','--no-healthcheck','--image-volume=ignore','--log-driver=none','--restart=no','--timeout=120','--workdir=/cw/scratch','--memory='+str(memory),'--memory-swap='+str(memory),'--pids-limit=128','--cpu-quota=400000','--cpu-period=100000','--mount=type=tmpfs,destination=/cw/scratch,rw,exec,nosuid,nodev,tmpfs-size=536870912,tmpfs-mode=0700,U=true','--volume='+str(store)+':/cw/models:ro,nosuid,nodev','--volume='+str(config/'resolv.conf')+':/etc/resolv.conf:ro,nosuid,nodev','--entrypoint=/usr/bin/env']
    container=run(['create','--name='+identifier,*base,image,'-i','PATH=/usr/local/bin:/usr/bin:/bin','HOME=/cw/scratch','TMPDIR=/cw/scratch','OLLAMA_MODELS=/cw/models','OLLAMA_HOST=127.0.0.1:11434','OLLAMA_NO_CLOUD=1','OLLAMA_NUM_PARALLEL=1','OLLAMA_MAX_LOADED_MODELS=1','OLLAMA_MAX_QUEUE=1','/usr/local/bin/ollama','serve']).decode().strip()
    try:
        run(['start',container]);components=[]
        # Observe the daemon version only after bounded setup readiness probes.
        ready=False
        for _ in range(50):
            try:
                probe=run(['exec',container,'/usr/local/bin/ollama','--version']).decode()
                if 'could not connect' not in probe.lower():ready=True;break
            except subprocess.CalledProcessError:pass
            time.sleep(0.1)
        if not ready:raise ValueError('Ollama did not become ready during explicit setup')
        for name,path in [('ollama','/usr/local/bin/ollama'),('codewash-model-bridge','/opt/cw/bin/codewash-model-bridge'),('codewash-probe','/opt/cw/bin/codewash-probe')]:
            digest_text=run(['exec',container,'/usr/bin/sha256sum',path]).decode().split()[0]
            text=run(['exec',container,path,'--version']).decode().splitlines()[0]
            version=text.split()[-1]
            if not version or not re.fullmatch(r'[0-9a-f]{64}',digest_text):raise ValueError('component observation failed')
            components.append({'name':name,'version':version,'binary_digest':'sha256:'+digest_text,'identity_status':'OBSERVED'})
    finally:
        try:run(['stop','--time=2',container])
        finally:run(['rm','--force',container])
    host=[{'name':'podman','version':info['version']['Version'],'binary_digest':digest(PODMAN),'identity_status':'OBSERVED'}]
    for key,name in [('conmon','conmon'),('ociRuntime',info['host']['ociRuntime']['name'])]:
        value=info['host'][key];host.append({'name':name,'version':value['version'].splitlines()[0],'binary_digest':digest(value['path']),'identity_status':'OBSERVED'})
    prefix=a.profile+'@'+a.profile_version
    pins={name:{'name':prefix+'.'+name,'digest':digest(config/filename)} for name,filename in [('seccomp','seccomp.json'),('environment','environment.json'),('weight_manifest','weights.json'),('template','chat-template.txt'),('tokenizer','tokenizer.json'),('request_template','request-template.json'),('response_schema','response-schema.json')]}
    definition={'adapter_id':'ollama-chat-v1','runtime':{'image_digest':image,'components':sorted(host+components,key=lambda c:c['name'])},**pins,'model_name':'qwen2.5-coder:'+tag,'model_manifest_digest':raw_digest(derived),'transport':'CONTAINER_STDIO_HTTP_V1','context':{'window_tokens':'8192','input_tokens':'6144','output_tokens':'2048','max_files':'4','max_file_bytes':'8192'},'generation':{'temperature':'0','seed':'42','stream':False,'keep_alive':'0'},'connect_timeout_ms':'2000','response_timeout_ms':'600000','limits':{'memory_bytes':str(memory),'swap_bytes':'0','cpu_quota_us':'400000','cpu_period_us':'100000','max_processes':'128','scratch_bytes':'536870912','stop_grace_ms':'2000'}}
    profile={'schema_version':'0.1.0','profile_id':a.profile,'profile_version':a.profile_version,'kind':'MODEL','definition':definition}
    write(output/'profile.json',encoded(profile));pin={'profile_id':a.profile,'profile_version':a.profile_version,'digest':digest(output/'profile.json')}
    filenames={'seccomp':'seccomp.json','environment':'environment.json','weight_manifest':'weights.json','template':'chat-template.txt','tokenizer':'tokenizer.json','request_template':'request-template.json','response_schema':'response-schema.json'}
    bundle={'schema_version':'0.1.0','profile':pin,'profile_path':'profile.json','documents':[{'pin':pins[k],'path':'config/'+v} for k,v in filenames.items()],'model_store':'models','gguf':str(model_paths[0]),'seccomp':'config/seccomp.json','resolver':'config/resolv.conf','runtime_home':'runtime-home'}
    write(output/'model.json',encoded(bundle));print(json.dumps({'profile':pin,'status':'PROVISIONED','qualified':False}))
if __name__=='__main__':main()
