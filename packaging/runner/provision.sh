#!/usr/bin/env bash
# Explicit CI setup. Downloads and host configuration belong here, before a wash.
set -euo pipefail
umask 077

host() {
  mkdir -p runner-evidence
  printf '%s\n' '{"scope":"host-prerequisites","status":"INCOMPLETE","workflow_qualified":false}' > runner-evidence/host.json
  test "$(uname -s)" = Linux
  test "$(uname -m)" = x86_64
  test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs

  sudo apt-get update
  sudo apt-get install -y --no-install-recommends podman uidmap dbus-user-session slirp4netns fuse-overlayfs libxxhash0
  if ! id cwrunner >/dev/null 2>&1; then
    sudo useradd --create-home --shell /bin/bash cwrunner
  fi
  local uid gid root dropin
  uid=$(id -u cwrunner)
  gid=$(id -g cwrunner)
  root="/var/tmp/codewash-${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-1}"
  test "$uid" -ne 0
  test -n "$(awk -F: '$1 == "cwrunner" && $3 >= 65536 {print $0}' /etc/subuid)"
  test -n "$(awk -F: '$1 == "cwrunner" && $3 >= 65536 {print $0}' /etc/subgid)"
  sudo install -d -m 0700 -o "$uid" -g "$gid" "$root" "$root/runtime-home"
  dropin="/etc/systemd/system/user@${uid}.service.d"
  sudo install -d -m 0755 "$dropin"
  printf '[Service]\nDelegate=cpu cpuset io memory pids\nTasksMax=2048\n' | sudo tee "$dropin/codewash.conf" >/dev/null
  sudo systemctl daemon-reload
  sudo loginctl enable-linger cwrunner
  sudo systemctl restart "user@${uid}.service"

  (
    cd /var/tmp
    sudo -u cwrunner env -i HOME="$root/runtime-home" PATH=/usr/bin:/bin \
      XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
      /usr/bin/podman --remote=false info --format=json
  ) > runner-evidence/podman-info.json
  CW_RUNNER_ROOT="$root" CW_RUNNER_UID="$uid" python3 - <<'PY'
import hashlib,json,os,pathlib,platform
info=json.loads(pathlib.Path('runner-evidence/podman-info.json').read_text())
host=info['host']
assert host['security']['rootless'] is True
assert host['cgroupVersion']=='v2'
binary=pathlib.Path('/usr/bin/podman').resolve()
result={'scope':'host-prerequisites','status':'PASS','workflow_qualified':False,
 'commit':os.environ.get('GITHUB_SHA'),'run_id':os.environ.get('GITHUB_RUN_ID'),
 'os':platform.system(),'arch':platform.machine(),'kernel':platform.release(),
 'cpus':host['cpus'],'memory_total':host['memTotal'],'rootless':True,
 'cgroup_version':host['cgroupVersion'],'cgroup_manager':host['cgroupManager'],
 'podman_version':info['version']['Version'],
 'podman_digest':'sha256:'+hashlib.sha256(binary.read_bytes()).hexdigest(),
 'qualification':'NOT_RUN','limitations':['Host prerequisites are not workload or workflow qualification.']}
pathlib.Path('runner-evidence/host.json').write_text(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n')
PY
  rm runner-evidence/podman-info.json
  if test -n "${GITHUB_ENV:-}"; then
    printf 'CW_RUNNER_ROOT=%s\nCW_RUNNER_UID=%s\n' "$root" "$uid" >> "$GITHUB_ENV"
  fi
}

as_runner() {
  (cd /var/tmp; sudo -u cwrunner env -i \
    HOME="$CW_RUNNER_ROOT/runtime-home" PATH=/usr/bin:/bin \
    XDG_RUNTIME_DIR="/run/user/$CW_RUNNER_UID" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$CW_RUNNER_UID/bus" "$@")
}

assets() {
  test -n "$CW_RUNNER_ROOT"
  local context sysroot base image fetched advisory source_rev
  context="$CW_RUNNER_ROOT/image-context"
  sysroot=$(rustc --print sysroot)
  sudo install -d -m 0700 "$context" \
    "$CW_RUNNER_ROOT/dependencies/cargo" "$CW_RUNNER_ROOT/dependencies/advisory-dbs" \
    "$CW_RUNNER_ROOT/config" "$CW_RUNNER_ROOT/evidence"
  sudo cp -a "$sysroot" "$context/toolchain"
  sudo cp packaging/runner/Containerfile "$context/Containerfile"
  sudo cp target/release/codewash-runner-probe "$context/codewash-probe"
  local archive
  archive=$(mktemp)
  curl --fail --location --retry 3 --max-time 120 \
    https://github.com/EmbarkStudios/cargo-deny/releases/download/0.20.2/cargo-deny-0.20.2-x86_64-unknown-linux-musl.tar.gz -o "$archive"
  printf '9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f  %s\n' "$archive" | sha256sum --check
  local unpack
  unpack=$(mktemp -d)
  tar -xzf "$archive" -C "$unpack"
  sudo install -m 0755 "$unpack/cargo-deny-0.20.2-x86_64-unknown-linux-musl/cargo-deny" "$context/cargo-deny"
  rm -rf "$unpack" "$archive"
  sudo install -m 0700 "$CW_HOST_TEST_EXECUTABLE" "$CW_RUNNER_ROOT/backend-tests"
  sudo cp /usr/share/containers/seccomp.json "$CW_RUNNER_ROOT/config/seccomp.json"
  sudo install -m 0400 /dev/null "$CW_RUNNER_ROOT/config/resolv.conf"
  sudo chown -R cwrunner:cwrunner "$context" "$CW_RUNNER_ROOT/backend-tests" \
    "$CW_RUNNER_ROOT/dependencies" "$CW_RUNNER_ROOT/config" "$CW_RUNNER_ROOT/evidence"
  as_runner /usr/bin/podman --remote=false pull docker.io/library/ubuntu:24.04
  base=$(as_runner /usr/bin/podman --remote=false image inspect docker.io/library/ubuntu:24.04 --format '{{index .RepoDigests 0}}')
  test -n "$base"
  as_runner /usr/bin/podman --remote=false build --pull=never --build-arg "BASE_IMAGE=$base" \
    --tag localhost/codewash-ci:setup "$context"
  image=$(as_runner /usr/bin/podman --remote=false image inspect localhost/codewash-ci:setup --format '{{.Id}}')
  as_runner /usr/bin/podman --remote=false run --rm --pull=never --network=none --read-only \
    --cap-drop=ALL --security-opt=no-new-privileges --user=1000:1000 \
    --entrypoint=/opt/cw/bin/codewash-probe "$image" --inventory > runner-evidence/inventory.json
  advisory=$(python3 - <<'PY'
import ctypes
url=b'https://github.com/rustsec/advisory-db'
lib=ctypes.CDLL('libxxhash.so.0')
lib.XXH64.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_ulonglong]
lib.XXH64.restype=ctypes.c_ulonglong
print('advisory-db-'+format(lib.XXH64(url,len(url),0xca80de71),'016x'))
PY
)
  as_runner /usr/bin/git clone --depth=1 https://github.com/RustSec/advisory-db \
    "$CW_RUNNER_ROOT/dependencies/advisory-dbs/$advisory"
  source_rev=$(as_runner /usr/bin/git -C "$CW_RUNNER_ROOT/dependencies/advisory-dbs/$advisory" rev-parse HEAD)
  fetched=$(date +%s%3N)
  # Retain origin and fetch time before removing setup-only Git metadata.
  sudo rm -rf "$CW_RUNNER_ROOT/dependencies/advisory-dbs/$advisory/.git"
  printf '%s\n' "$fetched" | sudo tee "$CW_RUNNER_ROOT/dependencies/advisory-dbs/$advisory/codewash-fetch-time" >/dev/null
  printf "[advisories]\ndb-path = '/cw/scratch/advisory-dbs'\n[licenses]\nallow = ['MIT', 'Apache-2.0']\n" \
    | sudo tee "$CW_RUNNER_ROOT/config/deny.toml" >/dev/null
  CW_IMAGE="$image" CW_BASE="$base" CW_FETCHED="$fetched" CW_ADVISORY_REV="$source_rev" sudo -E python3 - <<'PY'
import datetime,hashlib,json,os,pathlib
root=pathlib.Path(os.environ['CW_RUNNER_ROOT'])
digest=lambda b:'sha256:'+hashlib.sha256(b).hexdigest()
fixture=digest(pathlib.Path('src/platform/probe.rs').read_bytes())
inventory=json.loads(pathlib.Path('runner-evidence/inventory.json').read_text())
image=os.environ['CW_IMAGE']
if not image.startswith('sha256:'): image='sha256:'+image
bundle={'schema_version':'0.1.0','image_digest':image,
 'launcher_digest':digest(pathlib.Path('/usr/bin/podman').read_bytes()),
 'components':inventory,'fixture_revision':fixture,
 'advisory_fetched_at':datetime.datetime.fromtimestamp(int(os.environ['CW_FETCHED'])/1000,datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')}
(root/'bundle.json').write_text(json.dumps(bundle,sort_keys=True,separators=(',',':'))+'\n')
(root/'config/probe-fixture.json').write_text(json.dumps({'schema_version':'0.1.0','revision':fixture})+'\n')
pathlib.Path('runner-evidence/setup.json').write_text(json.dumps({'scope':'explicit-setup','workflow_qualified':False,
 'supervisor_build':'release','supervisor_digest':digest((root/'backend-tests').read_bytes()),
 'base_image':os.environ['CW_BASE'],'bundle':bundle,
 'advisory_origin':'https://github.com/RustSec/advisory-db','advisory_commit':os.environ['CW_ADVISORY_REV']},sort_keys=True,separators=(',',':'))+'\n')
PY
  # Preserve image-layer ownership and setuid fixture metadata in runtime-home.
  sudo chown -R cwrunner:cwrunner "$CW_RUNNER_ROOT/dependencies" "$CW_RUNNER_ROOT/config"
  sudo chown cwrunner:cwrunner "$CW_RUNNER_ROOT/bundle.json"
  for snapshot in dependencies config; do
    sudo find "$CW_RUNNER_ROOT/$snapshot" -type d -exec chmod 0500 {} +
    sudo find "$CW_RUNNER_ROOT/$snapshot" -type f -exec chmod 0400 {} +
  done
  sudo chmod 0400 "$CW_RUNNER_ROOT/bundle.json"
  local fixture
  fixture=$(as_runner /usr/bin/podman --remote=false run --rm --pull=never --network=none --read-only \
    --userns=keep-id:uid=1000,gid=1000 --user=1000:1000 --cap-drop=ALL \
    --security-opt=no-new-privileges --entrypoint=/usr/bin/stat "$image" \
    --format='%a %u' /opt/cw/bin/codewash-probe)
  test "$fixture" = '4755 0'
  CW_FIXTURE="$fixture" CW_IMAGE="$image" python3 - <<'PYMETA'
import json,os,pathlib
mode,uid=os.environ['CW_FIXTURE'].split()
pathlib.Path('runner-evidence/fixture-metadata.json').write_text(json.dumps({
 'scope':'fixture-setup','image_digest':os.environ['CW_IMAGE'],'mode':mode,'owner_uid':int(uid),
 'workflow_qualified':False},sort_keys=True,separators=(',',':'))+'\n')
PYMETA
}

qualify() {
  local status=0
  (cd /var/tmp; sudo -u cwrunner env -i \
    HOME="$CW_RUNNER_ROOT/runtime-home" \
    PATH=/usr/bin:/bin \
    XDG_RUNTIME_DIR="/run/user/$CW_RUNNER_UID" \
    DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$CW_RUNNER_UID/bus" \
    CW_RUNNER_ROOT="$CW_RUNNER_ROOT" CW_EVIDENCE_DIR="$CW_RUNNER_ROOT/evidence" \
    timeout --kill-after=15s 15m "$CW_RUNNER_ROOT/backend-tests" \
      app::setup::tests::ci_ --ignored --nocapture --test-threads=1) || status=$?
  sudo cp -a "$CW_RUNNER_ROOT/evidence/." runner-evidence/
  sudo chown -R "$(id -u):$(id -g)" runner-evidence
  python3 - <<'PY'
import json,pathlib
for p in sorted(pathlib.Path('runner-evidence').glob('*.json')):
 print(p.name+': '+json.dumps(json.loads(p.read_text()),sort_keys=True,separators=(',',':')))
PY
  return "$status"
}

case "${1:-}" in
  host) host ;;
  assets) assets ;;
  qualify) qualify ;;
  *) printf 'Usage: provision.sh {host|assets|qualify}\n' >&2; exit 2 ;;
esac
