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
  sudo apt-get install -y --no-install-recommends podman uidmap dbus-user-session slirp4netns fuse-overlayfs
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

case "${1:-}" in
  host) host ;;
  *) printf 'Usage: provision.sh host\n' >&2; exit 2 ;;
esac
