#!/usr/bin/env bash
# Release gate for a Linux x86_64 runner with runsc, systemd and cgroup v2.
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CGO_ENABLED=0 go build -trimpath -o "$work/studio-net" ./cmd/studio-net
CGO_ENABLED=0 go test -c -o "$work/sandbox.test" ./internal/drivers/sandbox
cd "$work"
if [[ ${1:-} == --install-runsc ]]; then
  # Only install the pinned distro package on disposable hosted runners.
  [[ ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || { echo "Expected a GitHub-hosted runner"; exit 1; }
  curl -fsSL --retry 3 -o runsc.deb https://storage.googleapis.com/gvisor/releases/pool/20261214.0/binary-amd64/runsc.deb
  echo '01896c90455e340bd68932219dcee57b25203576d76acb20ff5388247f254e0d  runsc.deb' | sha256sum -c -
  sudo -n dpkg -i runsc.deb
  # Ubuntu 24.04 restricts user namespaces by default. Permit the installed
  # rootless launcher only, without changing the runner-wide sysctl.
  if [[ -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]] &&
     [[ $(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns) == 1 && ! -e /etc/apparmor.d/runsc ]]; then
    sudo -n apparmor_parser -a <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>
profile sandclave-ci-runsc /usr/bin/runsc flags=(unconfined) {
  userns,
}
PROFILE
  fi
fi
runsc=$(command -v runsc)
curl -fsSL --retry 3 -o alpine.tar.gz https://dl-cdn.alpinelinux.org/alpine/v3.23/releases/x86_64/alpine-minirootfs-3.23.8-x86_64.tar.gz
echo '56e2810205c17a5dff78cdd7b2c2af4ccdef16f18d765d5bb0f527438b136676  alpine.tar.gz' | sha256sum -c -
mkdir rootfs
tar -xzf alpine.tar.gz -C rootfs

# Give the unprivileged test process a private cgroup subtree. Hosted runners
# can lack a user bus, so ask the system manager to launch as the runner UID.
manager=(systemd-run --user)
if ! systemctl --user show-environment >/dev/null 2>&1; then
  manager=(sudo -n systemd-run --uid="$(id -u)")
fi
"${manager[@]}" --quiet --wait --collect --pipe --expand-environment=no --working-directory="$work" \
  -p Delegate=yes -p DelegateSubgroup=tests \
  --setenv="SANDCLAVE_RUNSC=$runsc" \
  --setenv="SANDCLAVE_TEST_GUEST_LINK=$work/studio-net" \
  --setenv="SANDCLAVE_SANDBOX_ROOTFS=$work/rootfs" \
  /bin/bash -eu -c '
    group=$(cut -d: -f3 /proc/self/cgroup)
    [[ "$group" == */tests ]]
    echo "+cpu +memory +pids" > "/sys/fs/cgroup$group/../cgroup.subtree_control"
    exec ./sandbox.test -test.v -test.timeout=3m -test.run "^TestRun"
  ' | tee tests.log

# go test normally allows optional integration tests to skip.
for test in TestRunStudioGuestNetwork TestRunLimitsProcesses TestRunEnforcesTheMemoryLimitWhereItCan TestRunExit137IsNotProofOfOOM; do
  grep -q "^--- PASS: $test " tests.log || { echo "Missing required pass for $test" >&2; exit 1; }
done
