#!/usr/bin/env bash
# =============================================================================
#  cks-lab-setup.sh  -  one-shot CKS tooling for KodeKloud playgrounds
#                       (works on any Ubuntu/Debian kubeadm node)
#
#  Core   : falco (systemd service), trivy, kube-bench (CIS), apparmor-utils,
#           kubesec, bom (SBOM)
#  Extras : gVisor/runsc + containerd "runsc" handler, istioctl, cilium CLI
#
#  Usage  : bash cks-lab-setup.sh [--all] [--nodes] [--only a,b,c] [-h]
#     (none)       core tools on this node
#     --all        core + extras
#     --nodes      ALSO install node-side tools (falco, kube-bench, apparmor,
#                  gvisor if selected) on every other node via SSH, in parallel
#     --only LIST  pick components: falco,trivy,kube-bench,kubesec,bom,
#                  gvisor,istioctl,cilium
#
#  Typical    : bash cks-lab-setup.sh --all --nodes      (run on controlplane)
#  Safe to re-run: anything already installed is skipped.
# =============================================================================
set -uo pipefail

SELF="$(readlink -f "$0" 2>/dev/null || echo "$0")"
ORIG_ARGS=("$@")
LOG=/var/log/cks-setup.log
export DEBIAN_FRONTEND=noninteractive
APT="apt-get -y -q -o DPkg::Lock::Timeout=180 -o Dpkg::Options::=--force-confold"
SSH_OPTS="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=8 -o LogLevel=ERROR"

# Used only if the GitHub "latest release" lookup fails
KUBE_BENCH_FALLBACK="0.14.0"
TRIVY_FALLBACK="0.71.0"          # never 0.69.4 (compromised release, March 2026)
ISTIO_FALLBACK="1.30.0"

CORE="falco trivy kube-bench kubesec bom"
EXTRAS="gvisor istioctl cilium"
NODE_SIDE="falco kube-bench gvisor"
ALL_KNOWN="$CORE $EXTRAS"

SELECTED="$CORE"; FAN_OUT=0; WORKER_MODE=0

c_g=$'\e[32m'; c_r=$'\e[31m'; c_y=$'\e[33m'; c_b=$'\e[1m'; c_0=$'\e[0m'
log()  { echo "${c_b}==>${c_0} $*"; }
warn() { echo "${c_y}WARN:${c_0} $*"; }
has()  { [[ " $SELECTED " == *" $1 "* ]]; }

# ---------------------------------------------------------------- arguments --
while [ $# -gt 0 ]; do
  case "$1" in
    --all)    SELECTED="$CORE $EXTRAS" ;;
    --only)   SELECTED="${2:-}"; SELECTED="${SELECTED//,/ }"; shift ;;
    --nodes)  FAN_OUT=1 ;;
    --worker) WORKER_MODE=1 ;;                     # internal (used by --nodes)
    -h|--help) sed -n '2,22p' "$SELF"; exit 0 ;;
    *) echo "Unknown option: $1 (try -h)"; exit 1 ;;
  esac
  shift
done
for c in $SELECTED; do
  [[ " $ALL_KNOWN " == *" $c "* ]] || { echo "Unknown component: $c"; exit 1; }
done
REQUESTED="$SELECTED"   # what workers get via --nodes, even if skipped locally

# ------------------------------------------------------------------- root ----
if [ "$EUID" -ne 0 ]; then
  if [ -f "$SELF" ]; then exec sudo bash "$SELF" "${ORIG_ARGS[@]}"; fi
  echo "Please run as root (e.g. curl -sLo cks.sh URL && sudo bash cks.sh)"; exit 1
fi
exec > >(tee -a "$LOG") 2>&1

if ! command -v apt-get >/dev/null; then
  . /etc/os-release 2>/dev/null
  echo "Unsupported OS on $(hostname): ${PRETTY_NAME:-unknown} (this script needs Ubuntu/Debian with apt)."
  echo "Node-level CKS tools (Falco service, gVisor, kube-bench) need an Ubuntu kubeadm node with systemd."
  exit 2
fi

# Is this host an actual kubeadm node (systemd + kubelet)? student-node style jump boxes are not.
IS_NODE=0
if [ -d /run/systemd/system ] && { [ -f /var/lib/kubelet/config.yaml ] || [ -f /etc/kubernetes/kubelet.conf ]; }; then
  IS_NODE=1
fi

case "$(uname -m)" in
  x86_64)        ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "Unsupported arch $(uname -m)"; exit 1 ;;
esac

# On worker nodes keep only what makes sense there
if [ "$WORKER_MODE" -eq 1 ]; then
  keep=""; for c in $SELECTED; do [[ " $NODE_SIDE " == *" $c "* ]] && keep="$keep $c"; done
  SELECTED="$keep"
fi

# Falco (systemd service) and gVisor (containerd handler) only make sense on a real node
if [ "$IS_NODE" -eq 0 ]; then
  SKIPPED_NODE_TOOLS=""
  for c in falco gvisor; do has "$c" && SKIPPED_NODE_TOOLS="$SKIPPED_NODE_TOOLS $c"; done
  if [ -n "$SKIPPED_NODE_TOOLS" ]; then
    echo "${c_y}NOTE:${c_0} $(hostname) is not a kubeadm node (no systemd+kubelet) - skipping:$SKIPPED_NODE_TOOLS"
    echo "      Use --nodes from here, or run the script on the controlplane/worker nodes."
    keep=""; for c in $SELECTED; do [[ " falco gvisor " == *" $c "* ]] || keep="$keep $c"; done
    SELECTED="$keep"
  fi
fi

declare -A RESULT; ORDER=()
run_step() {                       # run_step <name> <function>
  local name=$1 fn=$2 rc
  log "$name"
  ( set -e; "$fn" ); rc=$?
  ORDER+=("$name")
  if [ $rc -eq 0 ]; then RESULT[$name]="${c_g}OK${c_0}"
  else RESULT[$name]="${c_r}FAILED${c_0}"; warn "$name failed - details in $LOG"; fi
}

# "latest" tag via the release redirect (avoids GitHub API rate limits)
gh_latest() {
  local t
  t="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$1/releases/latest" 2>/dev/null | sed -n 's#.*/releases/tag/##p')"
  [ -n "$t" ] || t="$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$1/releases/latest" 2>/dev/null | sed -n 's#.*/releases/tag/##p')"
  echo "$t"
}

KC="kubectl"
kubectl get nodes >/dev/null 2>&1 || KC="kubectl --kubeconfig /etc/kubernetes/admin.conf"

# ------------------------------------------------------ fan-out to workers ---
WORKER_JOBS=()
fan_out() {
  [ -f "$SELF" ] || { warn "--nodes needs the script saved as a file (not curl | bash)"; return; }
  $KC get nodes >/dev/null 2>&1 || { warn "kubectl not working here; skipping --nodes"; return; }
  local list="" c
  for c in $REQUESTED; do [[ " $NODE_SIDE " == *" $c "* ]] && list="$list,$c"; done
  list="${list#,}"
  [ -n "$list" ] || { warn "no node-side components selected; skipping --nodes"; return; }

  local me myips line name ip target
  me="$(hostname -s)"; myips=" $(hostname -I 2>/dev/null) "
  mapfile -t lines < <($KC get nodes -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.addresses[?(@.type=="InternalIP")].address}{"\n"}{end}')
  for line in "${lines[@]}"; do
    read -r name ip <<<"$line"
    [ -z "$name" ] && continue
    [ "$name" = "$me" ] && continue
    [[ -n "$ip" && "$myips" == *" $ip "* ]] && continue
    target="$name"
    # shellcheck disable=SC2086
    ssh $SSH_OPTS "$target" true 2>/dev/null || target="$ip"
    log "Starting background install on $name ($target): $list"
    (
      # shellcheck disable=SC2086
      scp $SSH_OPTS "$SELF" "$target:/tmp/cks-lab-setup.sh" &&
      ssh $SSH_OPTS "$target" "bash /tmp/cks-lab-setup.sh --worker --only $list"
    ) > "/var/log/cks-setup-$name.log" 2>&1 &
    WORKER_JOBS+=("$!:$name")
  done
}

# ------------------------------------------------------------ apt repos ------
prereqs() {
  if ! command -v curl >/dev/null || ! command -v gpg >/dev/null; then
    $APT update && $APT install curl ca-certificates gnupg
  fi
}
add_repos() {
  if has falco && ! command -v falco >/dev/null; then
    curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --dearmor --yes -o /usr/share/keyrings/falco-archive-keyring.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" > /etc/apt/sources.list.d/falcosecurity.list \
    || { warn "falco repo setup failed"; rm -f /etc/apt/sources.list.d/falcosecurity.list; }
  fi
  if has trivy && ! command -v trivy >/dev/null; then
    curl -fsSL https://aquasecurity.github.io/trivy-repo/deb/public.key | gpg --dearmor --yes -o /usr/share/keyrings/trivy.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb generic main" > /etc/apt/sources.list.d/trivy.list \
    || { warn "trivy repo setup failed (will use .deb fallback)"; rm -f /etc/apt/sources.list.d/trivy.list; }
  fi
  if has gvisor && ! command -v runsc >/dev/null; then
    curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /usr/share/keyrings/gvisor-archive-keyring.gpg \
    && echo "deb [arch=$ARCH signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" > /etc/apt/sources.list.d/gvisor.list \
    || { warn "gvisor repo setup failed"; rm -f /etc/apt/sources.list.d/gvisor.list; }
  fi
  $APT update || warn "apt update reported errors; continuing"
}

step_base() { $APT install jq tar apparmor apparmor-utils; }

# --------------------------------------------------------------- falco -------
FALCO_SVC=""
step_falco() {
  local driver=modern_ebpf svc
  [ -e /sys/kernel/btf/vmlinux ] || driver=kmod
  if command -v falco >/dev/null; then
    echo "falco already installed"
  else
    if [ "$driver" = kmod ]; then
      echo "No kernel BTF -> using kmod driver (needs headers)"
      $APT install dkms make "linux-headers-$(uname -r)"
    fi
    # FALCOCTL_ENABLED empty = no automatic rule updates overwriting your edits
    FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=$driver FALCOCTL_ENABLED="" $APT install falco
  fi
  [ -f /etc/falco/falco_rules.local.yaml ] || touch /etc/falco/falco_rules.local.yaml

  for svc in falco-modern-bpf.service falco-kmod.service falco-bpf.service; do
    if systemctl is-enabled --quiet "$svc" 2>/dev/null || systemctl is-active --quiet "$svc"; then FALCO_SVC=$svc; break; fi
  done
  if [ -z "$FALCO_SVC" ]; then
    [ "$driver" = kmod ] && FALCO_SVC=falco-kmod.service || FALCO_SVC=falco-modern-bpf.service
  fi
  systemctl enable --now "$FALCO_SVC"
  sleep 3
  if ! systemctl is-active --quiet "$FALCO_SVC"; then
    journalctl -u "$FALCO_SVC" -n 25 --no-pager; return 1
  fi
  echo "$FALCO_SVC" > /run/cks-falco-svc
}

# --------------------------------------------------------------- trivy -------
step_trivy() {
  if ! command -v trivy >/dev/null; then
    if ! $APT install trivy; then
      local v=$TRIVY_FALLBACK a=64bit
      [ "$ARCH" = arm64 ] && a=ARM64
      curl -fsSLo /tmp/trivy.deb "https://github.com/aquasecurity/trivy/releases/download/v${v}/trivy_${v}_Linux-${a}.deb"
      $APT install /tmp/trivy.deb
    fi
  fi
  local ver; ver="$(trivy --version 2>/dev/null | awk '/^Version/{print $2; exit}')"
  if [ "$ver" = "0.69.4" ]; then
    warn "trivy 0.69.4 is the compromised release - removing"; $APT remove trivy; return 1
  fi
  # Warm the vulnerability DB in the background so the first scan is instant
  nohup trivy image --download-db-only --quiet > /var/log/trivy-db.log 2>&1 &
  echo "trivy DB download started in background (log: /var/log/trivy-db.log)"
}

# ----------------------------------------------------------- kube-bench ------
step_kube_bench() {
  if command -v kube-bench >/dev/null; then echo "kube-bench already installed"; return 0; fi
  local v; v="$(gh_latest aquasecurity/kube-bench)"; v="${v#v}"; [ -n "$v" ] || v=$KUBE_BENCH_FALLBACK
  curl -fsSLo /tmp/kube-bench.deb \
    "https://github.com/aquasecurity/kube-bench/releases/download/v${v}/kube-bench_${v}_linux_${ARCH}.deb"
  $APT install /tmp/kube-bench.deb
}

# -------------------------------------------------------------- kubesec ------
step_kubesec() {
  if command -v kubesec >/dev/null; then echo "kubesec already installed"; return 0; fi
  curl -fsSL "https://github.com/controlplaneio/kubesec/releases/latest/download/kubesec_linux_${ARCH}.tar.gz" \
    | tar -xz -C /usr/local/bin kubesec
  chmod +x /usr/local/bin/kubesec
}

# ------------------------------------------------------------------ bom ------
step_bom() {
  if command -v bom >/dev/null; then echo "bom already installed"; return 0; fi
  curl -fsSLo /usr/local/bin/bom "https://github.com/kubernetes-sigs/bom/releases/latest/download/bom-${ARCH}-linux"
  chmod +x /usr/local/bin/bom
}

# --------------------------------------------------------------- gvisor ------
step_gvisor() {
  command -v runsc >/dev/null || $APT install runsc
  local cfg=/etc/containerd/config.toml ver
  if [ -f "$cfg" ] && grep -q 'runtimes\.runsc\]' "$cfg"; then
    echo "containerd already has a runsc handler"; return 0
  fi
  mkdir -p /etc/containerd
  if [ -s "$cfg" ]; then
    cp "$cfg" "$cfg.bak-cks"
    grep -Eq '^[[:space:]]*version[[:space:]]*=[[:space:]]*3' "$cfg" && ver=3 || ver=2
  else
    containerd --version 2>/dev/null | grep -Eq ' v?[2-9]\.' && ver=3 || ver=2
    echo "version = $ver" > "$cfg"
  fi
  if [ "$ver" = 3 ]; then
    printf "\n[plugins.'io.containerd.cri.v1.runtime'.containerd.runtimes.runsc]\n  runtime_type = 'io.containerd.runsc.v1'\n" >> "$cfg"
  else
    printf '\n[plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc]\n  runtime_type = "io.containerd.runsc.v1"\n' >> "$cfg"
  fi
  systemctl restart containerd
  sleep 2
  systemctl is-active --quiet containerd || { warn "containerd failed - restoring backup"; \
    [ -f "$cfg.bak-cks" ] && cp "$cfg.bak-cks" "$cfg"; systemctl restart containerd; return 1; }
  echo "runsc handler added (config v$ver). RuntimeClass NOT created - that's your practice task."
}

# ------------------------------------------------------------- istioctl ------
step_istioctl() {
  if command -v istioctl >/dev/null; then echo "istioctl already installed"; return 0; fi
  local v; v="$(gh_latest istio/istio)"; [ -n "$v" ] || v=$ISTIO_FALLBACK
  curl -fsSL "https://github.com/istio/istio/releases/download/${v}/istioctl-${v}-linux-${ARCH}.tar.gz" \
    | tar -xz -C /usr/local/bin istioctl
}

# --------------------------------------------------------------- cilium ------
step_cilium() {
  if command -v cilium >/dev/null; then echo "cilium CLI already installed"; return 0; fi
  curl -fsSL "https://github.com/cilium/cilium-cli/releases/latest/download/cilium-linux-${ARCH}.tar.gz" \
    | tar -xz -C /usr/local/bin cilium
}

# =================================================================== main ====
START=$SECONDS
log "CKS lab setup on $(hostname) [$ARCH] - components:${SELECTED:- none}"
[ "$FAN_OUT" -eq 1 ] && [ "$WORKER_MODE" -eq 0 ] && fan_out

prereqs || { echo "Could not install curl/gpg"; exit 1; }
add_repos
run_step "base (jq, apparmor-utils)" step_base
has falco      && run_step falco      step_falco
has trivy      && run_step trivy      step_trivy
has kube-bench && run_step kube-bench step_kube_bench
has kubesec    && run_step kubesec    step_kubesec
has bom        && run_step bom        step_bom
has gvisor     && run_step gvisor     step_gvisor
has istioctl   && run_step istioctl   step_istioctl
has cilium     && run_step cilium     step_cilium

FAILED=0
if [ ${#WORKER_JOBS[@]} -gt 0 ]; then
  log "Waiting for worker nodes..."
  for job in "${WORKER_JOBS[@]}"; do
    pid=${job%%:*}; n=${job#*:}
    wait "$pid"; rc=$?
    if [ $rc -eq 0 ]; then RESULT["node $n"]="${c_g}OK${c_0}"
    elif [ $rc -eq 2 ]; then RESULT["node $n"]="${c_y}SKIPPED${c_0} (not an Ubuntu/kubeadm node)"
    elif grep -q 'Permission denied' "/var/log/cks-setup-$n.log" 2>/dev/null; then
      RESULT["node $n"]="${c_y}SKIPPED${c_0} (SSH login refused from $(hostname))"
    else RESULT["node $n"]="${c_r}FAILED${c_0} (see /var/log/cks-setup-$n.log)"; fi
    ORDER+=("node $n")
  done
fi

echo
echo "${c_b}------------------------- Summary ($(hostname)) -------------------------${c_0}"
for k in "${ORDER[@]}"; do
  printf '  %-28s %s\n' "$k" "${RESULT[$k]}"
  [[ "${RESULT[$k]}" == *FAILED* ]] && FAILED=1
done
echo
command -v falco      >/dev/null && echo "  $(falco --version 2>/dev/null | head -1)"
command -v trivy      >/dev/null && echo "  trivy $(trivy --version 2>/dev/null | awk '/^Version/{print $2; exit}')"
command -v kube-bench >/dev/null && echo "  kube-bench $(kube-bench version 2>/dev/null)"
command -v kubesec    >/dev/null && echo "  kubesec $(kubesec version 2>/dev/null | head -1)"
command -v bom        >/dev/null && echo "  bom $(bom version 2>/dev/null | awk '/GitVersion/{print $2}')"
command -v runsc      >/dev/null && echo "  $(runsc --version 2>/dev/null | head -1)"
command -v istioctl   >/dev/null && echo "  istioctl $(istioctl version --remote=false 2>/dev/null)"
command -v cilium     >/dev/null && echo "  $(cilium version --client 2>/dev/null | head -1)"

if [ "$WORKER_MODE" -eq 0 ]; then
  FSVC="$(cat /run/cks-falco-svc 2>/dev/null || echo falco-modern-bpf.service)"
  CIS="$(find /etc/kube-bench/cfg -maxdepth 1 -type d -name 'cis-*' -printf '%f\n' 2>/dev/null | grep -E '^cis-[0-9.]+$' | sort -V | tail -1)"
  cat <<EOF | tee /root/cks-cheatsheet.txt

${c_b}Quick reference${c_0} (saved to /root/cks-cheatsheet.txt)
  Falco      systemctl status $FSVC ; journalctl -fu $FSVC
             custom rules -> /etc/falco/falco_rules.local.yaml, then: systemctl restart $FSVC
             (on workers the service name may differ: systemctl list-units 'falco*')
  kube-bench kube-bench run --targets master          # or: node, etcd, policies
             kube-bench run --targets master --check 1.2.16
             if version detection fails: add --benchmark ${CIS:-cis-<latest>}
  trivy      trivy image --severity HIGH,CRITICAL nginx:1.19
             trivy image --format cyclonedx --output sbom.json nginx:1.25 ; trivy sbom sbom.json
  bom        bom generate --image nginx:1.25 --output nginx.spdx ; bom document outline nginx.spdx
  kubesec    kubesec scan pod.yaml
  AppArmor   aa-status ; apparmor_parser -q /etc/apparmor.d/<profile>   (load on the node running the pod)
  gVisor     RuntimeClass: handler runsc  ->  pod.spec.runtimeClassName

Finished in $((SECONDS - START))s.
EOF
fi
exit $FAILED
