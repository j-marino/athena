"""The `cluster` backend: the real Kubernetes API, with nothing truly running.

It's the real API server, etcd, controller manager and scheduler, with KWOK standing in for the
machines, and the real kubectl. So validation, RBAC, selectors, rollouts and scheduling are real,
which is where most Kubernetes mistakes happen. But no container ever starts. KWOK only writes down
that a pod is Running, so levels must say that, and must not pretend otherwise.

All of it runs inside the sandbox with no network, under a private KUBECONFIG. Measured on Fedora in
December 2026: 3.5 s to the API being ready, about 10 s to a Deployment's pods being Running, and
438 MB of memory at its peak. See docs/plan.md, section 7.3.4.
"""

from pathlib import Path

from athena.core import sandbox
from athena.tools.games import downloads

STAGES_FILE = Path(__file__).resolve().parent / "data" / "cluster-stages.yaml"
PROGRAMS_IN_LAB = sandbox.LAB_PROGRAMS_DIR
STAGES_IN_LAB = "/athena-stages.yaml"
START_SECONDS = 90
# Far more than it measured, so a learner's extra objects are fine. A Go server's address space is
# huge and means nothing, so this has to be a cgroup limit: ulimit -v would stop it from starting.
MEMORY_KB = 1536 * 1024
TASKS = 1024
NO_REAL_CONTAINERS = (
    "This cluster has no real containers. The Kubernetes API, its controllers and its scheduler "
    "are real, and pods show Running, but nothing runs inside them."
)
STARTING = "Starting a small cluster now. It takes about 10 seconds."
LIBRARY = r"""
# The first thing a cluster level does. On coming back, it carries on from what it had.
cluster_up() {
  local state=$ATHENA_STATE
  mkdir -p /tmp/lab/logs
  if [ ! -e "$state/sa.key" ]; then
    openssl genrsa -out "$state/sa.key" 2048 2>/dev/null
    openssl rsa -in "$state/sa.key" -pubout -out "$state/sa.pub" 2>/dev/null
    echo 'athena-lab-admin,admin,admin,system:masters' > "$state/tokens.csv"
    cat > "$KUBECONFIG" <<EOF
apiVersion: v1
kind: Config
clusters:
- name: lab
  cluster:
    server: https://127.0.0.1:6443
    insecure-skip-tls-verify: true
users:
- name: admin
  user:
    token: athena-lab-admin
contexts:
- name: lab
  context:
    cluster: lab
    user: admin
current-context: lab
EOF
  fi
  _cluster_service etcd 120MiB etcd --data-dir "$state/etcd" \
    --listen-client-urls http://127.0.0.1:2379 --advertise-client-urls http://127.0.0.1:2379 \
    --listen-peer-urls http://127.0.0.1:2380 --initial-advertise-peer-urls http://127.0.0.1:2380 \
    --initial-cluster default=http://127.0.0.1:2380 --unsafe-no-fsync --log-level error
  # It must advertise an address that isn't loopback, even though nothing can reach it here.
  _cluster_service apiserver 600MiB kube-apiserver --etcd-servers=http://127.0.0.1:2379 \
    --bind-address=127.0.0.1 --advertise-address=192.0.2.10 --endpoint-reconciler-type=none \
    --secure-port=6443 --cert-dir=/tmp/lab/apicerts \
    --service-account-key-file="$state/sa.pub" \
    --service-account-signing-key-file="$state/sa.key" \
    --service-account-issuer=https://kubernetes.default.svc \
    --token-auth-file="$state/tokens.csv" --authorization-mode=Node,RBAC \
    --service-cluster-ip-range=10.96.0.0/16 --profiling=false \
    --kubelet-preferred-address-types=InternalIP
  local tries
  for tries in $(seq 300); do
    kubectl get --raw /readyz >/dev/null 2>&1 && break
    sleep 0.1
  done
  kubectl get --raw /readyz >/dev/null
  _cluster_service controller-manager 200MiB kube-controller-manager \
    --kubeconfig="$KUBECONFIG" --leader-elect=false \
    --service-account-private-key-file="$state/sa.key" --use-service-account-credentials=true \
    --profiling=false --bind-address=127.0.0.1 --secure-port=10257 --cert-dir=/tmp/lab/cmcerts
  _cluster_service scheduler 120MiB kube-scheduler --kubeconfig="$KUBECONFIG" \
    --leader-elect=false --profiling=false --bind-address=127.0.0.1 --secure-port=10259 \
    --cert-dir=/tmp/lab/schedcerts
  local logs=()
  [ -e "$state/logs.yaml" ] && logs=(--config="$state/logs.yaml")
  _cluster_service kwok 120MiB kwok --kubeconfig="$KUBECONFIG" --config={stages} "${logs[@]}" \
    --manage-all-nodes=true --cidr=10.244.0.0/16 --node-ip=127.0.0.1 --node-port=10250 \
    --server-address=127.0.0.1:10250 --enable-crds=
  cluster_node worker-1
  cluster_node worker-2
  for tries in $(seq 300); do
    kubectl get serviceaccount default >/dev/null 2>&1 && break
    sleep 0.1
  done
  kubectl wait --for=condition=Ready node --all --timeout=30s >/dev/null
}

_cluster_service() {
  local name=$1 memory=$2
  shift 2
  GOMEMLIMIT=$memory "$@" </dev/null >"/tmp/lab/logs/$name.log" 2>&1 &
}

# cluster_node NAME: a pretend machine, which KWOK looks after.
cluster_node() {
  kubectl apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Node
metadata:
  name: $1
  labels:
    kubernetes.io/hostname: $1
    kubernetes.io/os: linux
    type: kwok
  annotations:
    kwok.x-k8s.io/node: fake
status:
  allocatable: {cpu: "4", memory: 8Gi, pods: "30"}
  capacity: {cpu: "4", memory: 8Gi, pods: "30"}
EOF
}

# cluster_logs NAMESPACE < TEXT: what `kubectl logs` shows for every pod in a namespace. A level
# writes this itself, because nothing really runs to write it. Use it in [setup].boot, which comes
# before the cluster starts, because KWOK only reads this when it starts.
cluster_logs() {
  local file=$ATHENA_STATE/logs-$1.log line
  : > "$file"
  while IFS= read -r line; do
    printf '2026-01-15T10:00:00.000000000Z stdout F %s\n' "$line" >> "$file"
  done
  cat >> "$ATHENA_STATE/logs.yaml" <<EOF
apiVersion: kwok.x-k8s.io/v1alpha1
kind: ClusterLogs
metadata:
  name: athena-logs-$1
spec:
  selector:
    matchNamespaces: [$1]
  logs:
  - containers: []
    logsFile: $file
    previousLogsFile: $file
    follow: false
---
EOF
}

# cluster_wait_rollout NAME: a level's seed has finished starting something.
cluster_wait_rollout() {
  kubectl rollout status "deployment/$1" --timeout=30s >/dev/null
}
""".replace("{stages}", STAGES_IN_LAB)


def scope_options(level) -> dict:
    """Limits for a lab as a whole. Most levels use the defaults."""
    return {"memory_kb": MEMORY_KB, "tasks": TASKS} if level.backend == "cluster" else {}


def limit_options(level, has_scope: bool) -> dict:
    """Go programs reserve far more address space than they use, so ulimit -v can't apply to them."""
    if level.backend == "cluster":
        return {"memory": False, "tasks": TASKS}
    if level.backend == "container":
        return {"memory": False}
    return {"memory": not has_scope}


def why_not() -> str:
    if not downloads.supported():
        return "There's no Kubernetes download for this processor yet."
    if not downloads.present("kubernetes"):
        return (
            f"These levels need six programs ({downloads.total_size('kubernetes') / 1e6:.0f} MB). "
            "'athena games get kubernetes' shows what they are and asks first."
        )
    return ""


def sandbox_options(state: Path) -> dict:
    """The programs read-only, a folder for the servers' data, and nothing else."""
    path = f"{PROGRAMS_IN_LAB}:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    return {
        "binds": ((str(state), sandbox.LAB_STATE_DIR),),
        "read_only_binds": (
            (str(downloads.programs_dir()), PROGRAMS_IN_LAB),
            (str(STAGES_FILE), STAGES_IN_LAB),
        ),
        "env": {
            "PATH": path,
            "KUBECONFIG": f"{sandbox.LAB_STATE_DIR}/kubeconfig",
            "KUBECACHEDIR": "/tmp/lab/kube-cache",
            "ATHENA_STATE": sandbox.LAB_STATE_DIR,
        },
    }
