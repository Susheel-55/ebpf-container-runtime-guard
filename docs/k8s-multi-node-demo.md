# 3-VM Multi-Node Demo Environment Setup Guide (v0.5.7)

This guide sets up a **multi-node k3s cluster** composed of 3 virtual machines (Debian / Ubuntu / Kali) to demonstrate eBPF Container Guard's **"containerized deployment running in any environment"** capability:
- The manager node runs the guard DaemonSet (automatically scheduled across all nodes)
- Kali acts as an attacker launching attacks on a host → generating cross-node alerts
- The Asset Management page displays asset groups **by node / physical machine**

## 1. Preparing the 3 VMs

| VM | OS | Role | IP (example) |
|----|----|------|--------------|
| vm1 | Debian 12 | k3s manager (control-plane) | 192.168.56.11 |
| vm2 | Ubuntu 22.04 | k3s worker | 192.168.56.12 |
| vm3 | Kali Linux | k3s worker + attacker | 192.168.56.13 |

Requirements per VM:
- 2 CPU / 2GB RAM / 20GB disk (k3s is lightweight; this is sufficient)
- Network connectivity between VMs (VMware NAT or host-only subnet)
- Internet access (to install k3s + pull images; offline import is possible in air-gapped environments, see Section 4)

## 2. k3s Multi-Node Cluster

### Manager Node (vm1)

```bash
curl -sfL https://get.k3s.io | sh -
# Retrieve join credentials
sudo cat /var/lib/rancher/k3s/server/node-token
sudo cat /etc/rancher/k3s/k3s.yaml
```

### Worker Nodes (vm2 / vm3)

```bash
# TOKEN = manager's node-token; SERVER = https://192.168.56.11:6443
curl -sfL https://get.k3s.io | K3S_URL="$SERVER" K3S_TOKEN="$TOKEN" sh -
```

### Verification

```bash
# On manager
kubectl get nodes
# Expect 3 Ready nodes (vm1 control-plane, vm2/vm3 worker)
kubectl get pods -A   # coredns/traefik/metrics-server and other system components
```

## 3. Deploying Guard (DaemonSet)

### Build the Image (on any machine with Docker)

```bash
cd ebpf-container-guard
make build                    # Compile CO-RE eBPF objects
docker build --network host -f deploy/Dockerfile.guard -t ebpf-guard:v0.5.7 .
```

### Import Image to Each Node

k3s uses containerd, so every node needs the image:

```bash
# Method A: Manual import per node
docker save ebpf-guard:v0.5.7 -o /tmp/guard.tar
scp /tmp/guard.tar vm1:/tmp/ && ssh vm1 'sudo k3s ctr images import /tmp/guard.tar'
# Repeat for vm2/vm3

# Method B: Private registry (recommended when there are many images)
docker tag ebpf-guard:v0.5.7 registry.local:5000/ebpf-guard:v0.5.7 && docker push ...
# Configure containerd on each k3s node to trust the registry (or /etc/rancher/k3s/registries.yaml)
```

### Apply Deployment Manifests

```bash
# On manager, configure kubeconfig first
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
kubectl apply -f deploy/k8s/
```

- **configmap.yaml**: Rules/responses/monitoring configs + AI config template
- **rbac.yaml**: ServiceAccount + ClusterRole (read/delete pods, etc.)
- **daemonset.yaml**: Guard container (`hostPID` + `hostNetwork` + `privileged` + `/sys` mount)
  - Note: Update the image tag in daemonset to `ebpf-guard:v0.5.7` (defaults to dev tag)
- **Secret (AI key, optional)**:
  ```bash
  kubectl create secret generic ebpf-guard-ai \
    --from-literal=api_key="sk-your-DeepSeek-Key" -n kube-system
  # daemonset is already configured with secretKeyRef to inject AI_API_KEY
  ```

### Verification

```bash
kubectl get pods -n kube-system -l app=ebpf-guard -o wide
# Expect 1 guard pod per node (3 total, distributed across vm1/vm2/vm3)
kubectl logs -n kube-system ds/ebpf-guard --tail=5
# Expect "6 probes | 12 rules" + "API key configured" (if Secret is configured)
```

## 4. Deploying the Panel (Cluster Connection)

The panel (`server/`) can run on any node or a standalone machine, as long as it can reach the cluster API:

```bash
# Copy cluster kubeconfig to the panel user (panel process needs read access + list pods/services permissions)
ssh vm1 'sudo cat /etc/rancher/k3s/k3s.yaml' > ~/.kube/config
# Change server address to manager IP (k3s.yaml defaults to 127.0.0.1)
sed -i 's/127.0.0.1/192.168.56.11/' ~/.kube/config

# Start panel (single worker, in-memory session)
cd ebpf-container-guard
pip install -r requirements.txt
GUARD_LOGS_DIR=/var/lib/ebpf-guard \
  python3 -m uvicorn server.app:app --host 0.0.0.0 --port 8000 --workers 1
# → Browser http://<panel-host-IP>:8000, admin/initial password printed in terminal
```

> `GUARD_LOGS_DIR` points to the `hostPath` directory where guard writes logs: if the panel and guard are on the same machine (e.g., running on vm1), point directly to `/var/lib/ebpf-guard`; if the panel is on a separate machine, share this directory (via NFS/mount) or use read-only event display (verdict actions require write permission).

## 5. Demo Verification

1. **Asset Management Page**: Sidebar → Asset Management → displays **3 node groups** (vm1/vm2/vm3), each group showing the pod list + exposed services table for that node
2. **Kali Attack**: Launch an attack against the cluster/workload from vm3 (Kali)
   (e.g., attempt escape: `kubectl run esc --image=... --privileged` or read `/etc/shadow` inside a container)
3. **Alert**: Guard detects → event appears in the panel alert stream (container profile shows the pod is on vm3)
4. **AI Analysis**: When Secret is configured, the event detail modal displays DeepSeek analysis results
5. **Cross-Node**: Schedule an attack pod onto different nodes and verify it appears under the corresponding node group on the Asset page

## 6. k3s → Standard K8s Compatibility

This system is **compatible with standard K8s (kubeadm/k3s/any distribution)**; k3s-specific adjustments are minimal:

| Item | k3s | Standard K8s (kubeadm) | Handling |
|------|-----|------------------------|----------|
| kubeconfig path | `/etc/rancher/k3s/k3s.yaml` | `/etc/kubernetes/admin.conf` | `load_kubeconfig` already supports passing args / `KUBECONFIG` env |
| Image import | `k3s ctr images import` | `crictl images import` / registry | Replace command in docs |
| cgroup path | `kubepods.slice/cri-containerd-*.scope` | Same (containerd standard) | No change needed |
| Network isolation | nsenter iptables (flannel) | Swap implementation for Calico/kube-router | Covered by network adapter blueprint (`netpol_detect`) |

**Conclusion**: The guard DaemonSet / RBAC / configmap / panel / asset pages are all reused without code changes; only the kubeconfig path and network isolation backend need minor adaptation.

## 7. FAQ

- **Worker fails to join**: Check port 6443 connectivity (`nc -vz <manager> 6443`) + verify token is correct
- **Guard image cannot be pulled**: k3s uses `imagePullPolicy=Never` (set in daemonset); confirm the image is imported on every node
- **Panel cannot connect to cluster**: Verify kubeconfig server address was changed to manager's external IP; `~/.kube/config` permissions are 600
- **Asset page only shows 1 node**: Confirm all 3 nodes are Ready (`kubectl get nodes`) and the DaemonSet is scheduled on all of them