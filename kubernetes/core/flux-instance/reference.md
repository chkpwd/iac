# Flux Instance Reference

Flux Operator chart **v0.65.0**, Flux distribution **v0.65.0** (Flux 2.10.x).

---

## What it does

Deploys a full Flux installation via the flux-operator. Syncs from `https://github.com/chkpwd/iac` at `kubernetes/flux`, branch `main`, every hour. The GitHub receiver at `flux-webhook.chkpwd.com` lets GitHub push webhooks to trigger immediate syncs on push.

---

## Components

Only the four core controllers are enabled — image automation excluded:

- `source-controller` — fetches Git/Helm/OCI sources
- `kustomize-controller` — applies Kustomizations
- `helm-controller` — reconciles HelmReleases
- `notification-controller` — handles receivers and alerts

---

## Kustomize patches

### Concurrency

`kustomize-controller`, `helm-controller`, and `source-controller` all get:

```text
--concurrent=10
--requeue-dependency=5s
```

`kustomize-controller` additionally gets `--concurrent=20` (overrides the first patch for that controller). Dependency requeue at 5s means reconciliation chains resolve faster after a dependency becomes ready.

### Memory limits

All three controllers get a `2Gi` memory limit. Needed for large Helm chart renders and kustomize builds with many resources.

### In-memory kustomize builds

```text
--concurrent=20
temp volume: emptyDir(medium: Memory)
```

kustomize-controller builds kustomizations in a RAM-backed tmpfs instead of disk. Faster builds, nothing persisted between runs.

### Helm repository caching (source-controller)

```text
--helm-cache-max-size=10
--helm-cache-ttl=60m
--helm-cache-purge-interval=5m
```

Caches up to 10 Helm repository indexes in memory for 60 minutes. Avoids re-fetching index.yaml on every reconcile.

### OOM watch (helm-controller)

```text
--feature-gates=OOMWatch=true
--oom-watch-memory-threshold=95
--oom-watch-interval=500ms
```

helm-controller watches its own memory use every 500ms. If it hits 95% of the limit it cancels the current Helm operation cleanly rather than getting OOM-killed mid-apply.

### Cancel health checks on new revision (kustomize-controller)

```text
--feature-gates=CancelHealthCheckOnNewRevision=true
```

If a new commit lands while kustomize-controller is still doing health checks on the previous apply, it cancels and starts fresh. Avoids stale health check state blocking a new deployment.

### Terraform alerts (Alert CRD)

Adds `Terraform` to the kinds an Alert can watch, so tofu-controller events can go to Discord. It patches the CRD by version index, so check it when a Flux upgrade changes the CRD's versions.

### Config watch label selector

```text
--watch-configs-label-selector=owner!=helm
```

Both helm-controller and kustomize-controller watch ConfigMaps/Secrets for changes, but exclude ones owned by Helm releases (to avoid spurious reconciles from Helm writing its own objects).

---

## HelmRelease component defaults (`components/kustomization.yml`)

Applied as a Kustomize patch to every HelmRelease in the cluster:

| Setting                                    | Value            | Effect                                                    |
| ------------------------------------------ | ---------------- | --------------------------------------------------------- |
| `driftDetection.mode`                      | `enabled`        | Detects out-of-band changes to Helm-managed resources     |
| `install.crds`                             | `CreateReplace`  | Creates or replaces CRDs on install                       |
| `install.strategy.name`                    | `RetryOnFailure` | Retries failed installs automatically                     |
| `rollback.cleanupOnFail`                   | `true`           | Deletes failed resources on rollback                      |
| `rollback.recreate`                        | `true`           | Recreates resources that can't be patched during rollback |
| `timeout`                                  | `10m`            | Per-release timeout                                       |
| `upgrade.cleanupOnFail`                    | `true`           | Deletes failed resources on upgrade failure               |
| `upgrade.crds`                             | `CreateReplace`  | Updates CRDs on upgrade                                   |
| `upgrade.remediation.retries`              | `2`              | Retries up to 2 times before giving up                    |
| `upgrade.remediation.remediateLastFailure` | `true`           | Applies remediation even after the last retry             |

---

## Alerting

Two PrometheusRules fire critical alerts:

- `FluxInstanceAbsent` — `flux_instance_info` metric gone for 5m (Flux itself is down)
- `FluxInstanceNotReady` — instance exists but `ready != "True"` for 5m

---

## Troubleshooting

```bash
# Check Flux component status
flux check

# Watch reconciliation
flux get all -A

# Force a sync
flux reconcile source git chkpwd-ops
flux reconcile kustomization chkpwd-ops

# Check webhook receiver URL (for GitHub webhook config)
kubectl -n flux-system get receiver github-receiver -o jsonpath='{.status.webhookPath}'
```

---

## Sync architecture

The flux-operator syncs `kubernetes/flux` directly. Files dropped there are applied as-is, but `flux-local` only discovers resources by walking paths declared in `Kustomization.spec.path` — loose files in the sync root are invisible to it.

To satisfy both, all `HelmRepository` definitions live under `flux/sources/` and are owned by a dedicated `sources` Kustomization. Both `core` and `apps` declare `dependsOn: sources`.

```mermaid
flowchart TD
    GR["GitRepository · chkpwd-ops"]

    subgraph flux["kubernetes/flux (sync root)"]
        KS_SRC["Kustomization: sources\npath: kubernetes/flux/sources"]
        KS_CORE["Kustomization: core\npath: kubernetes/core\ndependsOn: sources"]
        KS_APPS["Kustomization: apps\npath: kubernetes/apps\ndependsOn: core, sources"]

        subgraph sources["flux/sources/"]
            BJWS["HelmRepository: bjw-s-labs"]
        end
    end

    GR --> KS_SRC & KS_CORE & KS_APPS
    KS_SRC --> BJWS
    BJWS -.->|required by| KS_CORE & KS_APPS
