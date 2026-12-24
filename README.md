# auxo-provider-k8s

[![CI](https://github.com/on2itsecurity/auxo-provider-k8s/actions/workflows/ci.yml/badge.svg)](https://github.com/on2itsecurity/auxo-provider-k8s/actions/workflows/ci.yml)

Maps Kubernetes namespaces to [AUXO](https://on2it.net) protect surfaces and keeps their states in line with the pod (and optionally service) IP addresses.

It is inspired by [noc-k8slabels-v1](https://github.com/on2itsecurity/noc-k8slabels-v1), which registers pod labels on a Palo Alto Networks firewall. This provider writes to AUXO instead.

## Contents

- [How it works](#how-it-works)
- [Configuration](#configuration)
- [Installation](#installation)
- [Run locally](#run-locally)
- [Security](#security)
- [Development](#development)
- [Limitations](#limitations)
- [License](#license)

## How it works

The provider watches all pods (and services, when enabled) and groups changes per namespace. For each namespace it:

1. Looks for a protect surface with customer label `k8s-namespace: <namespace>`. When `clusterName` is set, it also requires `k8s-cluster: <clusterName>`.
2. Creates that protect surface when there is none and the namespace has addresses to register. The name, relevance and other settings come from the `protectSurface` section of the configuration.
3. Keeps one state per source and IP family on that protect surface, holding the current addresses.

The defaults from the configuration are only used when the provider creates a protect surface. After that, people can rename and adjust it in AUXO. The provider finds it by its label and never overwrites it.

### States

| Source   | Addresses                                                                     | State uniqueness key                                     |
| -------- | ----------------------------------------------------------------------------- | -------------------------------------------------------- |
| Pods     | Pod IPs (host network pods and finished pods are skipped)                     | `auxo-provider-k8s-[<cluster>-]<namespace>-<family>`     |
| Services | LoadBalancer ingress IPs and `externalIPs` by default, optionally cluster IPs | `auxo-provider-k8s-[<cluster>-]<namespace>_svc-<family>` |

`<family>` is `ipv4` or `ipv6`. The provider only touches its own states; other states on the protect surface are left alone.

### Lifecycle

| Event                                                           | What the provider does                                                 |
| --------------------------------------------------------------- | ---------------------------------------------------------------------- |
| First pod (or service address) in a namespace                   | Creates the protect surface, unless one with the label already exists  |
| Pods or services change                                         | Replaces the state content after a short delay (`debounce`)            |
| Namespace has no addresses left, or is deleted                  | Removes its states, keeps the protect surface                          |
| Protect surface is edited in AUXO                               | Nothing, the edits are kept                                            |
| Protect surface is deleted in AUXO while the namespace has pods | Creates it again                                                       |
| Every `resyncInterval`                                          | Compares all namespaces with AUXO again and repairs drift              |
| Provider restarts                                               | Finds the existing protect surfaces by label, so nothing is duplicated |

## Configuration

The configuration is a YAML file, see [deploy/base/config.yaml](deploy/base/config.yaml) for an example. The AUXO API token is read from the environment variable `AUXO_TOKEN`. Keep it in a Kubernetes Secret, not in the configuration file.

| Option                                      | Default                      | Description                                                                                                 |
| ------------------------------------------- | ---------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `auxo.address`                              | `api.on2it.net`              | AUXO API address                                                                                            |
| `clusterName`                               | empty                        | Adds and matches customer label `k8s-cluster`, for several clusters in one AUXO environment                 |
| `namespaceLabelKey`                         | `k8s-namespace`              | Customer label key that holds the namespace name                                                            |
| `clusterLabelKey`                           | `k8s-cluster`                | Customer label key that holds the cluster name                                                              |
| `protectSurface.relevance`                  | `50`                         | Relevance (0-100) of new protect surfaces                                                                   |
| `protectSurface.inControlBoundary`          | `true`                       | In control boundary flag of new protect surfaces                                                            |
| `protectSurface.inZeroTrustFocus`           | `true`                       | In Zero Trust focus flag of new protect surfaces                                                            |
| `protectSurface.nameTemplate`               | `{{.Namespace}}`             | Go template for the name, with `.Namespace` and `.Cluster`                                                  |
| `protectSurface.descriptionTemplate`        | generated text               | Go template for the description, with `.Namespace` and `.Cluster`                                           |
| `protectSurface.customerLabels`             | empty                        | Extra customer labels, only added on creation                                                               |
| `protectSurface.dataTags`, `complianceTags` | empty                        | Data and compliance tags, only added on creation                                                            |
| `services.enabled`                          | `false`                      | Add service addresses to the namespace's protect surface                                                    |
| `services.addressTypes`                     | `[loadBalancer, externalIP]` | Service addresses to add: `loadBalancer`, `externalIP` and/or `clusterIP`                                   |
| `stateMaintainer`                           | `api`                        | `api` sets maintainer `api_auxo-provider-k8s` (read-only in the AUXO portal), `manual` sets `portal_manual` |
| `location.name`                             | `Kubernetes`                 | AUXO location the states are attached to, created when missing                                              |
| `location.uniquenessKey`                    | derived                      | Uniqueness key of that location                                                                             |
| `includeNamespaces`                         | all                          | Namespaces to sync, as glob patterns (f.e. `team-*`)                                                        |
| `excludeNamespaces`                         | none                         | Namespaces to skip, as glob patterns. Exclude wins over include                                             |
| `debounce`                                  | `5s`                         | Delay to group changes per namespace                                                                        |
| `resyncInterval`                            | `10m`                        | Interval of the full comparison with AUXO (at least `1m`)                                                   |
| `healthAddress`                             | `:8080`                      | Listen address of `/healthz`, empty to disable                                                              |

### Command line flags

| Flag          | Description                                                       |
| ------------- | ----------------------------------------------------------------- |
| `-config`     | Path to the configuration file                                    |
| `-kubeconfig` | Path to a kubeconfig (default: in-cluster, then `~/.kube/config`) |
| `-dry-run`    | Log the changes, do not write to AUXO                             |
| `-debug`      | Debug logging                                                     |
| `-version`    | Print the version and exit                                        |

## Installation

Both variants deploy into namespace `auxo-provider-k8s` with [Kustomize](https://kustomize.io).

| Variant                                            | Use when                                   | Image                                     |
| -------------------------------------------------- | ------------------------------------------ | ----------------------------------------- |
| [deploy/base](deploy/base)                         | The cluster can pull from `ghcr.io`        | `ghcr.io/on2itsecurity/auxo-provider-k8s` |
| [deploy/in-cluster-build](deploy/in-cluster-build) | There is no access to a container registry | Built in an init container from source    |

### From the container image

1. Adjust [deploy/base/config.yaml](deploy/base/config.yaml), and pin an image version in [deploy/base/kustomization.yaml](deploy/base/kustomization.yaml).
2. Create the namespace and the token Secret:

   ```sh
   kubectl apply -f deploy/base/namespace.yaml
   read -rs AUXO_TOKEN && printf '%s' "$AUXO_TOKEN" | kubectl -n auxo-provider-k8s \
     create secret generic auxo-provider-k8s-token --from-file=AUXO_TOKEN=/dev/stdin
   ```

3. Deploy:

   ```sh
   kubectl apply -k deploy/base
   ```

### Without a container registry

[deploy/in-cluster-build/deploy.sh](deploy/in-cluster-build/deploy.sh) packs the source into a ConfigMap. An init container (`golang`, pinned by digest) builds the binary, and the provider runs it on distroless. The init container downloads the Go modules, verified against `go.sum`, so it needs internet access.

```sh
AUXO_TOKEN=... deploy/in-cluster-build/deploy.sh   # token from the environment
ZTCTL_ALIAS=<alias> deploy/in-cluster-build/deploy.sh   # token from ~/.ztctl/config.json
deploy/in-cluster-build/deploy.sh                  # keep the existing Secret
```

## Run locally

Against the cluster of your current kubeconfig, without writing to AUXO:

```sh
AUXO_TOKEN=... go run ./cmd/auxo-provider-k8s -config deploy/base/config.yaml -dry-run
```

## Security

| Area              | Measure                                                                                                  |
| ----------------- | -------------------------------------------------------------------------------------------------------- |
| Kubernetes access | Read-only: `get`, `list` and `watch` on pods and services                                                |
| AUXO token        | Kubernetes Secret, passed as environment variable; never logged                                          |
| Pod               | Non-root, read-only root filesystem, no capabilities, no privilege escalation, `RuntimeDefault` seccomp  |
| Namespace         | Pod Security Standard `restricted` enforced                                                              |
| Network           | NetworkPolicy: only the health port in; only DNS, HTTPS and the Kubernetes API out                       |
| Image             | Distroless, static binary, base images pinned by digest, SBOM and provenance attestation                 |
| Dependencies      | `go mod verify`, govulncheck and staticcheck in CI; Dependabot for Go modules, images and GitHub Actions |

Keep in mind:

- The provider reads all pods in the cluster. Kubernetes cannot limit that to IP addresses, so the service account can also see pod specifications.
- Anyone who can create pods in an included namespace can make the provider create a protect surface in AUXO. Use `includeNamespaces` and `excludeNamespaces` to limit this.
- Use an AUXO token with the least privileges needed to manage protect surfaces, states and locations.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Development

```sh
gofmt -l .
go vet ./...
go test -race ./...
```

The [CI workflow](.github/workflows/ci.yml) also runs staticcheck and govulncheck, and builds the image for `linux/amd64` and `linux/arm64`.

| Trigger        | Image tags pushed to `ghcr.io/on2itsecurity/auxo-provider-k8s` |
| -------------- | -------------------------------------------------------------- |
| Pull request   | None (build only)                                              |
| Push to `main` | `latest`, `sha-<commit>`                                       |
| Tag `vX.Y.Z`   | `X.Y.Z`, `X.Y`, `sha-<commit>`                                 |

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to contribute.

## Limitations

- One replica, without leader election.
- No metrics yet, only `/healthz`.

## License

[MIT](LICENSE.md)
