# Deployment layout

- [`deploy/scripts/`](scripts/) contains deployment tooling, such as the
  [CoreDNS image builder, publisher, and offline tests](scripts/coredns/README.md).
  Keep installation-specific administration scripts and local inputs out of the repo.
- [`deploy/entra-gateway/`](entra-gateway/) is the gateway image build context.
  The app image uses the repository root as its context and
  [`docker/Dockerfile`](../docker/Dockerfile) as its Dockerfile.
- Cluster configuration (Helm charts, values, and Kubernetes manifests) is
  separate from image tooling. This repository does not ship a Helm chart.
- Root [`scripts/`](../scripts/) contains WorCA's npm script cards and their
  helpers, not deployment tooling.
