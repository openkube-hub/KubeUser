# KubeUser documentation

These docs describe the `main` branch. For a released version, browse the docs at its
tag.

## Getting started

- [Quick start](../README.md#quick-start): try KubeUser in a few commands
- [Cluster compatibility](cluster-compatibility.md): signer requirements, the
  preflight check, Kubernetes versions, EKS
- [Installation](installation.md): Helm, Kustomize, upgrading and uninstalling

## Using KubeUser

- [User guide](user-guide.md): defaults, example Users, getting kubeconfigs, removing
  access
- [User API reference](reference/user-api.md): every spec and status field
- [Configuration](configuration.md): environment variables and common Helm values
- [Examples](../examples/): starter ClusterRoles and User manifests

## How it works

- [Architecture](architecture.md): components, issuance, renewal, security model
- [Certificate management](certificate-management.md): the certificate lifecycle in
  detail
- [Auto-renewal](auto-renewal.md): when and how certificates are renewed
- [Webhook validation](webhook-validation.md): defaulting and validation rules

## Operating KubeUser

- [Metrics](metrics.md): metric reference, example queries, alert rules, Grafana
  dashboard
- [Accessing metrics](accessing-metrics.md): reaching the metrics endpoint locally and
  in a cluster
- [Troubleshooting](troubleshooting.md): common failures and how to fix them
- [Release verification](release-verification.md): checking image and chart
  signatures

## Project

- [Roadmap](../ROADMAP.md)
- [Contributing](../CONTRIBUTING.md)
- [Changelog](../CHANGELOG.md)
- [Security policy](../SECURITY.md)
