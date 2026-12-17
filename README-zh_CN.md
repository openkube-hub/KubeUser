# KubeUser

[![Latest Release](https://img.shields.io/github/v/release/openkube-hub/KubeUser?label=latest%20release&sort=semver)](https://github.com/openkube-hub/KubeUser/releases)
[![Lint](https://github.com/openkube-hub/KubeUser/actions/workflows/lint.yml/badge.svg)](https://github.com/openkube-hub/KubeUser/actions/workflows/lint.yml)
[![License](https://img.shields.io/github/license/openkube-hub/KubeUser)](./LICENSE)
[![Tests](https://github.com/openkube-hub/KubeUser/actions/workflows/test.yml/badge.svg)](https://github.com/openkube-hub/KubeUser/actions/workflows/test.yml)
[![Coverage Status](https://coveralls.io/repos/github/openkube-hub/KubeUser/badge.svg?branch=main)](https://coveralls.io/github/openkube-hub/KubeUser?branch=main)
[![Go Version](https://img.shields.io/github/go-mod/go-version/openkube-hub/KubeUser)](./go.mod)
[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/kubeuser)](https://artifacthub.io/packages/search?repo=kubeuser)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/openkube-hub/KubeUser/badge)](https://scorecard.dev/viewer/?uri=github.com/openkube-hub/KubeUser)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/11871/badge)](https://www.bestpractices.dev/projects/11871)

[English](./README.md) | 简体中文

KubeUser 是一种 Kubernetes 原生的方式,用于以声明式方法管理用户、证书、RBAC 以及 kubeconfig —— 无需运行外部身份提供商(IdP)。

---

## 概述

管理 Kubernetes 访问权限通常需要手动创建 kubeconfig、处理证书,并持续维护 RBAC 的一致性。这种方式容易出错、难以审计,也不利于 GitOps 工作流。

KubeUser 通过自定义资源(CRD)以声明式方式管理 Kubernetes 用户来解决上述问题。它会自动生成并轮换证书、下发 RBAC 绑定,并使用原生 Kubernetes API 生成开箱即用的 kubeconfig。

**面向对象:** 自建集群 —— 裸金属、kubeadm、k3s/RKE2/Talos、边缘站点,以及气隙(air-gapped)与离线隔离环境 —— 希望获得 Kubernetes 原生、对 GitOps 友好的访问控制,而不必运行 IAM 或 OIDC 体系。

> **安装前请注意:** KubeUser 需要集群提供能签发 `client auth` 证书的 signer —— 原生及自建发行版均满足,但 **Amazon EKS 不满足**。托管集群请先执行
> [预检脚本](docs/cluster-compatibility.md#preflight-check)。

### 架构

```
   ┌──────────────┐
   │   User CR    │   kubectl apply -f user.yaml
   └──────┬───────┘
          │
          ▼
   ┌──────────────────────────┐
   │       准入 Webhook        │   TLS 证书由 cert-manager 签发
   │   • Mutating (默认值)     │
   │   • Validating (规则校验) │
   └──────┬───────────────────┘
          │
          ▼
   ┌──────────────────────────┐
   │     User 控制器           │   Reconcile 循环
   │       (Reconciler)       │
   └──┬─────────┬──────────┬──┘
      │         │          │
      ▼         ▼          ▼
   ┌──────┐ ┌─────────┐ ┌────────────┐
   │ CSR  │ │ Secrets │ │   RBAC     │
   │ API  │ │  key +  │ │  Role &    │
   │      │ │ kubecfg │ │  Cluster   │
   │签发   │ │         │ │  Bindings  │
   └──────┘ └─────────┘ └────────────┘
```

---

## 快速开始

在通过 [预检脚本](docs/cluster-compatibility.md#preflight-check) 的集群(原生 Kubernetes、kubeadm、k3s、kind 等)中,只需几条命令即可试用 KubeUser:

```bash
# 1. 安装 cert-manager(webhook TLS 所需)
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.19.2/cert-manager.yaml
kubectl wait --for=condition=ready pod -l app=cert-manager -n cert-manager --timeout=60s

# 2. 安装 KubeUser(使用当前 kubeconfig 中的 API server 地址)
helm repo add kubeuser https://openkube-hub.github.io/KubeUser

export KUBERNETES_API_SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')

helm install kubeuser kubeuser/kubeuser \
  --namespace kubeuser --create-namespace \
  --set env.KUBERNETES_API_SERVER="$KUBERNETES_API_SERVER"

# 3. 创建一个 User
cat <<EOF | kubectl apply -f -
apiVersion: auth.openkube.io/v1alpha1
kind: User
metadata:
  name: alice
spec:
  auth:
    type: x509
  clusterRoles:
    - existingClusterRole: view
EOF

# 4. 获取 kubeconfig 并使用
kubectl get secret alice-kubeconfig -n kubeuser \
  -o jsonpath='{.data.config}' | base64 -d > alice.kubeconfig
kubectl --kubeconfig alice.kubeconfig get pods -A
```

生产环境部署请参考下文的 [安装](#安装) 章节。

---

## 功能特性

#### ✅ 已实现

- [x] **声明式 User CRD** —— 支持状态跟踪、Conditions 与 Finalizer,确保资源生命周期干净可控
- [x] **自动证书签发** —— 与 Kubernetes CSR API 无缝集成
- [x] **多步轮换引擎**:新私钥在切换前仅保存在控制器内存中;控制器重启后,未完成的轮换会用新密钥重新开始,现有 kubeconfig 在此期间保持有效
- [x] **原子化 Secret 更新**:零停机的凭据切换,只需对 `<username>-kubeconfig` 进行一次写入,要么完整生效,要么完全不生效
- [x] **动态 RBAC 协调** —— 自动管理 RoleBinding 与 ClusterRoleBinding
- [x] **Mutating 与 Validating Webhook** —— 通过 cert-manager CA 注入的 TLS 保护
- [x] **可配置的 CSR Signer** —— 可指向自定义 signer,只要其 CA 被 API server 信任用于客户端认证
- [x] **反雪崩设计** —— 带抖动的智能 requeue、24h TTL 下限、33% 续期窗口,以及幂等的单次状态更新 reconcile 路径
- [x] **高可用** —— 通过 Helm 提供 Leader 选举与多副本部署
- [x] **Prometheus 指标与告警** —— 轮换计数器、耗时直方图、到期 Gauge,预置 Grafana 仪表盘和 PrometheusRule 告警
- [x] **Kubernetes 事件** —— 通过 `kubectl describe user` 输出结构化事件
- [x] **状态 Conditions** —— 标准的 `Ready`、`Renewing`、`AutoRenewal` 条件,便于声明式状态检查
- [x] **kubectl 打印列** —— `kubectl get users` 展示 Phase、AutoRenew、Expiry、NextRenewal、Age,使用 `-o wide` 时还会展示 Bootstrap 和 Message

#### 🚧 规划中

- [ ] **自助 Kubeconfig 引导与同步** —— `kubeuser init`/`kubeuser sync` CLI,支持邮件下发的一次性引导 Token;`sync` 通过 API Server 读取用户自己的 kubeconfig Secret(RBAC 自读) ([跟踪 issue](https://github.com/openkube-hub/KubeUser/issues/111))
- [ ] **kubectl 插件** —— `kubectl kubeuser kubeconfig <name>`,替代手动 `kubectl get secret | base64 -d` 流程
- [ ] **删除告警事件** —— User 删除时通过 admission warning 和 Warning 事件提醒:已签发证书在自然过期前仍然密码学有效(Kubernetes 不会为客户端证书查询 CRL/OCSP)

---

## 安全须知

**删除 User 不会使已签发的证书失效。**

删除 User 时:
- RBAC 绑定会立即被移除(访问权限被撤销)
- 相关 Secret 会被删除
- 证书在自然过期前仍然密码学有效

请据此规划 TTL。对短期访问场景,建议使用较短的 `ttl` 并设置 `autoRenew: false`。

---

## 安装

### 前置条件

- Kubernetes v1.28+
- 具有 cluster-admin 权限的 kubectl
- cert-manager(webhook 证书所需)。Kubernetes 低于 v1.32 时,请使用 cert-manager v1.19.x 或更早版本,参见 [Kubernetes Versions](docs/cluster-compatibility.md#kubernetes-versions)

#### 安装 cert-manager

```bash
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.19.2/cert-manager.yaml
kubectl wait --for=condition=ready pod -l app=cert-manager -n cert-manager --timeout=60s
```

### 方式 1:Helm(推荐)

```bash
helm repo add kubeuser https://openkube-hub.github.io/KubeUser
helm repo update

export KUBERNETES_API_SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')

helm upgrade --install kubeuser kubeuser/kubeuser \
  --create-namespace \
  --namespace kubeuser \
  --version <version> \
  --set env.KUBERNETES_API_SERVER="$KUBERNETES_API_SERVER"

# 验证
kubectl get pods -n kubeuser
kubectl get certificates -n kubeuser
```

> 所有资源名称都会以 Helm release 名作为前缀。使用 `helm search repo kubeuser --versions` 查看可用版本。

### 方式 2:Kustomize

```bash
git clone https://github.com/openkube-hub/KubeUser.git
cd KubeUser
kubectl create namespace kubeuser
kubectl apply -k config/default
kubectl wait --for=condition=ready pod -l control-plane=controller-manager -n kubeuser --timeout=120s
```

### 方式 3:本地开发 (kind)

```bash
make docker-build
kind load docker-image ghcr.io/openkube-hub/kubeuser-controller:latest --name <cluster-name>
kubectl apply -k config/default
kubectl patch deployment kubeuser-controller-manager -n kubeuser \
  -p '{"spec":{"template":{"spec":{"containers":[{"name":"manager","imagePullPolicy":"Never"}]}}}}'
```

---

## 使用方式

### 默认值机制

KubeUser 通过 Mutating Webhook 在创建时把默认值持久化写入 User Spec:

```yaml
# 你提交:
spec:
  auth:
    type: x509

# Webhook 持久化后:
spec:
  auth:
    type: x509
    ttl: "2160h"      # 来自 KUBEUSER_DEFAULT_TTL
    autoRenew: true   # 来自 KUBEUSER_DEFAULT_AUTORENEW
```

查看已应用的默认值:`kubectl get user <name> -o yaml`

通过 Helm 自定义默认值:
```bash
helm upgrade --install kubeuser kubeuser/kubeuser \
  --set authDefaults.ttl=720h \
  --set authDefaults.autoRenew=false
```

> **重要:** `authDefaults` 的修改只对**升级之后**新建的 User 生效,已有 User 保留其原有的持久化默认值。

### 基础用户(命名空间级访问)

```yaml
apiVersion: auth.openkube.io/v1alpha1
kind: User
metadata:
  name: alice
spec:
  auth:
    type: x509        # 必填:目前仅支持 'x509'
    ttl: "72h"        # 可选:默认 2160h(90 天)
    autoRenew: false  # 可选:默认 true
  roles:
    - namespace: "development"
      existingRole: "developer"
    - namespace: "staging"
      existingRole: "viewer"
```

### 集群级权限用户

```yaml
apiVersion: auth.openkube.io/v1alpha1
kind: User
metadata:
  name: bob-admin
spec:
  auth:
    type: x509
    ttl: "2160h"
    autoRenew: true
  clusterRoles:
    - existingClusterRole: "cluster-admin"
```

### 混合权限

```yaml
apiVersion: auth.openkube.io/v1alpha1
kind: User
metadata:
  name: contractor-jane
spec:
  auth:
    type: x509
    ttl: "720h"        # 30 天
    autoRenew: true
    renewBefore: "72h" # 到期前 3 天续期(覆盖 33% 规则)
  roles:
    - namespace: "project-x"
      existingRole: "developer"
    - namespace: "monitoring"
      existingClusterRole: "view"  # 将 ClusterRole 绑定到某一命名空间
  clusterRoles:
    - existingClusterRole: "view"
```

### 获取用户的 Kubeconfig

```bash
kubectl get secret <username>-kubeconfig -n kubeuser \
  -o jsonpath='{.data.config}' | base64 -d > /tmp/kubeconfig

kubectl --kubeconfig /tmp/kubeconfig get pods -n dev
```

### 字段说明

| 字段 | 类型 | 是否必填 | 说明 |
|-------|------|----------|-------------|
| `spec.auth` | `AuthSpec` | **是** | 认证配置 |
| `spec.auth.type` | `string` | **是** | 认证方式 —— 目前仅支持 `x509` |
| `spec.auth.ttl` | `string` | 否 | 证书有效期(默认 `2160h`) |
| `spec.auth.autoRenew` | `boolean` | 否 | 是否启用自动续期(默认 `true`) |
| `spec.auth.renewBefore` | `string` | 否 | 到期前多久开始续期。不能超过 TTL 的 90% |
| `spec.defaultNamespace` | `string` | 否 | 生成的 kubeconfig 上下文所使用的命名空间(默认 `default`)。必须是 DNS-1123 标签,命名空间无需已存在。修改后会直接更新现有 kubeconfig,无需重新签发证书 |
| `spec.email` | `string` | 否 | 自助引导(bootstrap)链接的接收邮箱。为规划中的引导流程预留([#111](https://github.com/openkube-hub/KubeUser/issues/111)),目前设置后不产生任何效果。必须是单个纯 ASCII 地址,例如 `user@example.com`(不允许显示名、引号、空格、IP 字面量或非 ASCII 字符;本地部分必须以字母、数字或 `_` 开头),总长不超过 254 个字符,`@` 之前不超过 64 个字符。删除该字段即可清除。以明文存储,任何能读取 User 对象的人都可以看到。引导流程上线后,能创建或更新 User 的人即可决定该用户凭据链接的发送地址 |
| `spec.roles` | `[]RoleSpec` | 否 | 命名空间级角色绑定 |
| `spec.roles[].namespace` | `string` | 是 | 目标命名空间 |
| `spec.roles[].existingRole` | `string` | 是(或 `existingClusterRole`) | 同命名空间下已存在的 Role |
| `spec.roles[].existingClusterRole` | `string` | 是(或 `existingRole`) | 绑定到该命名空间的 ClusterRole |
| `spec.clusterRoles` | `[]ClusterRoleSpec` | 否 | 集群级角色绑定 |
| `spec.clusterRoles[].existingClusterRole` | `string` | 是 | 已存在的 ClusterRole |

> 每个 `spec.roles[]` 条目中,`existingRole` 与 `existingClusterRole` 必须且只能设置其中一个。

---

## 集群兼容性

KubeUser 通过 Kubernetes CSR API 签发客户端证书,因此集群必须提供一个能签发 `client auth` 证书、且其 CA 被 API server 信任的 signer(默认 `kubernetes.io/kube-apiserver-client`)。

- ✅ 已在 kubeadm、kind、minikube、Kubespray 与 RKE2 上验证;遵循 kubeadm CA 布局的发行版预期均可用。
- ❌ **不支持 Amazon EKS** —— AWS 不签发 client-auth CSR,且无任何配置可绕过。
- ⚠️ GKE、AKS 及其他托管厂商尚未验证;EKS 属于特例而非普遍情况。请先执行
  [预检脚本](docs/cluster-compatibility.md#preflight-check)。

完整兼容性矩阵、预检脚本、EKS 替代方案与自定义 signer 配置,请参阅
**[集群兼容性](docs/cluster-compatibility.md)**。

---

## 配置

### 证书有效期限制

| 限制项 | 值 | 说明 |
|-------|-------|-------|
| 最小 TTL | 24h | 由 Validating Webhook 强制,防止雪崩式续期 |
| 最大 TTL | `8760h`(1 年),由校验 Webhook 强制 | 签名者可能签发更短的证书(`kube-controller-manager --cluster-signing-duration`);KubeUser 会保留该证书并发出 `CertificateTTLCapped` 警告。参见 [Signing Duration Caps](docs/cluster-compatibility.md#signing-duration-caps) |
| 默认 TTL | 2160h(90 天) | 由 Mutating Webhook 应用;可通过 `authDefaults.ttl` 修改 |

### 环境变量

| 变量 | 默认值 | 说明 |
|----------|---------|-------------|
| `KUBERNETES_API_SERVER` | `https://127.0.0.1:6443` | 写入生成的 kubeconfig 中的 API server 地址 |
| `CLUSTER_DOMAIN` | `cluster.local` | 集群 DNS 域名 |
| `KUBEUSER_DEFAULT_TTL` | `2160h` | 默认证书 TTL |
| `KUBEUSER_DEFAULT_AUTORENEW` | `true` | 默认自动续期行为 |
| `KUBEUSER_SIGNER_NAME` | `kubernetes.io/kube-apiserver-client` | CSR signer 名称 |

---

## 示例

开箱即用的入门清单位于 [`examples/`](examples/):

- [`examples/rbac/`](examples/rbac/) —— 一组入门级 `ClusterRole`(viewer、developer、namespace-admin、readonly),用于补足 Kubernetes 自带的 `view`/`edit`/`admin`/`cluster-admin` 覆盖不到的场景。
- [`examples/users/`](examples/users/) —— 常见模式(最小权限、开发者、on-call、多命名空间)的示例 `User` CR。

```bash
kubectl apply -f examples/rbac/
kubectl apply -f examples/users/minimal-viewer.yaml
```

## 文档

- [集群兼容性](docs/cluster-compatibility.md)
- [证书管理](docs/certificate-management.md)
- [自动续期](docs/auto-renewal.md)
- [Webhook 校验](docs/webhook-validation.md)
- [指标参考](docs/metrics.md)
- [访问指标](docs/accessing-metrics.md)
- [发行版验证](docs/release-verification.md)
- [故障排查](docs/troubleshooting.md)

---

## 🤝 贡献

我们欢迎各种形式的贡献 —— Bug 反馈、新功能、文档与测试。

完整的贡献指南(前置条件、本地环境搭建、代码风格、提交规范、测试与 PR 检查清单)请参见 **[CONTRIBUTING.md](./CONTRIBUTING.md)**。

---

## 🏛️ 社区

| 文档 | 说明 |
|----------|-------------|
| [CONTRIBUTING.md](./CONTRIBUTING.md) | 如何参与贡献 |
| [GOVERNANCE.md](./GOVERNANCE.md) | 项目角色、决策与发布流程 |
| [MAINTAINERS.md](./MAINTAINERS.md) | 现任及荣休 Maintainer |
| [SECURITY.md](./SECURITY.md) | 安全漏洞报告方式 |
| [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) | 社区行为准则 |

---

## 许可证

KubeUser 基于 [Apache License 2.0](./LICENSE) 开源。

[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fopenkube-hub%2FKubeUser.svg?type=large&issueType=license)](https://app.fossa.com/projects/git%2Bgithub.com%2Fopenkube-hub%2FKubeUser?ref=badge_large&issueType=license)
