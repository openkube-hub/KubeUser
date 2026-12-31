# KubeUser

[![Latest Release](https://img.shields.io/github/v/release/openkube-hub/KubeUser?label=latest%20release&sort=semver)](https://github.com/openkube-hub/KubeUser/releases)
[![Tests](https://github.com/openkube-hub/KubeUser/actions/workflows/test.yml/badge.svg)](https://github.com/openkube-hub/KubeUser/actions/workflows/test.yml)
[![Coverage Status](https://coveralls.io/repos/github/openkube-hub/KubeUser/badge.svg?branch=main)](https://coveralls.io/github/openkube-hub/KubeUser?branch=main)
[![Artifact Hub](https://img.shields.io/endpoint?url=https://artifacthub.io/badge/repository/kubeuser)](https://artifacthub.io/packages/search?repo=kubeuser)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/openkube-hub/KubeUser/badge)](https://scorecard.dev/viewer/?uri=github.com/openkube-hub/KubeUser)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/11871/badge)](https://www.bestpractices.dev/projects/11871)

[English](./README.md) | 简体中文

KubeUser 是一个 Kubernetes Operator,以声明式方式管理用户、客户端证书、RBAC 与 kubeconfig,无需运行外部身份提供商(IdP)。

## 为什么选择 KubeUser

为某人开通集群访问,通常需要手动签发证书、拼装 kubeconfig,并持续维护 RBAC 的一致性。这种方式容易出错、难以审计,也不适合 GitOps。

使用 KubeUser,你只需声明一个 `User` 资源。Operator 会通过 Kubernetes CSR API 获取客户端证书、绑定你列出的角色、生成开箱即用的 kubeconfig Secret,并在证书到期前自动轮换。

它面向自建集群(裸金属、kubeadm、k3s、RKE2、Talos、边缘站点以及气隙环境),适合希望获得 Kubernetes 原生访问控制、又不想运行 IAM 或 OIDC 体系的场景。

> [!IMPORTANT]
> KubeUser 需要集群提供能签发 `client auth` 证书的 signer。原生及自建发行版均满足,**Amazon EKS 不满足**。托管集群请先执行[预检脚本](docs/cluster-compatibility.md#preflight-check)。

## 功能特性

- **声明式用户**:一个 `User` 资源即可得到证书、kubeconfig Secret 和 RBAC 绑定,并提供状态 Conditions、事件以及 `kubectl get users` 输出列。参见[用户指南](docs/user-guide.md)。
- **原生 CSR API**:证书由集群自身的 signer 签发,也可使用 API server 信任的[自定义 signer](docs/cluster-compatibility.md)。
- **自动轮换**:新私钥仅保存在控制器内存中,新的 kubeconfig 通过一次写入完成切换。参见[自动续期](docs/auto-renewal.md)。
- **RBAC 协调**:RoleBinding 与 ClusterRoleBinding 始终与 spec 保持一致。
- **准入 Webhook**:默认值写入 spec,非法的 User 会被拒绝。参见 [Webhook 校验](docs/webhook-validation.md)。
- **高可用**:Leader 选举,Helm 默认部署两个副本。
- **可观测性**:Prometheus 指标、告警规则与 Grafana 仪表盘。参见[指标](docs/metrics.md)。
- **签名发布**:镜像使用 cosign 签名,Helm Chart 使用 PGP 签名。参见[发行版验证](docs/release-verification.md)。

## 快速开始

在通过[预检脚本](docs/cluster-compatibility.md#preflight-check)的集群(原生 Kubernetes、kubeadm、k3s、kind 等)中:

```bash
# 1. 安装 cert-manager(Webhook TLS 所需)
kubectl apply -f https://github.com/cert-manager/cert-manager/releases/download/v1.19.6/cert-manager.yaml
kubectl wait --for=condition=Available deployment --all -n cert-manager --timeout=120s

# 2. 安装 KubeUser(使用当前 kubeconfig 中的 API server 地址)
helm repo add kubeuser https://openkube-hub.github.io/KubeUser
helm install kubeuser kubeuser/kubeuser --wait \
  --namespace kubeuser --create-namespace \
  --set env.KUBERNETES_API_SERVER="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"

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

# 4. 等待证书签发,然后获取 kubeconfig 并使用
kubectl wait --for=jsonpath='{.status.expiryTime}' user/alice --timeout=120s
kubectl get secret alice-kubeconfig -n kubeuser \
  -o jsonpath='{.data.config}' | base64 -d > alice.kubeconfig
kubectl --kubeconfig alice.kubeconfig get pods -A
```

下一步:生产环境部署请参阅[安装](docs/installation.md),更多示例请参阅[用户指南](docs/user-guide.md)。

## 工作原理

```
   User CR ──► 准入 Webhook ──► User 控制器 ──┬──► CSR API(证书)
               (默认值、校验)   (Reconcile)   ├──► Secret(kubeconfig)
                                              └──► RoleBinding / ClusterRoleBinding
```

删除 User 会立即移除其绑定和 Secret,但已签发的证书在过期前仍然有效。完整说明请参阅[架构](docs/architecture.md)。

## 文档

所有文档的索引见 [docs/README.md](docs/README.md)(英文)。常用页面:

- [安装](docs/installation.md)
- [用户指南](docs/user-guide.md)
- [User API 参考](docs/reference/user-api.md)
- [配置](docs/configuration.md)
- [集群兼容性](docs/cluster-compatibility.md)
- [故障排查](docs/troubleshooting.md)

## 路线图

规划中的工作(例如自助式 `kubeuser` CLI)见 [ROADMAP.md](./ROADMAP.md)。

## 社区与贡献

我们欢迎各种形式的贡献:Bug 反馈、新功能、文档与测试。

| 文档 | 说明 |
|---|---|
| [CONTRIBUTING.md](./CONTRIBUTING.md) | 本地环境搭建、代码风格、提交规范、测试与 PR 检查清单 |
| [GOVERNANCE.md](./GOVERNANCE.md) | 项目角色、决策与发布流程 |
| [MAINTAINERS.md](./MAINTAINERS.md) | 现任及荣休 Maintainer |
| [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) | 社区行为准则 |

正在使用 KubeUser?欢迎在 [#122](https://github.com/openkube-hub/KubeUser/issues/122) 留言。

## 安全

报告安全漏洞请遵循 [SECURITY.md](./SECURITY.md),请勿创建公开 issue。

## 许可证

KubeUser 基于 [Apache License 2.0](./LICENSE) 开源。

[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2Fopenkube-hub%2FKubeUser.svg?type=large&issueType=license)](https://app.fossa.com/projects/git%2Bgithub.com%2Fopenkube-hub%2FKubeUser?ref=badge_large&issueType=license)
