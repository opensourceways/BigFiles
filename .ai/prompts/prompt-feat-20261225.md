# Prompt: github batch 接口白名单通过时允许匿名下载

**类型**: feat
**日期**: 2026-12-25

## 需求描述

`/github/{owner}/{repo}/objects/batch`（`handleGithubBatch`）对所有 operation（含
download）无条件调用 `dealWithGithubAuthError`，无凭据时返回 `401 +
LFS-Authenticate: Basic`，导致 Git LFS 客户端下载时弹出用户名/密码提示。而 Gitee
路由（`handleBatch`）仅在 `upload` 或白名单校验失败时才鉴权，download 匿名放行。
要求在 `handleGithubBatch` 中模仿 Gitee 逻辑，消除 github 平台下载时的凭据弹窗。

## 实现方案

1. `server/server.go` 新增包级函数变量 `checkGithubWhitelist`（封装
   `auth.CheckGithubRepoOwner` 只返回 error，同时解决其返回未导出类型
   `githubRepo` 导致跨包无法 mock 的问题）
2. `handleGithubBatch` 将无条件鉴权改为：
   `if err := checkGithubWhitelist(userInRepo); req.Operation == "upload" || err != nil`
   才进入 `dealWithGithubAuthError`，与 `handleBatch` Gitee 分支逻辑一致
3. `server/server_test.go` 新增 3 个测试覆盖：
   - 白名单通过 + 无凭据 download → 200（auth hook 未被调用、无 LFS-Authenticate 头）
   - upload 无凭据 → 401（鉴权仍强制）
   - 白名单拒绝 + 无凭据 download → 401（鉴权仍强制）

## 验收标准

- `go build ./server/... ./auth/...` 通过
- `go test ./server/... ./auth/... ./batch/... ./config/... ./db/... ./utils/...` 全部通过
- 带凭据请求行为不变（upload / 白名单失败路径仍走 `dealWithGithubAuthError`）
