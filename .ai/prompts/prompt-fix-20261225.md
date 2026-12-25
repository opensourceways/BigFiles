# Task Prompt: 修复 PR 门禁 Trivy stdlib CVE（Go toolchain 升级）

**日期**: 2026-12-25 | **类型**: fix | **复杂度**: 低

## 背景

PR 门禁 Trivy 扫描报告 23 个 stdlib CVE，当前版本 1.26.6，涉及修复版本
1.26.9 / 1.26.10 / 1.26.11 / 1.26.12（CVE-2026-111943、CVE-2026-78667 等，
覆盖 crypto/x509、net/http、http2、crypto/tls、mime/multipart、html/template、os）。

## 改动

- [x] `go.mod`: toolchain go1.26.6 → go1.26.12（取所有修复版本的最大值）
- [x] `DockerFile`: `FROM golang:1.26` → `golang:1.26.12`（钉死补丁版本）
- [x] `.github/workflows/workflow-validation.yml`: 3 处 `go-version` → `'1.26.12'`
- [x] `CLAUDE.md`: 技术栈描述 toolchain → 1.26.12
- [x] 修改记录已更新 `.ai/changelog/ai-modifications.md`

## 验收标准

- `go version` 显示 go1.26.12
- `go build ./server/... ./auth/...` 通过
- `go test ./server/... ./auth/... ./batch/... ./config/... ./db/... ./utils/...` 全部通过
- Trivy 门禁重新扫描不再报 stdlib CVE
