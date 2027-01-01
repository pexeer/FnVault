# FnVault — 加密聚合多云增量备份系统 (Rust)

专为 NAS（如飞牛 fnOS）与云盘 WebDAV / 本地挂载存储设计的高性能**加密、聚合、去重增量备份系统**。内置**主密码保护的 Web 配置管理界面**与**只读虚拟 WebDAV 时光机网关**，采用多架构 Docker 镜像（`linux/amd64` + `linux/arm64`），支持跨架构（x86 / ARM）一键部署与灾难恢复。

---

## 核心特性

- **零知识端到端加密 + 统一主密码**
  - Argon2id 派生 KEK 解封 256-bit Master Key，AES-256-GCM 认证加密 + HKDF 子密钥隔离 + Keyed-BLAKE3 盲化去重哈希。
  - 所有元数据与数据块全部加密存入云端；即使整台 NAS 销毁，在新机器拉起 FnVault 并输入主密码即可完整挂载与恢复全部历史快照。
  - 支持本地加密缓存离线登录后台，主云盘临时断网时仍可查看日志、修改配置或切换主副本。

- **单一逻辑保险库 + 元数据/数据面分离（多云冗余）**
  - 存储抽象纯粹：只关心 **远程 WebDAV** 与 **本机/挂载目录**（可自由搭配 OpenList、rclone 等网关接入任意网盘）。
  - 所有存储节点共享同一份快照时间线与内容寻址 Pack 池，支持 **秒级切换主副本**（含冲突预检与 CRDT 无损合并）。
  - **Read-Once Fan-Out + 本地 LRU Pack 缓存**：多云同步时每个缺失大块最多读取一次并并发扇出写入其他缺失节点，大幅减少云盘读写开销。
  - **位置感知透明容灾**：读取数据块自动路由至持有该块的节点并在故障时无缝切换。

- **远端聚合打包与极速增量去重**
  - 小文件自动聚合、大文件按 4 MiB 分块写入 64 MiB 高熵加密 `.pack` 大块（16×16 分片目录，避免单目录文件过多限速），自适应 Zstd 压缩跳过已压缩媒体格式。
  - 本地 SQLite `stat_cache` 实现未修改文件零磁盘读取秒跳过，支持文件级去重、块级去重、中断 Checkpoint 续传、碎片索引自动合并与任务实时进度/优雅取消。

- **多用户隔离备份 & 只读虚拟 WebDAV 时光机**
  - 支持按用户目录（如 `/users/alice`、`/users/bob`）只读挂载并分目录归档到同一保险库。
  - 内置只读 WebDAV 服务（默认 `127.0.0.1:5246`），暴露 `/latest` 与 `/snapshots/<时间>`，支持 HTTP `Range` 按块解密流畅播放视频，可直接挂回 NAS 文件管理。

---

## 快速部署（Docker Compose，自动适配 x86 / ARM）

参考 [`deploy/docker-compose.yml`](deploy/docker-compose.yml)：

```yaml
services:
  fnvault:
    image: ghcr.io/pexeer/fnvault:latest
    container_name: fnvault
    restart: unless-stopped
    network_mode: host
    environment:
      - TZ=Asia/Shanghai
      - RUST_LOG=info
      - FNVAULT_CONFIG=/data/config.toml
      - FNVAULT_UI_ADDR=[::]:8090
      - FNVAULT_WEBDAV_ADDR=127.0.0.1:5246
      - FNVAULT_SOURCE_ROOT=/users
    volumes:
      - ./data:/data
      - /vol1/1000:/users/user1:ro
      # 可按需添加更多用户（均为只读挂载）
      # - /vol1/1001:/users/user2:ro
```

启动后访问 `http://<NAS-IP>:8090` 完成初始化或接入已有云端仓库。

---

## 自动多架构构建（GHCR + 阿里云 ACR 双推）

仓库内置 [`.github/workflows/docker-publish.yml`](.github/workflows/docker-publish.yml)，每次推送 `main` 或打 `v*` 标签时自动：
1. 运行 `cargo test --locked` 全量单元测试与端到端测试；
2. 交叉编译并发布 `linux/amd64` + `linux/arm64` 多架构镜像至 **GitHub Container Registry (`ghcr.io/pexeer/fnvault`)**；
3. 若在 GitHub 仓库 `Settings → Secrets and variables → Actions` 中配置了以下 4 个 Secrets，则**自动同步双推**至阿里云容器镜像服务（ACR 个人版，国内裸机直连拉取）：

| Secret 名称 | 说明 | 示例 |
|---|---|---|
| `ACR_REGISTRY` | 阿里云 ACR 域名 | `registry.cn-hangzhou.aliyuncs.com` |
| `ACR_NAMESPACE` | 命名空间 | `my-namespace` |
| `ACR_USERNAME` | 阿里云镜像服务登录账号 | `your_aliyun_account` |
| `ACR_PASSWORD` | 阿里云镜像服务固定密码 | `******` |

### 扩展更多 CPU 架构

如需在未来支持新架构（例如 `linux/arm/v7`、`linux/riscv64`），仅需修改 `.github/workflows/docker-publish.yml` 中的 `PLATFORMS` 与 `Dockerfile` 中对应工具链即可，部署侧 `docker-compose.yml` 无需修改。

---

## 本地开发与测试

```bash
cargo test --locked
```

## License

MIT
