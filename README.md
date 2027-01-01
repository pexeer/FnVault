# FnVault

**面向 NAS（飞牛 fnOS 等）的零知识加密、聚合去重、多云/本地混合冗余增量备份系统（Rust）**

FnVault 采用**单一逻辑保险库 + 元数据/数据面分离**架构，把 NAS 中多用户的海量文件分块、智能压缩、端到端加密并聚合成 64 MiB 高熵 `.pack` 大块，同时支持同步到**远程 WebDAV 网盘**与**本地外置 RAID 磁盘目录**，并内置**主密码保护的 Web 管理后台**与**只读虚拟 WebDAV 时光机网关**。

[![Multi-Arch](https://img.shields.io/badge/arch-linux%2Famd64%20%7C%20linux%2Farm64-blue)](https://github.com/pexeer/FnVault/pkgs/container/fnvault)
[![License](https://img.shields.io/badge/license-MIT-green)](#license)

---

## 核心特性

- **零知识端到端加密 & 灾难级独立恢复**
  - Argon2id 派生 KEK 解封 256-bit Master Key，HKDF-SHA256 隔离数据/元数据/去重子密钥，AES-256-GCM 逐帧 AEAD 认证加密，Keyed-BLAKE3 盲化去重。
  - 云端/外置盘仅见随机十六进制 64 MiB 加密大块（16×16 分片目录），不泄露文件名、目录结构与大小分布。
  - 即使整台 NAS 物理销毁，在任意新设备（x86 或 ARM）拉起容器并输入主密码即可完整挂载与恢复全部历史快照；哪怕 `.idx` 索引全部丢失，仍可通过每个 `.pack` 尾部的加密自描述 Footer 100% 无损重建。

- **单一逻辑保险库 + 多云/本地 3-2-1 混合冗余**
  - **存储抽象纯粹**：只关心 **远程 WebDAV (`webdav`)** 与 **本机/外置盘目录 (`local`)**，不耦合任何代理或网盘客户端（可自由搭配 OpenList、rclone 或外置多盘 RAID 卷）。
  - **元数据/数据面分离**：所有节点共享同一份快照时间线与不可变 Pack 池；切换主副本只需 1–3 秒元数据对齐（含冲突预检与 CRDT 无损合并），无需等待几百 GB 数据搬迁。
  - **Read-Once Fan-Out + 本地 LRU Pack 缓存**：多节点同步时每个缺失大块最多读取一次并并发扇出写入其他缺失节点，且**自动优先从本机 RAID 目录读取**，最大限度节省云盘流量与请求数。
  - **位置感知容灾读取**：读取数据块自动路由至持有该块的在线节点，故障时透明切换。

- **高性能增量扫描、两级去重与智能压缩**
  - 本地 SQLite `stat_cache` 实现未修改文件零磁盘读取秒跳过；支持文件级去重（移动/重命名 0 上传）与 4 MiB 块级去重。
  - **两级智能压缩**：50+ 种常见已压缩图片/视频/音频/压缩包后缀直接跳过 Zstd；对未知后缀大文件启用**文件级压缩熔断**（连续 2 块压缩率低于 5% 即跳过后续 32 块/128 MiB，再定期轻探 1 块以兼顾混合 `.tar` 归档）。
  - 支持任务实时进度与预估剩余时间、0.2 秒优雅取消（自动保留已上传 Checkpoint 断点）、碎片索引一键/自动合并、本地缓存离线登录后台。

- **多用户隔离备份 & 只读虚拟 WebDAV 时光机**
  - 支持按用户目录（`/users/alice`、`/users/bob`）只读挂载并分目录归档到同一保险库。
  - 内置只读 WebDAV 服务（默认 `127.0.0.1:5246`），暴露 `/latest` 与 `/snapshots/<时间>`，支持 HTTP `Range` 按块解密流式播放视频与两级 LRU 缓存，可直接挂回飞牛「文件管理 → 远程挂载」。

---

## 架构概览

```text
+-------------------------------------------------------------------+
|  NAS 用户源数据（只读挂载 :ro）                                      |
|  /users/user1  /users/user2  ...                                  |
+------------------------------+------------------------------------+
                               | 增量扫描 / 去重 / 智能压缩 / 64MiB AEAD Pack
                               v
+-------------------------------------------------------------------+
|                         FnVault 容器                              |
|  • Web 管理主界面 (:8090)        • 只读虚拟 WebDAV 时光机 (:5246)  |
|  • 本地 SQLite 索引 & stat_cache • 有界 LRU Pack/Chunk 缓存 (/data)|
+---------------+-------------------------------+-------------------+
                | Read-Once Fan-Out + 位置感知容灾|
                v                               v
   +-------------------------+     +----------------------------+
   | 本地外置多盘 RAID (`local`) |   | 远程云盘网关 (`webdav`)      |
   | /backups/ext_raid/...   |     | OpenList / rclone / 任意DAV |
   | • 毫秒级读写 / 冷备保险箱 |     | • 百度网盘 / Google Drive 等 |
   +-------------------------+     +----------------------------+
```

---

## 快速开始（Docker Compose，自动适配 x86 / ARM）

镜像托管在 GitHub Container Registry，每次发布自动包含 `linux/amd64` 与 `linux/arm64` 双架构：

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
      - FNVAULT_REMOTES_ROOT=/backups
    volumes:
      # 本地配置、SQLite 状态库与缓存目录
      - ./data:/data
      # 按用户目录只读挂载源数据（可按需增删用户）
      - /vol1/1000:/users/user1:ro
      # - /vol1/1001:/users/user2:ro
      # 可选：挂载外置多盘 RAID 存储卷作为本地备份目的地（务必使用 :rslave）
      # - /vol2:/backups/vol2:rslave
```

启动后访问 `http://<NAS-IP>:8090`，输入主密码完成初始化或接入已有加密仓库即可。完整配置模板见 [`deploy/docker-compose.yml`](deploy/docker-compose.yml) 与 [`config.example.toml`](config.example.toml)。

---

## 详细文档

- **[架构与二进制格式规范 (`docs/architecture.md`)](docs/architecture.md)** — 单一逻辑保险库设计、加密密钥体系、`.pack` / `.idx` / `.snap` 字节级格式、`.idx` 丢失灾备重建与智能压缩熔断机制
- **[部署、外置 RAID 与灾难恢复指南 (`docs/deployment.md`)](docs/deployment.md)** — 飞牛 fnOS 图形化部署（x86/ARM 通用）、多用户配置、外置多盘 RAID 接入与 3-2-1 架构实践、搭配 OpenList 多云接入、重装 NAS 零数据丢失恢复流程
- **[日常运维与故障排查手册 (`docs/operations.md`)](docs/operations.md)** — 主副本秒级切换与冲突解决、多节点同步补齐、外置冷备盘插拔工作流、碎片索引合并、WebDAV 挂载与离线登录排查

---

## 本地开发与构建

```bash
# 运行全部单元测试与端到端测试
cargo test --locked

# 本地构建多架构镜像
docker buildx build --platform linux/amd64,linux/arm64 -t fnvault:dev .
```

## License

MIT
