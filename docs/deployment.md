# 部署、外置多盘 RAID 与灾难恢复指南

本文档覆盖飞牛 fnOS 图形化部署（x86_64 与 ARM64 通用）、多用户配置、外置多盘 RAID 本地备份目的地接入、OpenList 多云网盘接入，以及 NAS 系统重装后的完整恢复流程。

---

## 1. 标准跨架构 Docker Compose 部署（飞牛图形化）

FnVault 官方镜像 `ghcr.io/pexeer/fnvault:latest` 为 OCI 多架构镜像，自动支持 **`linux/amd64`** 与 **`linux/arm64`**。无论当前使用 x86 NAS 还是未来更换 ARM NAS，均使用完全相同的 `docker-compose.yml`。

> **国内网络拉取提示**：
> - 若已在飞牛部署 Mihomo 代理，可在飞牛 **Docker → 镜像仓库 → 设置 → 代理设置** 中填入 `http://127.0.0.1:7890`（不代理域名填入 `localhost`、`127.0.0.1`、`docker.fnnas.com`），即可直接拉取官方 `ghcr.io/pexeer/fnvault:latest`；
> - 若重装裸机时代理尚未部署，也可临时改用南京大学 GHCR 反代地址 `ghcr.nju.edu.cn/pexeer/fnvault:latest`。

在飞牛 **Docker → Compose → 新增项目** 中粘贴以下配置：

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
      # FnVault 本地状态、配置与缓存目录
      - /vol1/1000/docker/fnvault/data:/data
      # 多用户源数据只读挂载（绝对无法修改源数据）
      - /vol1/1000:/users/user1:ro
      - /vol1/1001:/users/user2:ro
      # 可选：外置多盘 RAID 卷作为本地备份目的地（务必使用 :rslave）
      - /vol2:/backups/vol2:rslave
```

### 关键环境变量说明

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `FNVAULT_CONFIG` | `/data/config.toml` | 配置文件路径 |
| `FNVAULT_UI_ADDR` | `0.0.0.0:8090` | 管理后台监听地址（`network_mode: host` 推荐 `[::]:8090` 双栈） |
| `FNVAULT_WEBDAV_ADDR` | `127.0.0.1:5246` | 对外只读虚拟 WebDAV 网关监听地址 |
| `FNVAULT_SOURCE_ROOT` | `/users` | Web 后台浏览勾选备份源目录的根目录 |
| `FNVAULT_REMOTES_ROOT` | `/backups` | Web 后台浏览选择本地/外置盘备份目标的根目录 |
| `FNVAULT_PASSWORD` | *(空)* | 可选；填写后容器重启自动解锁并拉起只读 WebDAV 与定时备份（不填则需手动网页输入主密码解锁） |

---

## 2. 多用户目录组织

通过将不同飞牛用户的家目录分别只读挂载到 `/users/<用户名>:ro`：
- 容器以默认 `root` 读取只读卷，天然兼容多 UID（如 `1000`、`1001`）文件权限；
- 在 Web 后台「备份源目录」中可展开每个用户目录精细勾选子目录（如 `user1/Photos`、`user1/Video`、`user2`）；
- 备份快照与只读 WebDAV 中自动按 `/latest/user1/...`、`/latest/user2/...` 清晰隔离，互不冲突。

---

## 3. 外置多盘 RAID 作为本地备份目的地（3-2-1 架构推荐）

把外置多盘 RAID 接入飞牛并作为 FnVault 的一个 `local` 存储节点，可以与远端云盘组成标准 **3-2-1 备份架构**：
- **3 份副本**：NAS 主存储 + 外置多盘 RAID + 远端云盘（如百度网盘 / Google Drive）
- **2 种介质**：本地独立硬盘阵列 + 云端存储
- **1 份异地**：云盘异地灾备

### 3.1 硬件与 RAID 选型建议

1. **优先使用飞牛原生软 RAID，慎用廉价多盘硬盘柜硬件 RAID 拨码**：
   - 廉价硬盘柜自带的硬 RAID 主控一旦损坏，硬盘插到其他设备往往无法识别；
   - 使用飞牛「存储管理」对多盘外置柜组标准 Linux 软 RAID（如 2 盘 **RAID 1**、3~4 盘 **RAID 5**），哪怕硬盘柜或 NAS 主板损坏，换任意 Linux 设备都能重组挂载。
2. **供电与接口**：多盘位外置硬盘柜务必使用独立稳压电源，优先接入 10Gbps USB 3.2 Gen2 / eSATA / 雷电口，避免供电不足掉盘。

### 3.2 接入 FnVault 的正确姿势

1. 在 `docker-compose.yml` 中将外置 RAID 存储空间的根目录（例如 `/vol2`）以 **`:rslave`** 挂载到容器的 `/backups/vol2`：
   ```yaml
   - /vol2:/backups/vol2:rslave
   ```
   > **为什么必须加 `:rslave`？** 外置存储卷发生卸载/重新挂载时，`:rslave` 会将宿主机的挂载事件实时传播到容器内，防止容器持有失效挂载句柄。
2. **防掉盘误写爆系统盘（内置 `.fnvault_mount` 挂载哨兵保护）**：
   - FnVault 为本地/外置磁盘节点内置了 **防外置盘掉线误写保护（`guard_unmounted = true`，新增本地节点默认勾选）**；
   - 启用后，FnVault 在读写目录前会检查目标路径是否存在 `config.enc` 或 `.fnvault_mount` 哨兵文件；若外置 RAID 意外断电或拔出导致挂载点变为空目录，系统会**立刻拦截所有读写并报错（0 字节写入系统盘）**；
   - 首次接入全新外置盘目录时，确认磁盘已挂载后在 Web 后台节点卡片点击一次 **「🛡️ 确认磁盘已挂载」** 写入 `.fnvault_mount` 即可。
3. 在 FnVault Web 后台 → **存储节点** → **新增节点**：
   - **类型**：`本机目录 / 远程挂载 (local)`
   - **路径**：`/backups/vol2/fnvault_repo`
   - **防外置盘掉线误写保护（`guard_unmounted`）**：默认开启
   - **本地原子写入（`atomic_upload`）**：默认开启（本地 POSIX 文件系统通过写 `.tmp` + 原子 `rename` 避免意外断电产生半截坏包）
4. **性能红利**：
   - 把外置 RAID 设为 **主副本（Primary）** 时，日常增量备份与 WebDAV 播放均走本机硬盘极速完成，随后后台同步将增量 Pack 扇出推送至各云盘；
   - 即使外置 RAID 仅作为冷备从节点（平时拔线存放，按月插盘同步），FnVault 的 `Read-Once Fan-Out` 在检测到外置 RAID 在线时，也会**自动优先从本机 RAID 读取 Pack** 来修复/补齐其他云盘，节省海量云盘下载流量。

---

## 4. 搭配 OpenList 接入多云盘（含国内外分流）

FnVault 本身保持存储层纯粹（不内置网盘私密 API 与代理逻辑）。推荐在同机部署官方多架构镜像 [OpenList](https://github.com/OpenListTeam/OpenList) 统一将各云盘转为标准 WebDAV：

- 在 OpenList 中为需要代理的海外网盘（如 Google Drive）与直连国内网盘（如百度网盘）配置统一的 `HTTP_PROXY` / `HTTPS_PROXY` + `NO_PROXY` 分流：
  ```yaml
  environment:
    - HTTP_PROXY=http://127.0.0.1:7890
    - HTTPS_PROXY=http://127.0.0.1:7890
    - NO_PROXY=localhost,127.0.0.1,::1,.baidu.com,.baidupcs.com,.bdstatic.com,.aliyuncs.com
  ```
- 在 OpenList 后台确保 WebDAV 账号勾选 **WebDAV 读取 + WebDAV 管理（写入/删除）** 权限；
- 各云盘的 WebDAV 策略均选择 **`本地代理 (native_proxy)`**，避免 302 重定向破坏 WebDAV `PUT` / `Range` 请求；
- 在 FnVault 中分别添加 `http://127.0.0.1:5244/dav/<云盘路径>/fnvault_repo` 作为存储节点即可。

---

## 5. NAS 系统崩溃 / 换机重装后的图形化恢复流程

即使原有飞牛系统盘彻底损坏、甚至更换为全新 ARM/x86 硬件，所有备份数据和目录结构均完整加密保存在云盘或外置 RAID 中：

1. 在新飞牛系统安装 Docker，并（如使用云盘）先通过 Compose 启动 OpenList（或挂上外置 RAID 卷）；
2. 在飞牛 **Docker → Compose** 中新建 `fnvault` 项目，粘贴标准 `docker-compose.yml`（Docker 会自动拉取匹配当前 CPU 架构的 `ghcr.io/pexeer/fnvault:latest`）；
3. 浏览器打开 `http://<新NAS-IP>:8090`：
   - 填入任意一个已有副本的 WebDAV 地址（或外置 RAID 本地路径）与主密码；
   - FnVault 自动检测到远端已存在 `config.enc`，直接解锁并同步索引与快照元数据；
4. 立即生效：
   - 在 Web 后台即可浏览全部历史快照并按需恢复；
   - 在飞牛 **文件管理 → 远程挂载 → WebDAV** 填写 `http://127.0.0.1:5246`，即可把全部历史备份直接挂载为本地目录随时拷贝或在线播放视频。
