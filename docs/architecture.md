# FnVault 架构与数据格式规范

本文档详细说明 FnVault 的核心架构设计、密码学体系、二进制存储格式、压缩策略及灾难恢复原理。

---

## 1. 核心架构：单一逻辑保险库 + 元数据/数据面分离

传统多云备份工具通常把每个云盘视为独立仓库，导致多份快照时间线割裂、本地数据库膨胀、同一份数据重复压缩加密与反复下载。FnVault 采用**单一逻辑保险库（Single Logical Vault）**架构：

- **统一时间线与内容寻址池**：所有存储节点（无论远程 WebDAV 还是本地外置 RAID）存储**字节级完全一致**的加密对象（`config.enc`、`indexes/*.idx`、`snapshots/*.snap`、`packs/x/y/*.pack`）。
- **元数据面（Leader / Primary）**：
  - 同一时刻有且仅有一个节点被指定为**主副本（Primary）**，承担最新快照与索引的权威写入与读取。
  - 切换主副本仅需 **1–3 秒元数据对齐**（自动执行冲突预检，支持 `merge` CRDT 无损并集、`prefer_primary`、`adopt_target` 三种策略），**无需等待数百 GB 数据块复制完成**。
- **数据面（Immutable Pack Pool）**：
  - `.pack` 文件一经写入即**全局不可变**且受 AEAD + Keyed-BLAKE3 强校验。
  - 本地 SQLite 的 `pack_replicas` 表精确追踪每个 `.pack` 位于哪些节点；读取数据块时通过**位置感知路由（`FailoverStorage`）**直达持有该块的在线节点，节点异常时自动透明故障转移。
- **背压式一产多写（同步双写）+ 故障自动熔断 + Read-Once Fan-Out 事后补齐**：
  - 备份过程中，每在内存中打包好一个 64 MiB 加密 `.pack`，即并发推送至主副本及所有启用的健康副本（最多 2 个大块在途背压），自动平分上行带宽并实现 **0 字节云端回读**（避开限速网盘下载瓶颈）；
  - 若某个从副本确认故障（如鉴权失效、空间耗尽或外置盘拔出触发哨兵拦截），自动触发本轮熔断跳过该节点，绝不拖垮主副本及其他健康节点；
  - 事后通过「补齐数据」执行 Read-Once Fan-Out 时，每个缺失大块最多读取一次（优先命中本地磁盘/外置 RAID 或 `/data/pack_cache` LRU 缓存）并并发扇出至所有缺失节点。

---

## 2. 端到端零知识密码学设计

FnVault 所有密码学原语均为开放工业标准（零自造算法）：

1. **主密钥封装（`config.enc`）**：
   - 初始化仓库时生成 256-bit 随机 `MasterKey` 与 256-bit `kdf_salt`。
   - 使用 **Argon2id**（默认 64 MiB 内存、3 轮迭代、4 并发）从用户主密码派生 256-bit `KEK`。
   - 使用 `AES-256-GCM(KEK, wrap_nonce, MasterKey, AAD = repo_id)` 封装 `MasterKey` 后明文 JSON 写入 `config.enc`。
   - 支持后续修改密码仅重新封装 `wrapped_master_key`，无需重加密任何历史数据。
2. **HKDF-SHA256 域隔离派生子密钥**：
   - `pack_base_key`：再按每个 `pack_id` 二次 HKDF 派生出独立的 `pack_key`（**一包一密**）。
   - `meta_key`：专门用于加密 `indexes/*.idx`、`snapshots/*.snap`、`locks/*.lock`。
   - `hash_key`：用于 **Keyed-BLAKE3** 盲化计算 `chunk_id` 与 `file_id`，防止云端通过已知明文哈希进行确认攻击（Confirmation Attack）。

---

## 3. 仓库目录布局（16×16 分片）

```text
<repo_root>/
├── config.enc                    # 主密钥封装信封与仓库参数（JSON）
├── indexes/
│   └── <uuid>.idx                # 加密聚合索引（支持碎片合并为单个紧凑索引）
├── snapshots/
│   └── <YYYYMMDDTHHMMSSZ>_<id>.snap  # 不可变加密快照元数据
├── locks/
│   └── <shared|excl>_<uuid>.lock # 分布式租约锁（自动过期清理）
└── packs/
    ├── 0/0/<64-hex-pack-id>.pack # 16×16 两级十六进制分片目录
    ├── 0/1/...
    └── f/f/...
```

> 16×16 分片（共 256 个叶目录）可确保即使备份数十 TB、数十万个 `.pack`，每个子目录内文件数仍控制在数百个以内，彻底避免网盘和文件系统单目录文件过多导致的列举超时或限速。旧版扁平目录启动时会自动无损迁移至 16×16 布局。

---

## 4. 二进制格式规范

### 4.1 `.pack` 文件格式

每个 `.pack` 默认目标大小 64 MiB，由 **固定明文头 + 连续加密帧流 + 加密自描述 Footer + 8 字节尾标** 组成：

```text
+----------------------------------------------------------------------+
| 1. Pack Header (固定 40 字节，明文)                                   |
|    [0..4]    Magic: "FNVP" (4B)                                      |
|    [4]       Format Version: 1 (1B)                                  |
|    [5..8]    Reserved: 0x00 0x00 0x00 (3B)                           |
|    [8..40]   pack_id: 256-bit 随机 ID (32B)                          |
+----------------------------------------------------------------------+
| 2. Encrypted Chunk Frames (连续拼接，每帧独立 AEAD 加密)              |
|    Frame #seq: AES-256-GCM(pack_key, nonce=seq(LE), AAD, payload)    |
|    • payload = Raw 或 Zstd 压缩后的 Data Chunk / TreeBlob            |
|    • AAD = version(1B) || pack_id(32B) || chunk_id(32B) ||           |
|            blob_type(1B) || compression(1B) ||                       |
|            raw_len(4B LE) || seq(4B LE)                              |
+----------------------------------------------------------------------+
| 3. Encrypted Self-Describing Footer (变长)                           |
|    AES-256-GCM(pack_key, nonce=0xFF×12, AAD="fnvault-v1-footer"+id,  |
|                Zstd(MsgPack(PackFooter)))                            |
|    PackFooter = { version, pack_id, entries: Vec<PackEntry> }        |
+----------------------------------------------------------------------+
| 4. Footer Trailer (固定最后 8 字节，明文)                             |
|    [len-8..len-4]  footer_cipher_len: u32 小端序 (4B)                |
|    [len-4..len]    Footer Magic: "FNVF" (4B)                         |
+----------------------------------------------------------------------+
```

**设计优势**：
- **O(1) HTTP Range 随机读**：WebDAV 流式播放视频拖拽进度条时，查索引后仅拉取单个 `offset..offset+cipher_len` 帧解密校验。
- **自描述灾难恢复**：即使 `indexes/` 全部丢失，每个 `.pack` 尾部都完整记录了自身全部条目，调用 `Repository::rebuild_index_from_packs()` 即可 100% 无损重建全部索引。

### 4.2 元数据信封格式（`.idx` / `.snap` / `.lock`）

```text
+----------------------------------------------------------------------+
| [0..4]    Magic: "FNVM" (4B)                                         |
| [4]       Format Version: 1 (1B)                                     |
| [5..17]   Random Nonce: 96-bit 随机值 (12B)                          |
| [17..]    AES-256-GCM(meta_key, nonce, AAD, Zstd(MsgPack(Payload)))  |
|           • AAD = "fnvault-v1-meta:<kind>:<filename>"                |
+----------------------------------------------------------------------+
```

- **`.idx` (`IndexFile`)**：`{ version, index_id, created_at, packs: Vec<IndexedPack> }`，其中每个 `PackEntry` 记录 `chunk_id`、`blob_type`（`1=Data`, `2=Tree`）、`compression`（`0=None`, `1=Zstd`）、`offset`、`cipher_len`、`raw_len`、`seq`。
- **`.snap` (`Snapshot`)**：记录快照 ID、时间戳、主机名、根目录树 `root_tree`（`Hash32`）以及本次备份统计指标。
- **`TreeBlob`**：以 `BlobType::Tree` 加密打包进 `.pack`，记录目录内文件/子目录/符号链接的权限、大小、修改时间、`file_id` 与有序 `chunks: Vec<ChunkRef>`。

---

## 5. 两级智能压缩策略

为兼顾 NAS 弱 CPU 性能与文本/数据库高压缩比，FnVault 实施**后缀预判 + 文件级压缩熔断**双重策略：

1. **已知不可压缩后缀直跳**：对常见图片（`jpg/heic/png/webp/avif/jxl` 等）、视频（`mp4/mkv/mov/webm/m2ts/ts` 等）、音频（`mp3/aac/flac/opus` 等）、归档及容器格式（`zip/7z/rar/gz/zst/dmg/apk/docx/xlsx/pptx` 等）直接跳过 Zstd，0 CPU 开销。
2. **单块 95% 收益阈值**：对可尝试压缩的块执行 Zstd，仅当压缩后体积严格小于原文 **95%** 时才存为 `CompressionAlgo::Zstd`，否则回退存储原文。
3. **文件级自适应熔断与探测（`FileCompressionPolicy`）**：
   - 对未知后缀大文件（如加密容器、无后缀镜像、扫描件大 PDF），若连续 **2 个新块（8 MiB）** 未达到 95% 压缩收益，立即熔断并跳过后续 **32 块（128 MiB）** 的压缩尝试；
   - 每跳过 128 MiB 轻探 1 块：若仍不可压则继续跳过下一轮 128 MiB；若遇到可压缩区域（例如混合 `.tar` 归档中的文本段）则自动复位并恢复全速压缩。
