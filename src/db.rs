use crate::error::{Result, VaultError};
use crate::types::{ChunkRef, Hash32, IndexedPack, PackEntry, Snapshot, TreeBlob};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct StatCacheRecord {
    pub dev: u64,
    pub inode: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: u32,
    pub ctime_sec: i64,
    pub ctime_nsec: u32,
    pub file_id: Hash32,
    pub chunks: Vec<ChunkRef>,
}

#[derive(Debug, Clone)]
pub struct ChunkLocation {
    pub pack_id: Hash32,
    pub entry: PackEntry,
}

#[derive(Debug, Clone)]
pub struct DbStats {
    pub total_packs: u64,
    pub total_chunks: u64,
    pub total_file_dedup: u64,
    pub total_snapshots: u64,
    pub total_raw_bytes: u64,
    pub total_stored_bytes: u64,
}

pub struct StateDb {
    conn: Mutex<Connection>,
}

impl StateDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -16000;

             CREATE TABLE IF NOT EXISTS stat_cache (
                 source_name TEXT NOT NULL,
                 rel_path    TEXT NOT NULL,
                 dev         INTEGER NOT NULL,
                 inode       INTEGER NOT NULL,
                 size        INTEGER NOT NULL,
                 mtime_sec   INTEGER NOT NULL,
                 mtime_nsec  INTEGER NOT NULL,
                 ctime_sec   INTEGER NOT NULL,
                 ctime_nsec  INTEGER NOT NULL,
                 file_id     BLOB NOT NULL,
                 chunks_blob BLOB NOT NULL,
                 PRIMARY KEY (source_name, rel_path)
             );

             CREATE TABLE IF NOT EXISTS file_dedup (
                 file_id     BLOB PRIMARY KEY,
                 size        INTEGER NOT NULL,
                 chunks_blob BLOB NOT NULL
             );

             CREATE TABLE IF NOT EXISTS packs (
                 pack_id     BLOB PRIMARY KEY,
                 total_size  INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS chunks (
                 chunk_id    BLOB PRIMARY KEY,
                 pack_id     BLOB NOT NULL,
                 blob_type   INTEGER NOT NULL,
                 compression INTEGER NOT NULL,
                 offset      INTEGER NOT NULL,
                 cipher_len  INTEGER NOT NULL,
                 raw_len     INTEGER NOT NULL,
                 seq         INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_chunks_pack ON chunks(pack_id);

             CREATE TABLE IF NOT EXISTS applied_indexes (
                 index_name  TEXT PRIMARY KEY,
                 applied_at  INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS snapshots (
                 snap_id       TEXT PRIMARY KEY,
                 filename      TEXT NOT NULL,
                 created_at    INTEGER NOT NULL,
                 created_at_ms INTEGER NOT NULL DEFAULT 0,
                 root_tree     BLOB NOT NULL,
                 meta_blob     BLOB NOT NULL
             );

             CREATE TABLE IF NOT EXISTS tree_cache (
                 chunk_id    BLOB PRIMARY KEY,
                 tree_blob   BLOB NOT NULL
             );

             CREATE TABLE IF NOT EXISTS mirror_synced (
                 target_id   TEXT NOT NULL,
                 rel_path    TEXT NOT NULL,
                 size        INTEGER NOT NULL,
                 synced_at   INTEGER NOT NULL,
                 PRIMARY KEY (target_id, rel_path)
             );
             CREATE INDEX IF NOT EXISTS idx_mirror_target ON mirror_synced(target_id);",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn get_stat_cache(&self, source_name: &str, rel_path: &str) -> Result<Option<StatCacheRecord>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT dev, inode, size, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, file_id, chunks_blob
                 FROM stat_cache WHERE source_name = ?1 AND rel_path = ?2",
                params![source_name, rel_path],
                |r| {
                    let file_id_vec: Vec<u8> = r.get(7)?;
                    let chunks_blob: Vec<u8> = r.get(8)?;
                    Ok((
                        r.get::<_, i64>(0)? as u64,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                        r.get::<_, i64>(3)?,
                        r.get::<_, u32>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, u32>(6)?,
                        file_id_vec,
                        chunks_blob,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((dev, inode, size, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, fid_vec, cblob)) => {
                if fid_vec.len() != 32 {
                    return Ok(None);
                }
                let mut file_id = [0u8; 32];
                file_id.copy_from_slice(&fid_vec);
                let chunks: Vec<ChunkRef> = rmp_serde::from_slice(&cblob)
                    .map_err(|e| VaultError::Serialize(format!("decode stat chunks: {}", e)))?;
                Ok(Some(StatCacheRecord {
                    dev,
                    inode,
                    size,
                    mtime_sec,
                    mtime_nsec,
                    ctime_sec,
                    ctime_nsec,
                    file_id,
                    chunks,
                }))
            }
        }
    }

    pub fn upsert_stat_cache(
        &self,
        source_name: &str,
        rel_path: &str,
        rec: &StatCacheRecord,
    ) -> Result<()> {
        let chunks_blob = rmp_serde::to_vec(&rec.chunks)
            .map_err(|e| VaultError::Serialize(format!("encode stat chunks: {}", e)))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO stat_cache
             (source_name, rel_path, dev, inode, size, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, file_id, chunks_blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                source_name,
                rel_path,
                rec.dev as i64,
                rec.inode as i64,
                rec.size as i64,
                rec.mtime_sec,
                rec.mtime_nsec,
                rec.ctime_sec,
                rec.ctime_nsec,
                rec.file_id.as_slice(),
                chunks_blob,
            ],
        )?;
        Ok(())
    }

    pub fn get_file_dedup(&self, file_id: &Hash32) -> Result<Option<Vec<ChunkRef>>> {
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT chunks_blob FROM file_dedup WHERE file_id = ?1",
                params![file_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match blob {
            None => Ok(None),
            Some(b) => {
                let chunks: Vec<ChunkRef> = rmp_serde::from_slice(&b)
                    .map_err(|e| VaultError::Serialize(format!("decode file_dedup: {}", e)))?;
                Ok(Some(chunks))
            }
        }
    }

    pub fn upsert_file_dedup(&self, file_id: &Hash32, size: u64, chunks: &[ChunkRef]) -> Result<()> {
        let blob = rmp_serde::to_vec(chunks)
            .map_err(|e| VaultError::Serialize(format!("encode file_dedup: {}", e)))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO file_dedup (file_id, size, chunks_blob) VALUES (?1, ?2, ?3)",
            params![file_id.as_slice(), size as i64, blob],
        )?;
        Ok(())
    }

    pub fn has_chunk(&self, chunk_id: &Hash32) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let exists: Option<i32> = conn
            .query_row(
                "SELECT 1 FROM chunks WHERE chunk_id = ?1",
                params![chunk_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(exists.is_some())
    }

    pub fn all_chunks_exist(&self, chunks: &[ChunkRef]) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare_cached("SELECT 1 FROM chunks WHERE chunk_id = ?1")?;
        for c in chunks {
            let exists: Option<i32> = stmt
                .query_row(params![c.chunk_id.as_slice()], |r| r.get(0))
                .optional()?;
            if exists.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn get_chunk_location(&self, chunk_id: &Hash32) -> Result<Option<ChunkLocation>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT pack_id, blob_type, compression, offset, cipher_len, raw_len, seq
                 FROM chunks WHERE chunk_id = ?1",
                params![chunk_id.as_slice()],
                |r| {
                    let pack_vec: Vec<u8> = r.get(0)?;
                    Ok((
                        pack_vec,
                        r.get::<_, u8>(1)?,
                        r.get::<_, u8>(2)?,
                        r.get::<_, i64>(3)? as u64,
                        r.get::<_, u32>(4)?,
                        r.get::<_, u32>(5)?,
                        r.get::<_, u32>(6)?,
                    ))
                },
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((pack_vec, blob_type, compression, offset, cipher_len, raw_len, seq)) => {
                if pack_vec.len() != 32 {
                    return Ok(None);
                }
                let mut pack_id = [0u8; 32];
                pack_id.copy_from_slice(&pack_vec);
                Ok(Some(ChunkLocation {
                    pack_id,
                    entry: PackEntry {
                        chunk_id: *chunk_id,
                        blob_type,
                        compression,
                        offset,
                        cipher_len,
                        raw_len,
                        seq,
                    },
                }))
            }
        }
    }

    pub fn insert_indexed_packs(&self, packs: &[IndexedPack]) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        {
            let mut pack_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO packs (pack_id, total_size) VALUES (?1, ?2)",
            )?;
            let mut chunk_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO chunks
                 (chunk_id, pack_id, blob_type, compression, offset, cipher_len, raw_len, seq)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for p in packs {
                pack_stmt.execute(params![p.pack_id.as_slice(), p.total_size as i64])?;
                for e in &p.entries {
                    chunk_stmt.execute(params![
                        e.chunk_id.as_slice(),
                        p.pack_id.as_slice(),
                        e.blob_type,
                        e.compression,
                        e.offset as i64,
                        e.cipher_len,
                        e.raw_len,
                        e.seq,
                    ])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn mark_index_applied(&self, index_name: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO applied_indexes (index_name, applied_at) VALUES (?1, ?2)",
            params![index_name, chrono::Utc::now().timestamp()],
        )?;
        Ok(())
    }

    pub fn list_applied_indexes(&self) -> Result<HashSet<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT index_name FROM applied_indexes")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = HashSet::new();
        for r in rows {
            out.insert(r?);
        }
        Ok(out)
    }

    pub fn upsert_snapshot(&self, filename: &str, snap: &Snapshot) -> Result<()> {
        let meta_blob = rmp_serde::to_vec(snap)
            .map_err(|e| VaultError::Serialize(format!("encode snapshot: {}", e)))?;
        let conn = self.conn.lock().unwrap();
        let ms = if snap.created_at_ms > 0 {
            snap.created_at_ms
        } else {
            snap.created_at * 1000
        };
        conn.execute(
            "INSERT OR REPLACE INTO snapshots (snap_id, filename, created_at, created_at_ms, root_tree, meta_blob)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                snap.id,
                filename,
                snap.created_at,
                ms,
                snap.root_tree.as_slice(),
                meta_blob,
            ],
        )?;
        Ok(())
    }

    pub fn list_snapshots(&self) -> Result<Vec<(String, Snapshot)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT filename, meta_blob FROM snapshots ORDER BY created_at_ms DESC, created_at DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        let mut out = Vec::new();
        for r in rows {
            let (fname, blob) = r?;
            let snap: Snapshot = rmp_serde::from_slice(&blob)
                .map_err(|e| VaultError::Serialize(format!("decode snapshot: {}", e)))?;
            out.push((fname, snap));
        }
        Ok(out)
    }

    pub fn delete_snapshot_record(&self, snap_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute("DELETE FROM snapshots WHERE snap_id = ?1", params![snap_id])?;
        Ok(())
    }

    pub fn get_cached_tree(&self, chunk_id: &Hash32) -> Result<Option<TreeBlob>> {
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row(
                "SELECT tree_blob FROM tree_cache WHERE chunk_id = ?1",
                params![chunk_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match blob {
            None => Ok(None),
            Some(b) => {
                let tree: TreeBlob = rmp_serde::from_slice(&b)
                    .map_err(|e| VaultError::Serialize(format!("decode tree cache: {}", e)))?;
                Ok(Some(tree))
            }
        }
    }

    pub fn put_cached_tree(&self, chunk_id: &Hash32, tree: &TreeBlob) -> Result<()> {
        let blob = rmp_serde::to_vec(tree)
            .map_err(|e| VaultError::Serialize(format!("encode tree cache: {}", e)))?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO tree_cache (chunk_id, tree_blob) VALUES (?1, ?2)",
            params![chunk_id.as_slice(), blob],
        )?;
        Ok(())
    }

    pub fn list_all_packs_with_entries(&self) -> Result<Vec<IndexedPack>> {
        let conn = self.conn.lock().unwrap();
        let mut p_stmt = conn.prepare("SELECT pack_id, total_size FROM packs")?;
        let packs_raw: Vec<(Hash32, u64)> = p_stmt
            .query_map([], |r| {
                let pv: Vec<u8> = r.get(0)?;
                let mut pid = [0u8; 32];
                pid.copy_from_slice(&pv);
                Ok((pid, r.get::<_, i64>(1)? as u64))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;

        let mut c_stmt = conn.prepare(
            "SELECT chunk_id, blob_type, compression, offset, cipher_len, raw_len, seq
             FROM chunks WHERE pack_id = ?1 ORDER BY seq ASC",
        )?;
        let mut out = Vec::with_capacity(packs_raw.len());
        for (pack_id, total_size) in packs_raw {
            let entries = c_stmt
                .query_map(params![pack_id.as_slice()], |r| {
                    let cv: Vec<u8> = r.get(0)?;
                    let mut cid = [0u8; 32];
                    cid.copy_from_slice(&cv);
                    Ok(PackEntry {
                        chunk_id: cid,
                        blob_type: r.get(1)?,
                        compression: r.get(2)?,
                        offset: r.get::<_, i64>(3)? as u64,
                        cipher_len: r.get(4)?,
                        raw_len: r.get(5)?,
                        seq: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            out.push(IndexedPack {
                pack_id,
                total_size,
                entries,
            });
        }
        Ok(out)
    }

    pub fn clear_index_tables(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "DELETE FROM chunks;
             DELETE FROM packs;
             DELETE FROM applied_indexes;
             DELETE FROM snapshots;
             DELETE FROM tree_cache;
             DELETE FROM file_dedup;",
        )?;
        Ok(())
    }

    pub fn delete_packs_and_chunks(&self, pack_ids: &[Hash32]) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        {
            let mut dc = tx.prepare_cached("DELETE FROM chunks WHERE pack_id = ?1")?;
            let mut dp = tx.prepare_cached("DELETE FROM packs WHERE pack_id = ?1")?;
            for pid in pack_ids {
                dc.execute(params![pid.as_slice()])?;
                dp.execute(params![pid.as_slice()])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_stats(&self) -> Result<DbStats> {
        let conn = self.conn.lock().unwrap();
        let total_packs: u64 = conn.query_row("SELECT COUNT(*) FROM packs", [], |r| r.get::<_, i64>(0))? as u64;
        let total_chunks: u64 = conn.query_row("SELECT COUNT(*) FROM chunks", [], |r| r.get::<_, i64>(0))? as u64;
        let total_file_dedup: u64 = conn.query_row("SELECT COUNT(*) FROM file_dedup", [], |r| r.get::<_, i64>(0))? as u64;
        let total_snapshots: u64 = conn.query_row("SELECT COUNT(*) FROM snapshots", [], |r| r.get::<_, i64>(0))? as u64;
        let total_raw_bytes: u64 = conn.query_row("SELECT COALESCE(SUM(raw_len), 0) FROM chunks", [], |r| r.get::<_, i64>(0))? as u64;
        let total_stored_bytes: u64 = conn.query_row("SELECT COALESCE(SUM(total_size), 0) FROM packs", [], |r| r.get::<_, i64>(0))? as u64;
        Ok(DbStats {
            total_packs,
            total_chunks,
            total_file_dedup,
            total_snapshots,
            total_raw_bytes,
            total_stored_bytes,
        })
    }

    pub fn mark_mirror_synced(&self, target_id: &str, rel_path: &str, size: u64) -> Result<()> {
        let now = chrono::Utc::now().timestamp();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO mirror_synced (target_id, rel_path, size, synced_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![target_id, rel_path, size as i64, now],
        )?;
        Ok(())
    }

    pub fn unmark_mirror_paths(&self, target_id: &str, rel_paths: &[String]) -> Result<()> {
        if rel_paths.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "DELETE FROM mirror_synced WHERE target_id = ?1 AND rel_path = ?2",
            )?;
            for p in rel_paths {
                stmt.execute(params![target_id, p])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_mirror_synced(&self, target_id: &str) -> Result<HashSet<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT rel_path FROM mirror_synced WHERE target_id = ?1")?;
        let rows = stmt
            .query_map(params![target_id], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<HashSet<_>, _>>()?;
        Ok(rows)
    }

    pub fn count_mirror_synced_packs(&self, target_id: &str) -> Result<u64> {
        let conn = self.conn.lock().unwrap();
        let cnt: i64 = conn.query_row(
            "SELECT COUNT(*) FROM mirror_synced WHERE target_id = ?1 AND rel_path LIKE 'packs/%'",
            params![target_id],
            |r| r.get(0),
        )?;
        Ok(cnt as u64)
    }

    /// Counts how many currently LIVE packs (present in `packs` table) are held by `target_id`.
    pub fn count_live_packs_on_target(&self, target_id: &str) -> Result<u64> {
        let live = self.list_all_packs_with_entries()?;
        let synced = self.list_mirror_synced(target_id)?;
        let count = live
            .iter()
            .filter(|p| synced.contains(&crate::repo::pack_rel_path(&p.pack_id)))
            .count();
        Ok(count as u64)
    }

    /// Returns all `target_id`s currently recorded as holding `rel_path`.
    pub fn targets_holding_path(&self, rel_path: &str) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT target_id FROM mirror_synced WHERE rel_path = ?1")?;
        let rows = stmt
            .query_map(params![rel_path], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// On first upgrade from legacy DB (where `packs` has data but `mirror_synced` has 0 pack records),
    /// seeds `primary_id` as the initial holder of all existing live packs.
    pub fn seed_primary_packs_if_untracked(&self, primary_id: &str) -> Result<usize> {
        let total_tracked: i64 = {
            let conn = self.conn.lock().unwrap();
            conn.query_row(
                "SELECT COUNT(*) FROM mirror_synced WHERE rel_path LIKE 'packs/%'",
                [],
                |r| r.get(0),
            )?
        };
        if total_tracked > 0 {
            return Ok(0);
        }
        let packs = self.list_all_packs_with_entries()?;
        if packs.is_empty() {
            return Ok(0);
        }
        self.seed_mirror_synced_from_live_packs(primary_id)?;
        Ok(packs.len())
    }

    pub fn clear_mirror_synced(&self, target_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM mirror_synced WHERE target_id = ?1",
            params![target_id],
        )?;
        Ok(())
    }

    /// Marks all currently indexed live packs as synced for `target_id` (used when demoting an up-to-date Primary to Mirror).
    pub fn seed_mirror_synced_from_live_packs(&self, target_id: &str) -> Result<()> {
        let packs = self.list_all_packs_with_entries()?;
        let now = chrono::Utc::now().timestamp();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO mirror_synced (target_id, rel_path, size, synced_at)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for p in &packs {
                let rel = crate::repo::pack_rel_path(&p.pack_id);
                stmt.execute(params![target_id, rel, p.total_size as i64, now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}
