//! Compressed directory tree (`DirRegistry`) with iterative Euler-tour intervals and CRC32C persistence.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use ads_sink::{ObjectStatus, SinkError};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use super::codec::{PayloadCursor, write_crc};
use crate::distinct::{persist_temp_file, sync_dir};

const DIR_REGISTRY_MAGIC: &[u8; 8] = b"ADSIDIR1";
const DIR_REGISTRY_VERSION: u32 = 1;
const DIR_REGISTRY_HEADER_LEN: usize = 16;
const MAX_DIR_STRING_BYTES: u32 = 1024 * 1024;
const MAX_DIR_NODES: u32 = 16 * 1024 * 1024;
const MIN_DIR_NODE_ENCODED_BYTES: usize = 140;

/// Aggregated object/byte/finding counters for a directory (direct or subtree).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DirCounters {
    /// Total number of committed objects (including `Clean`, `Affected`, `Skipped`, `Errored`).
    pub total_objects: u64,
    /// Number of `Affected` objects.
    pub affected_objects: u64,
    /// Number of `Clean` objects (excluded from `LiveObjectIndex` rows, counted here).
    pub clean_objects: u64,
    /// Number of `Skipped` objects.
    pub skipped_objects: u64,
    /// Number of `Errored` objects.
    pub errored_objects: u64,
    /// Total byte size of objects.
    pub total_bytes: u64,
    /// Total number of finding occurrences.
    pub total_findings: u64,
}

impl DirCounters {
    fn add_object(&mut self, status: ObjectStatus, total_bytes: u64, total_findings: u64) {
        self.total_objects = self.total_objects.saturating_add(1);
        match status {
            ObjectStatus::Affected => {
                self.affected_objects = self.affected_objects.saturating_add(1);
            }
            ObjectStatus::Clean => self.clean_objects = self.clean_objects.saturating_add(1),
            ObjectStatus::Skipped => self.skipped_objects = self.skipped_objects.saturating_add(1),
            ObjectStatus::Errored => self.errored_objects = self.errored_objects.saturating_add(1),
        }
        self.total_bytes = self.total_bytes.saturating_add(total_bytes);
        self.total_findings = self.total_findings.saturating_add(total_findings);
    }
}

/// Directory tree node in [`DirRegistry`] with Euler-tour intervals and direct/subtree counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirNode {
    /// Dense identifier (`0` is the synthetic root `/`).
    pub dir_id: u32,
    /// Parent directory identifier (`None` only for root `0`).
    pub parent_id: Option<u32>,
    /// Single path segment name (e.g. `"logs"`, `"C:"`, `"stdin://"`).
    pub name: String,
    /// Normalized full directory path (e.g. `"/var/log"`, `"C:/Users/Alice"`).
    pub full_path: String,
    /// Direct child directory identifiers.
    pub children: Vec<u32>,
    /// Euler-tour entry timestamp assigned by iterative DFS.
    pub euler_in: u32,
    /// Euler-tour exit timestamp assigned by iterative DFS (`euler_in <= euler_out`).
    pub euler_out: u32,
    /// Counters for objects located directly inside this directory (non-recursive).
    pub direct: DirCounters,
    /// Subtree-aggregated total objects (including this node and all descendants).
    pub total_objects: u64,
    /// Subtree-aggregated `Affected` objects.
    pub affected_objects: u64,
    /// Subtree-aggregated `Clean` objects.
    pub clean_objects: u64,
    /// Subtree-aggregated `Skipped` objects.
    pub skipped_objects: u64,
    /// Subtree-aggregated `Errored` objects.
    pub errored_objects: u64,
    /// Subtree-aggregated byte total.
    pub total_bytes: u64,
    /// Subtree-aggregated finding occurrences.
    pub total_findings: u64,
}

impl DirNode {
    fn new_root() -> Self {
        Self {
            dir_id: 0,
            parent_id: None,
            name: String::from("/"),
            full_path: String::from("/"),
            children: Vec::new(),
            euler_in: 0,
            euler_out: 0,
            direct: DirCounters::default(),
            total_objects: 0,
            affected_objects: 0,
            clean_objects: 0,
            skipped_objects: 0,
            errored_objects: 0,
            total_bytes: 0,
            total_findings: 0,
        }
    }

    fn add_subtree(&mut self, status: ObjectStatus, total_bytes: u64, total_findings: u64) {
        self.total_objects = self.total_objects.saturating_add(1);
        match status {
            ObjectStatus::Affected => {
                self.affected_objects = self.affected_objects.saturating_add(1);
            }
            ObjectStatus::Clean => self.clean_objects = self.clean_objects.saturating_add(1),
            ObjectStatus::Skipped => self.skipped_objects = self.skipped_objects.saturating_add(1),
            ObjectStatus::Errored => self.errored_objects = self.errored_objects.saturating_add(1),
        }
        self.total_bytes = self.total_bytes.saturating_add(total_bytes);
        self.total_findings = self.total_findings.saturating_add(total_findings);
    }

    /// Returns `true` if `target` lies within `self`'s subtree in O(1) using Euler intervals.
    #[must_use]
    pub const fn contains_subtree(&self, target: &Self) -> bool {
        self.euler_in <= target.euler_in && target.euler_in <= self.euler_out
    }
}

/// Compressed directory tree of object URIs/paths with O(1) Euler-interval subtree checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirRegistry {
    nodes: Vec<DirNode>,
    child_lookup: HashMap<(u32, String), u32>,
    path_lookup: HashMap<String, u32>,
    euler_dirty: bool,
}

impl Default for DirRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl DirRegistry {
    /// Creates a new [`DirRegistry`] containing the root node `dir_id = 0` (`"/"`).
    #[must_use]
    pub fn new() -> Self {
        let mut path_lookup = HashMap::new();
        path_lookup.insert(String::from("/"), 0);
        Self {
            nodes: vec![DirNode::new_root()],
            child_lookup: HashMap::new(),
            path_lookup,
            euler_dirty: false,
        }
    }

    /// Registers the directory hierarchy of an object URI/path and returns its `dir_id`.
    pub fn register_object_dir(&mut self, uri: &str) -> u32 {
        let segments = split_uri_to_dir_segments(uri);
        let mut cur_id = 0u32;

        for (name, full_path) in segments {
            let lookup_key = if cur_id == 0 {
                full_path.clone()
            } else {
                name.clone()
            };
            if let Some(&existing) = self.child_lookup.get(&(cur_id, lookup_key.clone())) {
                cur_id = existing;
                continue;
            }

            let Ok(new_id) = u32::try_from(self.nodes.len()) else {
                return cur_id;
            };

            let node = DirNode {
                dir_id: new_id,
                parent_id: Some(cur_id),
                name,
                full_path: full_path.clone(),
                children: Vec::new(),
                euler_in: 0,
                euler_out: 0,
                direct: DirCounters::default(),
                total_objects: 0,
                affected_objects: 0,
                clean_objects: 0,
                skipped_objects: 0,
                errored_objects: 0,
                total_bytes: 0,
                total_findings: 0,
            };

            self.nodes.push(node);
            self.nodes[cur_id as usize].children.push(new_id);
            self.child_lookup.insert((cur_id, lookup_key), new_id);
            self.path_lookup.entry(full_path).or_insert(new_id);
            self.euler_dirty = true;
            cur_id = new_id;
        }

        cur_id
    }

    /// Records a committed object (including [`ObjectStatus::Clean`]) in its directory and ancestors.
    pub fn record_object(
        &mut self,
        uri: &str,
        status: ObjectStatus,
        total_bytes: u64,
        total_findings: u64,
    ) -> u32 {
        let dir_id = self.register_object_dir(uri);
        self.nodes[dir_id as usize]
            .direct
            .add_object(status, total_bytes, total_findings);

        let mut cur = Some(dir_id);
        while let Some(id) = cur {
            let node = &mut self.nodes[id as usize];
            node.add_subtree(status, total_bytes, total_findings);
            cur = node.parent_id;
        }
        dir_id
    }

    /// Recomputes `euler_in` and `euler_out` across the entire tree using iterative DFS (no call-stack recursion).
    pub fn recompute_euler(&mut self) {
        if self.nodes.is_empty() {
            self.euler_dirty = false;
            return;
        }

        let mut timer = 0u32;
        let mut stack: Vec<(u32, usize)> = Vec::with_capacity(64);
        self.nodes[0].euler_in = timer;
        timer = timer.saturating_add(1);
        stack.push((0, 0));

        while let Some((node_id, child_idx)) = stack.last_mut() {
            let nid = *node_id as usize;
            if *child_idx < self.nodes[nid].children.len() {
                let child_id = self.nodes[nid].children[*child_idx];
                *child_idx += 1;
                let cid = child_id as usize;
                self.nodes[cid].euler_in = timer;
                timer = timer.saturating_add(1);
                stack.push((child_id, 0));
            } else {
                self.nodes[nid].euler_out = timer.saturating_sub(1);
                stack.pop();
            }
        }
        self.euler_dirty = false;
    }

    /// Recomputes Euler intervals only if new directories were added since the last computation.
    pub fn ensure_euler(&mut self) {
        if self.euler_dirty {
            self.recompute_euler();
        }
    }

    /// Returns `true` if `ancestor_dir_id` is an ancestor of (or equal to) `target_dir_id` in O(1).
    #[must_use]
    pub fn is_ancestor(&self, ancestor_dir_id: u32, target_dir_id: u32) -> bool {
        let Some(anc) = self.get(ancestor_dir_id) else {
            return false;
        };
        let Some(tgt) = self.get(target_dir_id) else {
            return false;
        };
        anc.contains_subtree(tgt)
    }

    /// Returns the node for `dir_id`, if present.
    #[must_use]
    pub fn get(&self, dir_id: u32) -> Option<&DirNode> {
        self.nodes.get(dir_id as usize)
    }

    /// Returns the root node (`dir_id = 0`).
    #[must_use]
    pub fn root(&self) -> &DirNode {
        &self.nodes[0]
    }

    /// Returns all nodes ordered by `dir_id`.
    #[must_use]
    pub fn nodes(&self) -> &[DirNode] {
        &self.nodes
    }

    /// Returns the total number of directory nodes (including root).
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if no nodes exist (never true for a valid registry).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Looks up a `dir_id` by its normalized directory `full_path` (e.g. `"/var/log"` or `"C:/Users"`).
    #[must_use]
    pub fn find_by_path(&self, normalized_path: &str) -> Option<u32> {
        self.path_lookup.get(normalized_path).copied()
    }

    /// Atomically serializes `DirRegistry` to `path` with CRC32C verification, returning the payload CRC32C.
    pub fn serialize_to_file(&self, path: &Path) -> Result<u32, SinkError> {
        self.serialize_to_file_impl(path, true)
    }

    pub(crate) fn serialize_to_file_no_dir_sync(&self, path: &Path) -> Result<u32, SinkError> {
        self.serialize_to_file_impl(path, false)
    }

    fn serialize_to_file_impl(&self, path: &Path, sync_parent: bool) -> Result<u32, SinkError> {
        if self.euler_dirty {
            return Err(SinkError::Io(String::from(
                "cannot serialize DirRegistry while Euler intervals are dirty",
            )));
        }
        let parent = path
            .parent()
            .ok_or_else(|| SinkError::Io(String::from("dir_registry path has no parent")))?;
        let tmp = NamedTempFile::new_in(parent)?;
        let mut writer = BufWriter::new(tmp);
        writer.write_all(&[0u8; DIR_REGISTRY_HEADER_LEN])?;

        let mut crc = 0u32;
        let node_count = u32::try_from(self.nodes.len())
            .map_err(|_| SinkError::Io(String::from("DirRegistry node count exceeds u32")))?;
        write_crc(&mut writer, &mut crc, &node_count.to_le_bytes())?;

        for node in &self.nodes {
            write_crc(&mut writer, &mut crc, &node.dir_id.to_le_bytes())?;
            write_crc(
                &mut writer,
                &mut crc,
                &node.parent_id.unwrap_or(u32::MAX).to_le_bytes(),
            )?;
            write_crc(&mut writer, &mut crc, &node.euler_in.to_le_bytes())?;
            write_crc(&mut writer, &mut crc, &node.euler_out.to_le_bytes())?;

            write_counters(&mut writer, &mut crc, &node.direct)?;
            let subtree = DirCounters {
                total_objects: node.total_objects,
                affected_objects: node.affected_objects,
                clean_objects: node.clean_objects,
                skipped_objects: node.skipped_objects,
                errored_objects: node.errored_objects,
                total_bytes: node.total_bytes,
                total_findings: node.total_findings,
            };
            write_counters(&mut writer, &mut crc, &subtree)?;

            write_str_crc(&mut writer, &mut crc, &node.name)?;
            write_str_crc(&mut writer, &mut crc, &node.full_path)?;

            let child_count = u32::try_from(node.children.len())
                .map_err(|_| SinkError::Io(String::from("DirNode children count exceeds u32")))?;
            write_crc(&mut writer, &mut crc, &child_count.to_le_bytes())?;
            for &child in &node.children {
                write_crc(&mut writer, &mut crc, &child.to_le_bytes())?;
            }
        }

        writer.flush()?;
        let mut tmp = writer
            .into_inner()
            .map_err(|err| SinkError::Io(err.error().to_string()))?;

        let mut header = [0u8; DIR_REGISTRY_HEADER_LEN];
        header[0..8].copy_from_slice(DIR_REGISTRY_MAGIC);
        header[8..12].copy_from_slice(&DIR_REGISTRY_VERSION.to_le_bytes());
        header[12..16].copy_from_slice(&crc.to_le_bytes());

        tmp.as_file_mut().seek(SeekFrom::Start(0))?;
        tmp.as_file_mut().write_all(&header)?;
        persist_temp_file(tmp, path)?;
        if sync_parent {
            sync_dir(parent);
        }
        Ok(crc)
    }

    /// Reads and verifies `dir_registry.bin` with CRC32C, returning `(DirRegistry, crc32c)`.
    pub fn deserialize_from_file(path: &Path) -> Result<(Self, u32), SinkError> {
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < DIR_REGISTRY_HEADER_LEN as u64 {
            return Err(SinkError::Io(String::from(
                "dir_registry.bin shorter than header",
            )));
        }

        let mut reader = BufReader::new(file);
        let mut header = [0u8; DIR_REGISTRY_HEADER_LEN];
        reader.read_exact(&mut header)?;
        if &header[0..8] != DIR_REGISTRY_MAGIC {
            return Err(SinkError::Io(String::from(
                "invalid dir_registry.bin magic",
            )));
        }
        let version = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
        if version != DIR_REGISTRY_VERSION {
            return Err(SinkError::Io(format!(
                "unsupported dir_registry.bin version {version}"
            )));
        }
        let expected_crc = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);

        let mut payload = Vec::new();
        reader.read_to_end(&mut payload)?;
        let actual_crc = crc32c::crc32c(&payload);
        if actual_crc != expected_crc {
            return Err(SinkError::Io(format!(
                "dir_registry.bin CRC32C mismatch (expected {expected_crc:#010x}, got {actual_crc:#010x})"
            )));
        }

        let mut cursor = PayloadCursor::new(&payload);
        let node_count = cursor.read_u32()?;
        if node_count == 0
            || node_count > MAX_DIR_NODES
            || (node_count as usize) > cursor.remaining() / MIN_DIR_NODE_ENCODED_BYTES
        {
            return Err(SinkError::Io(format!(
                "invalid dir_registry node_count {node_count}"
            )));
        }

        let mut nodes = Vec::with_capacity(node_count as usize);
        for expected_idx in 0..node_count {
            nodes.push(decode_dir_node(&mut cursor, expected_idx, node_count)?);
        }

        if cursor.remaining() != 0 {
            return Err(SinkError::Io(String::from(
                "trailing unparsed bytes in dir_registry.bin",
            )));
        }

        validate_dir_tree(&nodes)?;

        let mut child_lookup = HashMap::with_capacity(nodes.len());
        let mut path_lookup = HashMap::with_capacity(nodes.len());
        for node in &nodes {
            if let Some(pid) = node.parent_id {
                let lookup_key = if pid == 0 {
                    node.full_path.clone()
                } else {
                    node.name.clone()
                };
                child_lookup.insert((pid, lookup_key), node.dir_id);
            }
            path_lookup
                .entry(node.full_path.clone())
                .or_insert(node.dir_id);
        }

        Ok((
            Self {
                nodes,
                child_lookup,
                path_lookup,
                euler_dirty: false,
            },
            actual_crc,
        ))
    }
}

fn decode_dir_node(
    cursor: &mut PayloadCursor<'_>,
    expected_idx: u32,
    node_count: u32,
) -> Result<DirNode, SinkError> {
    let dir_id = cursor.read_u32()?;
    if dir_id != expected_idx {
        return Err(SinkError::Io(format!(
            "dir_registry non-contiguous dir_id {dir_id}, expected {expected_idx}"
        )));
    }
    let raw_parent = cursor.read_u32()?;
    let parent_id = if dir_id == 0 {
        if raw_parent != u32::MAX {
            return Err(SinkError::Io(String::from(
                "root dir_id 0 must not have a parent_id",
            )));
        }
        None
    } else {
        if raw_parent >= dir_id {
            return Err(SinkError::Io(format!(
                "invalid parent_id {raw_parent} for node {dir_id} (expected < {dir_id})"
            )));
        }
        Some(raw_parent)
    };
    let euler_in = cursor.read_u32()?;
    let euler_out = cursor.read_u32()?;
    let direct = read_counters(cursor)?;
    let subtree = read_counters(cursor)?;
    let name = read_dir_string(cursor)?;
    let full_path = read_dir_string(cursor)?;
    let child_count = cursor.read_u32()? as usize;
    if child_count > cursor.remaining() / 4 {
        return Err(SinkError::Io(String::from(
            "dir_registry children count exceeds remaining payload",
        )));
    }
    let mut children = Vec::with_capacity(child_count);
    for _ in 0..child_count {
        let cid = cursor.read_u32()?;
        if cid <= dir_id || cid >= node_count {
            return Err(SinkError::Io(format!(
                "invalid child dir_id {cid} for node {dir_id}"
            )));
        }
        children.push(cid);
    }

    Ok(DirNode {
        dir_id,
        parent_id,
        name,
        full_path,
        children,
        euler_in,
        euler_out,
        direct,
        total_objects: subtree.total_objects,
        affected_objects: subtree.affected_objects,
        clean_objects: subtree.clean_objects,
        skipped_objects: subtree.skipped_objects,
        errored_objects: subtree.errored_objects,
        total_bytes: subtree.total_bytes,
        total_findings: subtree.total_findings,
    })
}

fn validate_dir_tree(nodes: &[DirNode]) -> Result<(), SinkError> {
    let mut seen_children = vec![false; nodes.len()];
    for node in nodes {
        for &cid in &node.children {
            let cidx = cid as usize;
            if seen_children[cidx] {
                return Err(SinkError::Io(format!(
                    "duplicate child dir_id {cid} in dir_registry.bin"
                )));
            }
            if nodes[cidx].parent_id != Some(node.dir_id) {
                return Err(SinkError::Io(format!(
                    "child {cid} parent_id {:?} mismatches parent {}",
                    nodes[cidx].parent_id, node.dir_id
                )));
            }
            seen_children[cidx] = true;
        }
    }
    if seen_children.iter().skip(1).any(|&seen| !seen) {
        return Err(SinkError::Io(String::from(
            "orphan node missing from parent children in dir_registry.bin",
        )));
    }
    if nodes.is_empty() {
        return Err(SinkError::Io(String::from(
            "empty node list in dir_registry.bin",
        )));
    }

    let mut timer = 0u32;
    let mut stack: Vec<(u32, usize)> = Vec::with_capacity(64);
    if nodes[0].euler_in != timer {
        return Err(SinkError::Io(format!(
            "invalid euler_in {} for root dir_id 0 (expected {timer})",
            nodes[0].euler_in
        )));
    }
    timer = timer.saturating_add(1);
    stack.push((0, 0));

    while let Some((node_id, child_idx)) = stack.last_mut() {
        let nid = *node_id as usize;
        if *child_idx < nodes[nid].children.len() {
            let child_id = nodes[nid].children[*child_idx];
            *child_idx += 1;
            let cid = child_id as usize;
            if nodes[cid].euler_in != timer {
                return Err(SinkError::Io(format!(
                    "invalid euler_in {} for dir_id {child_id} (expected {timer})",
                    nodes[cid].euler_in
                )));
            }
            timer = timer.saturating_add(1);
            stack.push((child_id, 0));
        } else {
            let expected_out = timer.saturating_sub(1);
            if nodes[nid].euler_out != expected_out {
                return Err(SinkError::Io(format!(
                    "invalid euler_out {} for dir_id {node_id} (expected {expected_out})",
                    nodes[nid].euler_out
                )));
            }
            stack.pop();
        }
    }
    Ok(())
}

/// Normalizes a URI or local path (POSIX/Windows/`\\?\`/`file://`/`stdin://-`) into `(segment_name, full_path)` pairs.
fn split_uri_to_dir_segments(uri: &str) -> Vec<(String, String)> {
    let normalized: Cow<'_, str> = if uri.contains('\\') {
        Cow::Owned(uri.replace('\\', "/"))
    } else {
        Cow::Borrowed(uri)
    };
    let s = normalized.as_ref();

    // Handle `file://` prefix first.
    if let Some(after_file) = s.strip_prefix("file://") {
        let local = if after_file == "localhost" {
            ""
        } else if after_file.starts_with("localhost/") {
            &after_file["localhost".len()..]
        } else {
            after_file
        };
        let local = strip_windows_extended_prefix(local);
        // Handle `file:///C:/...` -> `C:/...`
        let b = local.as_bytes();
        let trimmed = if b.len() >= 3 && b[0] == b'/' && b[1].is_ascii_alphabetic() && b[2] == b':'
        {
            &local[1..]
        } else {
            local.as_ref()
        };
        return split_local_path_segments(trimmed);
    }

    // Handle non-file URI schemes such as `stdin://-`, `s3://bucket/a/b/c.txt`.
    if let Some(scheme_pos) = s.find("://") {
        let scheme = &s[..scheme_pos];
        if !scheme.is_empty() && !scheme.contains('/') {
            let scheme_root = format!("{scheme}://");
            let mut out = vec![(scheme_root.clone(), scheme_root.clone())];
            let rest = &s[scheme_pos + 3..];
            let rest = rest.split(['?', '#']).next().unwrap_or(rest);
            let mut parts: Vec<&str> = rest.split('/').filter(|seg| !seg.is_empty()).collect();
            if !parts.is_empty() {
                parts.pop();
            }
            let mut cur_path = scheme_root;
            for part in parts {
                if !cur_path.ends_with('/') {
                    cur_path.push('/');
                }
                cur_path.push_str(part);
                out.push((String::from(part), cur_path.clone()));
            }
            return out;
        }
    }

    let local = strip_windows_extended_prefix(s);
    split_local_path_segments(local.as_ref())
}

fn strip_windows_extended_prefix(path: &str) -> Cow<'_, str> {
    if let Some(unc_rest) = path
        .strip_prefix("//?/UNC/")
        .or_else(|| path.strip_prefix("//?/unc/"))
    {
        Cow::Owned(format!("//{unc_rest}"))
    } else if let Some(rest) = path.strip_prefix("//?/") {
        Cow::Borrowed(rest)
    } else {
        Cow::Borrowed(path)
    }
}

fn split_local_path_segments(path: &str) -> Vec<(String, String)> {
    let trimmed = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    if trimmed.is_empty() || trimmed == "/" {
        return Vec::new();
    }

    let bytes = trimmed.as_bytes();
    let is_windows_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let is_unc = trimmed.starts_with("//") && !trimmed.starts_with("///");
    let is_unix_abs = !is_windows_drive && !is_unc && trimmed.starts_with('/');

    let mut parts: Vec<&str> = trimmed.split('/').filter(|seg| !seg.is_empty()).collect();
    if parts.is_empty() {
        return Vec::new();
    }

    if is_windows_drive && parts.len() == 1 {
        // Bare drive like "C:" without a filename: keep drive node itself.
        let seg = String::from(parts[0]);
        return vec![(seg.clone(), seg)];
    }

    // Last segment is the object/file name.
    parts.pop();
    if parts.is_empty() {
        return Vec::new();
    }

    let mut out = Vec::with_capacity(parts.len());
    let mut cur_path = String::new();
    for (idx, part) in parts.into_iter().enumerate() {
        if idx == 0 {
            if is_unc {
                cur_path.push_str("//");
                cur_path.push_str(part);
            } else if is_unix_abs {
                cur_path.push('/');
                cur_path.push_str(part);
            } else {
                cur_path.push_str(part);
            }
        } else {
            cur_path.push('/');
            cur_path.push_str(part);
        }
        out.push((String::from(part), cur_path.clone()));
    }
    out
}

fn write_str_crc<W: Write>(writer: &mut W, crc: &mut u32, s: &str) -> Result<(), SinkError> {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len())
        .map_err(|_| SinkError::Io(String::from("DirRegistry string exceeds u32")))?;
    write_crc(writer, crc, &len.to_le_bytes())?;
    write_crc(writer, crc, bytes)
}

fn write_counters<W: Write>(
    writer: &mut W,
    crc: &mut u32,
    c: &DirCounters,
) -> Result<(), SinkError> {
    write_crc(writer, crc, &c.total_objects.to_le_bytes())?;
    write_crc(writer, crc, &c.affected_objects.to_le_bytes())?;
    write_crc(writer, crc, &c.clean_objects.to_le_bytes())?;
    write_crc(writer, crc, &c.skipped_objects.to_le_bytes())?;
    write_crc(writer, crc, &c.errored_objects.to_le_bytes())?;
    write_crc(writer, crc, &c.total_bytes.to_le_bytes())?;
    write_crc(writer, crc, &c.total_findings.to_le_bytes())
}

fn read_counters(cursor: &mut PayloadCursor<'_>) -> Result<DirCounters, SinkError> {
    Ok(DirCounters {
        total_objects: cursor.read_u64()?,
        affected_objects: cursor.read_u64()?,
        clean_objects: cursor.read_u64()?,
        skipped_objects: cursor.read_u64()?,
        errored_objects: cursor.read_u64()?,
        total_bytes: cursor.read_u64()?,
        total_findings: cursor.read_u64()?,
    })
}

fn read_dir_string(cursor: &mut PayloadCursor<'_>) -> Result<String, SinkError> {
    let len = cursor.read_u32()?;
    if len > MAX_DIR_STRING_BYTES {
        return Err(SinkError::Io(format!(
            "dir_registry string length {len} exceeds limit"
        )));
    }
    let slice = cursor.take(len as usize)?;
    String::from_utf8(slice.to_vec())
        .map_err(|_| SinkError::Io(String::from("invalid UTF-8 in dir_registry.bin")))
}

#[cfg(test)]
mod tests {
    use super::split_uri_to_dir_segments;

    #[test]
    fn split_uri_strips_query_and_fragment_for_non_file_uris_preserving_file_uris() {
        assert_eq!(
            split_uri_to_dir_segments("s3://bucket/folder/data.parquet?versionId=7"),
            vec![
                (String::from("s3://"), String::from("s3://")),
                (String::from("bucket"), String::from("s3://bucket")),
                (String::from("folder"), String::from("s3://bucket/folder")),
            ]
        );
        assert_eq!(
            split_uri_to_dir_segments("s3://bucket/folder/data.parquet?versionId=7#part/sub"),
            vec![
                (String::from("s3://"), String::from("s3://")),
                (String::from("bucket"), String::from("s3://bucket")),
                (String::from("folder"), String::from("s3://bucket/folder")),
            ]
        );
        assert_eq!(
            split_uri_to_dir_segments("file:///tmp/a?b#c.txt"),
            vec![(String::from("tmp"), String::from("/tmp"))]
        );
        assert_eq!(
            split_uri_to_dir_segments("file:///tmp/a?b#c/leaf.txt"),
            vec![
                (String::from("tmp"), String::from("/tmp")),
                (String::from("a?b#c"), String::from("/tmp/a?b#c")),
            ]
        );
    }
}
