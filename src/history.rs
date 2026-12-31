use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result};
use gix::bstr::{BString, ByteSlice};
use gix::ObjectId;

#[derive(Debug, Clone)]
pub struct Tip {
    pub name: String,
    pub commit: u32,
}

#[derive(Debug, Clone)]
pub struct CommitNode {
    pub id: ObjectId,
    pub tree: ObjectId,
    pub parents: Vec<u32>,
    pub time: i64,
    pub author_name: String,
    pub author_email: String,
    pub message: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct Graph {
    pub commits: Vec<CommitNode>,
    pub topo: Vec<u32>,
    pub topo_pos: Vec<u32>,
    pub children: Vec<Vec<u32>>,
    pub tips: Vec<Tip>,
    pub reflog_tips: Vec<Tip>,
    pub odb_blobs: Vec<ObjectId>,
    pub head: Option<u32>,
    pub head_name: Option<String>,
    pub missing_parents: usize,
    pub warnings: Vec<String>,
}

impl Graph {
    pub fn ref_count(&self) -> usize {
        self.tips.iter().filter(|t| t.name != "HEAD").count()
    }
}

pub fn load_graph(repo: &gix::Repository, include_dangling: bool) -> Result<Graph> {
    let mut graph = Graph::default();
    let mut tip_ids: Vec<(String, ObjectId)> = Vec::new();

    let platform = repo.references().context("cannot read references")?;
    for reference in platform.all().context("cannot iterate references")? {
        let mut reference = match reference {
            Ok(r) => r,
            Err(e) => {
                graph.warnings.push(format!("skipping unreadable ref: {e}"));
                continue;
            }
        };
        let name = reference.name().as_bstr().to_string();
        match reference.peel_to_commit() {
            Ok(commit) => tip_ids.push((name, commit.id)),
            Err(e) => graph.warnings.push(format!(
                "skipping ref {name}: does not peel to a commit ({e})"
            )),
        }
    }

    let head = repo.head().context("cannot read HEAD")?;
    let head_ref_name = head.referent_name().map(|n| n.as_bstr().to_string());
    let head_id = match repo.head_id() {
        Ok(id) => Some(id.detach()),
        Err(_) => None,
    };
    graph.head_name = match (&head_ref_name, head_id) {
        (Some(name), _) => Some(name.clone()),
        (None, Some(_)) => Some("HEAD".to_string()),
        (None, None) => None,
    };
    if let (None, Some(id)) = (&head_ref_name, head_id) {
        tip_ids.push(("HEAD".to_string(), id));
    }
    if let (Some(name), Some(id)) = (&head_ref_name, head_id) {
        if !tip_ids.iter().any(|(n, _)| n == name) {
            tip_ids.push((name.clone(), id));
        }
    }

    let mut index: HashMap<ObjectId, u32> = HashMap::new();
    let mut parent_ids: Vec<Vec<ObjectId>> = Vec::new();
    let ref_roots: Vec<ObjectId> = tip_ids.iter().map(|(_, id)| *id).collect();
    walk_commits(
        repo,
        ref_roots,
        true,
        &mut index,
        &mut parent_ids,
        &mut graph,
    )?;

    let mut reflog_tip_ids: Vec<(String, usize, ObjectId)> = Vec::new();
    if include_dangling {
        collect_reflog_tips(repo, &mut reflog_tip_ids, &mut graph.warnings);
        let reflog_roots: Vec<ObjectId> = reflog_tip_ids.iter().map(|(_, _, id)| *id).collect();
        walk_commits(
            repo,
            reflog_roots,
            false,
            &mut index,
            &mut parent_ids,
            &mut graph,
        )?;

        let mut dangling_commits: Vec<ObjectId> = Vec::new();
        collect_odb_objects(repo, &index, &mut dangling_commits, &mut graph)?;
        walk_commits(
            repo,
            dangling_commits,
            false,
            &mut index,
            &mut parent_ids,
            &mut graph,
        )?;
    }

    for (node, parents) in graph.commits.iter_mut().zip(parent_ids) {
        node.parents = parents
            .iter()
            .filter_map(|p| index.get(p).copied())
            .collect();
    }

    for (name, id) in tip_ids {
        if let Some(&commit) = index.get(&id) {
            graph.tips.push(Tip { name, commit });
        }
    }
    graph.tips.sort_by(|a, b| a.name.cmp(&b.name));
    graph.tips.dedup_by(|a, b| a.name == b.name);

    reflog_tip_ids.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    for (ref_name, rev_idx, id) in reflog_tip_ids {
        if let Some(&commit) = index.get(&id) {
            let name = format!("{ref_name}@{{{rev_idx}}}");
            if !graph
                .reflog_tips
                .iter()
                .any(|t| t.name == name && t.commit == commit)
            {
                graph.reflog_tips.push(Tip { name, commit });
            }
        }
    }

    graph.head = head_id.and_then(|id| index.get(&id).copied());

    topo_sort(&mut graph);
    Ok(graph)
}

fn walk_commits(
    repo: &gix::Repository,
    roots: Vec<ObjectId>,
    count_missing_roots: bool,
    index: &mut HashMap<ObjectId, u32>,
    parent_ids: &mut Vec<Vec<ObjectId>>,
    graph: &mut Graph,
) -> Result<()> {
    let mut queue: Vec<(ObjectId, bool)> = roots
        .into_iter()
        .map(|id| (id, count_missing_roots))
        .collect();
    while let Some((id, count_missing)) = queue.pop() {
        if index.contains_key(&id) {
            continue;
        }
        let commit = match repo.find_commit(id) {
            Ok(c) => c,
            Err(_) => {
                if count_missing {
                    graph.missing_parents += 1;
                }
                continue;
            }
        };
        let decoded = commit
            .decode()
            .map_err(|e| anyhow::anyhow!("cannot decode commit {id}: {e}"))?;
        let committer = decoded
            .committer()
            .map_err(|e| anyhow::anyhow!("commit {id}: bad committer: {e}"))?;
        let author = decoded
            .author()
            .map_err(|e| anyhow::anyhow!("commit {id}: bad author: {e}"))?;
        let time = committer.seconds();
        let parents: Vec<ObjectId> = decoded.parents().collect();
        queue.extend(parents.iter().copied().map(|p| (p, true)));
        index.insert(id, graph.commits.len() as u32);
        parent_ids.push(parents);
        graph.commits.push(CommitNode {
            id,
            tree: decoded.tree(),
            parents: Vec::new(),
            time,
            author_name: author.name.trim().to_str_lossy().into_owned(),
            author_email: author.email.trim().to_str_lossy().into_owned(),
            message: decoded.message.to_vec(),
        });
    }
    Ok(())
}

fn collect_reflog_tips(
    repo: &gix::Repository,
    out: &mut Vec<(String, usize, ObjectId)>,
    warnings: &mut Vec<String>,
) {
    let mut log_dirs = vec![repo.git_dir().join("logs")];
    let common_logs = repo.common_dir().join("logs");
    if common_logs != log_dirs[0] {
        log_dirs.push(common_logs);
    }

    let mut seen_refs: HashSet<String> = HashSet::new();
    for logs_root in log_dirs {
        if !logs_root.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_files(&logs_root, &mut files, warnings);
        for file in files {
            let Ok(rel) = file.strip_prefix(&logs_root) else {
                continue;
            };
            let ref_name = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            if !seen_refs.insert(ref_name.clone()) {
                continue;
            }
            let bytes = match std::fs::read(&file) {
                Ok(b) => b,
                Err(e) => {
                    warnings.push(format!("skipping unreadable reflog {ref_name}: {e}"));
                    continue;
                }
            };
            let mut entries: Vec<(ObjectId, ObjectId)> = Vec::new();
            for line in gix::refs::file::log::iter::forward(&bytes) {
                match line {
                    Ok(l) => entries.push((l.previous_oid(), l.new_oid())),
                    Err(e) => warnings.push(format!(
                        "skipping malformed reflog entry in {ref_name}: {e}"
                    )),
                }
            }
            let total = entries.len();
            for (i, &(prev_oid, new_oid)) in entries.iter().enumerate() {
                let rev_idx = total - 1 - i;
                if !new_oid.is_null() {
                    out.push((ref_name.clone(), rev_idx, new_oid));
                }
                if !prev_oid.is_null() && (i == 0 || entries[i - 1].1 != prev_oid) {
                    out.push((ref_name.clone(), rev_idx, prev_oid));
                }
            }
        }
    }
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>, warnings: &mut Vec<String>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            warnings.push(format!("skipping unreadable dir {}: {e}", dir.display()));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                warnings.push(format!(
                    "skipping unreadable entry in {}: {e}",
                    dir.display()
                ));
                continue;
            }
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_files(&path, out, warnings);
        } else if ft.is_file() {
            out.push(path);
        }
    }
}

fn collect_odb_objects(
    repo: &gix::Repository,
    known_commits: &HashMap<ObjectId, u32>,
    dangling_commits: &mut Vec<ObjectId>,
    graph: &mut Graph,
) -> Result<()> {
    let iter = repo
        .objects
        .store_ref()
        .iter()
        .map_err(|e| anyhow::anyhow!("cannot iterate object database: {e}"))?
        .with_ordering(
            gix::odb::store::iter::Ordering::PackAscendingOffsetThenLooseLexicographical,
        );
    let mut seen: HashSet<ObjectId> = HashSet::new();
    for oid in iter {
        let oid = match oid {
            Ok(id) => id,
            Err(e) => {
                graph
                    .warnings
                    .push(format!("skipping unreadable odb entry: {e}"));
                continue;
            }
        };
        if !seen.insert(oid) || known_commits.contains_key(&oid) {
            continue;
        }
        let Ok(header) = repo.find_header(oid) else {
            continue;
        };
        match header.kind() {
            gix::object::Kind::Commit => dangling_commits.push(oid),
            gix::object::Kind::Blob => graph.odb_blobs.push(oid),
            _ => {}
        }
    }
    Ok(())
}

fn topo_sort(graph: &mut Graph) {
    let n = graph.commits.len();
    let mut children = vec![Vec::new(); n];
    let mut pending: Vec<usize> = vec![0; n];
    for (idx, c) in graph.commits.iter().enumerate() {
        let mut ps = c.parents.clone();
        ps.sort_unstable();
        ps.dedup();
        pending[idx] = ps.len();
        for p in ps {
            children[p as usize].push(idx as u32);
        }
    }
    let mut ready: BinaryHeap<Reverse<(i64, u32)>> = graph
        .commits
        .iter()
        .enumerate()
        .filter(|(i, _)| pending[*i] == 0)
        .map(|(i, c)| Reverse((c.time, i as u32)))
        .collect();
    let mut topo = Vec::with_capacity(n);
    while let Some(Reverse((_, idx))) = ready.pop() {
        topo.push(idx);
        for &child in &children[idx as usize] {
            let p = &mut pending[child as usize];
            *p -= 1;
            if *p == 0 {
                ready.push(Reverse((graph.commits[child as usize].time, child)));
            }
        }
    }
    debug_assert_eq!(topo.len(), n, "commit graph must be acyclic");
    let mut topo_pos = vec![0u32; n];
    for (pos, &idx) in topo.iter().enumerate() {
        topo_pos[idx as usize] = pos as u32;
    }
    graph.topo = topo;
    graph.topo_pos = topo_pos;
    graph.children = children;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub path: BString,
    pub blob: Option<ObjectId>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tree,
    Blob,
    Other,
}

struct Entry {
    name: BString,
    kind: Kind,
    oid: ObjectId,
}

pub struct TreeDiffer<'a> {
    repo: &'a gix::Repository,
    missing: &'a AtomicUsize,
}

impl<'a> TreeDiffer<'a> {
    pub fn new(repo: &'a gix::Repository, missing: &'a AtomicUsize) -> Self {
        TreeDiffer { repo, missing }
    }

    pub fn diff(&self, old: Option<ObjectId>, new: ObjectId) -> Result<Vec<Change>> {
        let mut out = Vec::new();
        let mut prefix = BString::default();
        self.diff_trees(old, Some(new), &mut prefix, &mut out)?;
        Ok(out)
    }

    fn entries(&self, id: Option<ObjectId>) -> Result<Option<Vec<Entry>>> {
        let Some(id) = id else {
            return Ok(Some(Vec::new()));
        };
        let tree = match self.repo.find_tree(id) {
            Ok(t) => t,
            Err(_) => {
                self.missing.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
        };
        let decoded = tree
            .decode()
            .map_err(|e| anyhow::anyhow!("cannot decode tree {id}: {e}"))?;
        Ok(Some(
            decoded
                .entries
                .iter()
                .map(|e| Entry {
                    name: e.filename.to_owned(),
                    kind: if e.mode.is_tree() {
                        Kind::Tree
                    } else if e.mode.is_blob() {
                        Kind::Blob
                    } else {
                        Kind::Other
                    },
                    oid: e.oid.to_owned(),
                })
                .collect(),
        ))
    }

    fn diff_trees(
        &self,
        old: Option<ObjectId>,
        new: Option<ObjectId>,
        prefix: &mut BString,
        out: &mut Vec<Change>,
    ) -> Result<()> {
        if old == new {
            return Ok(());
        }
        let Some(old_entries) = self.entries(old)? else {
            return Ok(());
        };
        let Some(new_entries) = self.entries(new)? else {
            return Ok(());
        };
        let (mut i, mut j) = (0, 0);
        while i < old_entries.len() || j < new_entries.len() {
            let order = match (old_entries.get(i), new_entries.get(j)) {
                (Some(a), Some(b)) => gix::objs::tree::name_order(
                    &a.name,
                    a.kind == Kind::Tree,
                    &b.name,
                    b.kind == Kind::Tree,
                ),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, _) => std::cmp::Ordering::Greater,
            };
            match order {
                std::cmp::Ordering::Less => {
                    self.side(&old_entries[i], false, prefix, out)?;
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    self.side(&new_entries[j], true, prefix, out)?;
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    let (a, b) = (&old_entries[i], &new_entries[j]);
                    if a.oid != b.oid || a.kind != b.kind {
                        match (a.kind, b.kind) {
                            (Kind::Tree, Kind::Tree) => {
                                self.recurse(&a.name, Some(a.oid), Some(b.oid), prefix, out)?
                            }
                            (_, Kind::Blob) => out.push(change(prefix, &b.name, Some(b.oid))),
                            (Kind::Blob, _) => out.push(change(prefix, &a.name, None)),
                            _ => {}
                        }
                    }
                    i += 1;
                    j += 1;
                }
            }
        }
        Ok(())
    }

    fn side(
        &self,
        e: &Entry,
        added: bool,
        prefix: &mut BString,
        out: &mut Vec<Change>,
    ) -> Result<()> {
        match e.kind {
            Kind::Tree if added => self.recurse(&e.name, None, Some(e.oid), prefix, out),
            Kind::Tree => self.recurse(&e.name, Some(e.oid), None, prefix, out),
            Kind::Blob => {
                out.push(change(prefix, &e.name, added.then_some(e.oid)));
                Ok(())
            }
            Kind::Other => Ok(()),
        }
    }

    fn recurse(
        &self,
        name: &[u8],
        old: Option<ObjectId>,
        new: Option<ObjectId>,
        prefix: &mut BString,
        out: &mut Vec<Change>,
    ) -> Result<()> {
        let len = prefix.len();
        prefix.extend_from_slice(name);
        prefix.push(b'/');
        let result = self.diff_trees(old, new, prefix, out);
        prefix.truncate(len);
        result
    }
}

fn change(prefix: &BString, name: &[u8], blob: Option<ObjectId>) -> Change {
    let mut path = prefix.clone();
    path.extend_from_slice(name);
    Change { path, blob }
}
