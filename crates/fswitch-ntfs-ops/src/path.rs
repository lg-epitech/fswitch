//! The directory tree, rebuilt from the parent references of `$FILE_NAME` attributes alone, so
//! that it stands whatever state the `$I30` indexes are in.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::mem;

use fswitch_ntfs_core::{FileRef, Namespace, NtfsName, VolumeModel};

/// Record number of the root directory.
const ROOT: u64 = 5;
/// The first record that is not one of NTFS's own metadata files.
const FIRST_USER_RECORD: u64 = 16;
/// Where everything goes that no path from the root leads to.
pub const LOST_FOUND: &str = "lost+found";

/// One name of one file, or a directory made up to hold files that lost their own.
#[derive(Debug)]
pub struct Node {
    /// Index into [`VolumeModel::files`]. `None` for the directories made up under
    /// `lost+found`, and for a root directory whose record is lost.
    pub file: Option<usize>,
    /// Which of the file's [`names`](fswitch_ntfs_core::File::names) this is. `None` wherever
    /// `file` is, for the root, and for a file that has no name at all.
    pub link: Option<usize>,
    /// The node of the directory that holds this name; the root is its own parent.
    pub parent: usize,
    /// The name, for display: unpaired surrogates and control characters read U+FFFD.
    pub name: String,
    pub is_directory: bool,
    /// Whether this is one of NTFS's metadata files, or lies within one: `$Extend`.
    pub system: bool,
}

/// Every path on a volume. Node 0 is the root directory, and each directory precedes whatever
/// it holds.
#[derive(Debug)]
pub struct PathIndex {
    nodes: Vec<Node>,
    /// Every node but the root, grouped by parent.
    by_parent: Vec<usize>,
    /// Every node that names a file, grouped by file.
    by_file: Vec<usize>,
    /// Nodes that hang off `lost+found` for want of a parent: files without any name, and
    /// names that lie in what is no live directory.
    pub orphans: Vec<usize>,
    /// Record numbers of directories that contain one another, one list per cycle. Each cycle
    /// was cut above its first member, which hangs off `lost+found` with all that lies below.
    pub cycles: Vec<Vec<u64>>,
    /// Names left out because they would give a directory a second parent, each as the
    /// directory's record and that of the parent it names.
    pub dropped: Vec<(u64, u64)>,
}

impl PathIndex {
    pub fn build(model: &VolumeModel) -> Self {
        let files = &model.files;
        let mut links = Vec::new();
        for (file, entry) in files.iter().enumerate() {
            // The root names itself as its own child.
            if entry.record == ROOT {
                continue;
            }
            // An 8.3 alias is no path of its own, unless damage left the file nothing else.
            let aliases_only = entry.links().next().is_none();
            let names = entry.names.iter().enumerate();
            let names = names.filter(|(_, name)| aliases_only || name.namespace != Namespace::Dos);
            links.extend(names.map(|(name, link)| Link {
                parent: link.parent,
                file,
                name,
            }));
        }
        // Stable, so that the names within a directory keep the order of their records.
        links.sort_by_key(|link| link.parent.record);

        let root = files.binary_search_by_key(&ROOT, |file| file.record).ok();
        let mut builder = Builder {
            model,
            placed: vec![false; links.len()],
            links,
            seen: vec![false; files.len()],
            lost_found: None,
            holders: HashMap::new(),
            index: Self {
                nodes: vec![Node {
                    file: root,
                    link: None,
                    parent: 0,
                    name: String::new(),
                    is_directory: true,
                    system: false,
                }],
                by_parent: Vec::new(),
                by_file: Vec::new(),
                orphans: Vec::new(),
                cycles: Vec::new(),
                dropped: Vec::new(),
            },
        };
        if let Some(root) = root {
            builder.seen[root] = true;
        }
        builder.expand(0);
        builder.adopt_nameless();
        builder.adopt_orphans();
        builder.cut_cycles();

        let mut index = builder.index;
        let nodes = &index.nodes;
        index.by_parent = (1..nodes.len()).collect();
        index.by_parent.sort_by_key(|&node| nodes[node].parent);
        let named = (0..nodes.len()).filter(|&node| nodes[node].file.is_some());
        index.by_file = named.collect();
        index.by_file.sort_by_key(|&node| nodes[node].file);
        index
    }

    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// The nodes directly within the directory at `node`.
    pub fn children(&self, node: usize) -> &[usize] {
        let parent = |&child: &usize| self.nodes[child].parent;
        let start = self.by_parent.partition_point(|child| parent(child) < node);
        let end = self
            .by_parent
            .partition_point(|child| parent(child) <= node);
        &self.by_parent[start..end]
    }

    /// The nodes that name the file at index `file`, one per path that leads to it.
    pub fn nodes_of(&self, file: usize) -> &[usize] {
        let named = |&node: &usize| self.nodes[node].file;
        let start = self
            .by_file
            .partition_point(|node| named(node) < Some(file));
        let end = self
            .by_file
            .partition_point(|node| named(node) <= Some(file));
        &self.by_file[start..end]
    }

    /// The absolute path of `node`, which is `/` for the root.
    pub fn path(&self, mut node: usize) -> String {
        if node == 0 {
            return "/".into();
        }
        let mut names = Vec::new();
        while node != 0 {
            names.push(self.nodes[node].name.as_str());
            node = self.nodes[node].parent;
        }
        // The empty name of the root, for the separator that every path starts with.
        names.push("");
        names.reverse();
        names.join("/")
    }

    /// Finds the node at `path`, whose components match exactly or else whatever their case.
    pub fn lookup(&self, path: &str) -> Option<usize> {
        let mut components = path.split('/').filter(|component| !component.is_empty());
        components.try_fold(0, |node, component| {
            let named = |matches: &dyn Fn(&str) -> bool| {
                let mut children = self.children(node).iter().copied();
                children.find(|&child| matches(&self.nodes[child].name))
            };
            let folded = component.to_lowercase();
            named(&|name| name == component)
                .or_else(|| named(&|name| name.to_lowercase() == folded))
        })
    }
}

/// One `$FILE_NAME` to place: the name of `file` at index `name`, which lies in the directory
/// that `parent` refers to.
#[derive(Clone, Copy)]
struct Link {
    parent: FileRef,
    file: usize,
    name: usize,
}

struct Builder<'a> {
    model: &'a VolumeModel,
    /// Every name on the volume, sorted by the record of the directory it lies in.
    links: Vec<Link>,
    /// Which links have been dealt with.
    placed: Vec<bool>,
    /// Which directories have a node. Each gets only one, or paths would never end.
    seen: Vec<bool>,
    lost_found: Option<usize>,
    /// The directories under `lost+found` that stand in for lost ones, by record.
    holders: HashMap<u64, usize>,
    index: PathIndex,
}

impl Builder<'_> {
    fn push(&mut self, node: Node) -> usize {
        self.index.nodes.push(node);
        self.index.nodes.len() - 1
    }

    /// Places every name that lies in the directory at `node`, and in those found that way.
    fn expand(&mut self, node: usize) {
        let model = self.model;
        let files = &model.files;
        let mut queue = VecDeque::from([node]);
        while let Some(node) = queue.pop_front() {
            let (record, sequence) = match self.index.nodes[node].file {
                Some(file) => (files[file].record, Some(files[file].sequence)),
                // Only the root is expanded without a record: one lost to damage still holds
                // whatever names it, under any sequence number.
                None => (ROOT, None),
            };
            let first = self
                .links
                .partition_point(|link| link.parent.record < record);
            for at in first..self.links.len() {
                let parent = self.links[at].parent;
                if parent.record != record {
                    break;
                }
                // A stale sequence number refers to a directory this record held earlier.
                if self.placed[at] || sequence.is_some_and(|sequence| sequence != parent.sequence) {
                    continue;
                }
                if let Some(child) = self.attach(node, at)
                    && self.index.nodes[child].is_directory
                {
                    queue.push_back(child);
                }
            }
        }
    }

    /// Gives the link at `at` a node under `parent`, unless it is a second name of a directory.
    fn attach(&mut self, parent: usize, at: usize) -> Option<usize> {
        let (model, link) = (self.model, self.links[at]);
        let file = &model.files[link.file];
        self.placed[at] = true;
        if file.is_directory && mem::replace(&mut self.seen[link.file], true) {
            self.index.dropped.push((file.record, link.parent.record));
            return None;
        }
        let system = self.index.nodes[parent].system || file.record < FIRST_USER_RECORD;
        Some(self.push(Node {
            file: Some(link.file),
            link: Some(link.name),
            parent,
            name: display(&file.names[link.name].name),
            is_directory: file.is_directory,
            system,
        }))
    }

    /// Makes up a directory called `name` under `parent`.
    fn holder(&mut self, parent: usize, name: String) -> usize {
        self.push(Node {
            file: None,
            link: None,
            parent,
            name,
            is_directory: true,
            system: false,
        })
    }

    fn lost_found(&mut self) -> usize {
        match self.lost_found {
            Some(node) => node,
            None => {
                let node = self.holder(0, LOST_FOUND.into());
                self.lost_found = Some(node);
                node
            }
        }
    }

    /// The directory under `lost+found` that stands in for the directory `record` names.
    fn lost(&mut self, record: u64) -> usize {
        if let Some(&node) = self.holders.get(&record) {
            return node;
        }
        let parent = self.lost_found();
        let node = self.holder(parent, format!("#{record}"));
        self.holders.insert(record, node);
        node
    }

    /// Files without any name go by their record number. The records that NTFS merely
    /// reserves among its metadata files are meant to have none.
    fn adopt_nameless(&mut self) {
        let model = self.model;
        for (file, entry) in model.files.iter().enumerate() {
            let reserved = entry.record < FIRST_USER_RECORD && !entry.is_directory;
            if !entry.names.is_empty() || reserved || entry.record == ROOT {
                continue;
            }
            let parent = self.lost_found();
            let node = self.push(Node {
                file: Some(file),
                link: None,
                parent,
                name: format!("#{}", entry.record),
                is_directory: entry.is_directory,
                system: false,
            });
            self.index.orphans.push(node);
            if entry.is_directory {
                self.seen[file] = true;
                self.expand(node);
            }
        }
    }

    /// Names that lie in what is no live directory keep one another company under a stand-in
    /// for it.
    fn adopt_orphans(&mut self) {
        let model = self.model;
        let live = |parent: FileRef| {
            let directory = model.file(parent.record);
            directory.is_some_and(|file| file.is_directory && file.sequence == parent.sequence)
        };
        for at in 0..self.links.len() {
            let parent = self.links[at].parent;
            if self.placed[at] || live(parent) {
                continue;
            }
            let holder = self.lost(parent.record);
            if let Some(node) = self.attach(holder, at) {
                self.index.orphans.push(node);
                if self.index.nodes[node].is_directory {
                    self.expand(node);
                }
            }
        }
    }

    /// Whatever directory is still without a node lies in another such directory, which has
    /// names of its own, or either would have been placed by now. Followed upwards they
    /// therefore run in circles, each of which is cut above one of its members.
    fn cut_cycles(&mut self) {
        let model = self.model;
        let files = &model.files;
        // The way up from each stranded directory: its first name, and the directory that
        // one lies in.
        let mut up = BTreeMap::new();
        for (at, link) in self.links.iter().enumerate() {
            let stranded = files[link.file].is_directory && !self.seen[link.file];
            let parent = files.binary_search_by_key(&link.parent.record, |file| file.record);
            if let (true, Ok(parent)) = (stranded, parent) {
                up.entry(link.file).or_insert((at, parent));
            }
        }
        for &start in up.keys() {
            if self.seen[start] {
                continue;
            }
            let (mut trail, mut position) = (Vec::new(), HashMap::new());
            let mut directory = start;
            let head = loop {
                if let Some(&head) = position.get(&directory) {
                    break head;
                }
                position.insert(directory, trail.len());
                trail.push(directory);
                directory = up[&directory].1;
            };
            let cycle = trail[head..].iter().map(|&member| files[member].record);
            self.index.cycles.push(cycle.collect());
            let (at, parent) = up[&trail[head]];
            let holder = self.lost(files[parent].record);
            if let Some(node) = self.attach(holder, at) {
                self.expand(node);
            }
        }
    }
}

/// A name as it is shown: decoded lossily, and sanitized.
pub(crate) fn display(name: &NtfsName) -> String {
    sanitized(&name.to_string())
}

/// `text` without the control characters that could take over a terminal.
pub(crate) fn sanitized(text: &str) -> String {
    let shown = |c: char| if c.is_control() { '\u{FFFD}' } else { c };
    text.chars().map(shown).collect()
}
