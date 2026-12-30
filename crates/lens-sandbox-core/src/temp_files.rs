use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use base64::Engine;
use nix::errno::Errno;

use crate::mount_points::MountPoints;
use crate::privilege::SandboxCredentials;
use crate::protocol::{FileOwner, PolicyFileResult, Redacted, TempFile};

const DEFAULT_ROOT: &str = "/tmp";
/// The guest init mounts a root-owned tmpfs here, so the workload that owns `/run` cannot rename it away.
const SECRETS_ROOT: &str = "/run/secrets";
pub(crate) const DEFAULT_FILE_MODE: u32 = 0o600;
const STAGING_PREFIX: &str = ".lns-policy-";
/// A directory the root supervisor creates under the shared `/tmp` root is only
/// a path-prefix waypoint to a file that gets chowned to the unprivileged
/// sandbox user. `0o711` (execute, no read) lets that user *traverse* to its
/// file without being able to list the directory, and root keeps ownership so
/// no workload can rename the waypoint out from under a later refresh.
const WAYPOINT_DIR_MODE: u32 = 0o711;
/// A directory the root supervisor creates inside the sandbox home belongs to
/// the workload: the agent has to list it and add siblings of the delivered
/// file (`~/.claude` needs `settings.json` and `todos/` next to
/// `.credentials.json`). It is chowned to the sandbox user with `0o700`.
const WORKLOAD_DIR_MODE: u32 = 0o700;

/// What the root supervisor does with a directory it *creates* on the way to
/// the delivered file. A directory that already exists is never chowned or
/// chmod'd under either variant — handing over a pre-existing directory would
/// let a policy frame grab any directory the supervisor can traverse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NewDirs {
    /// Root-owned and traverse-only, for a shared root like `/tmp`.
    Waypoint,
    /// Chowned to the sandbox user and `0o700`, so the workload can use it.
    WorkloadOwned,
}

/// What a root lets a policy file do beneath it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RootKind {
    /// Any depth, with the directories the walk creates finished per [`NewDirs`].
    Tree(NewDirs),
    /// One level only, and only while the root is a root-owned mount made at exactly that place.
    Secrets,
}

impl NewDirs {
    /// One source for the mode, because the walk that creates a directory and
    /// the hand-over that finishes it must not disagree about it.
    fn mode(self) -> u32 {
        match self {
            Self::Waypoint => WAYPOINT_DIR_MODE,
            Self::WorkloadOwned => WORKLOAD_DIR_MODE,
        }
    }
}

/// Report a root problem once per process instead of once per policy frame.
///
/// The refresh rebuilds [`FileRoots`] from the sandbox credentials on every
/// frame, and those credentials are resolved at startup and never change. A home
/// this machine cannot use is therefore the same fact on every frame, and
/// repeating it turns a real signal into log noise. The first frame reports each
/// distinct reason; later ones stay quiet.
fn warn_once(key: String, warn: impl FnOnce()) {
    static SEEN: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);
    // A poisoned lock means another thread panicked while holding it. Warning
    // one extra time is the harmless outcome, so treat it as not-yet-reported.
    let first_time = SEEN.lock().map(|mut seen| seen.insert(key)).unwrap_or(true);
    if first_time {
        warn();
    }
}

#[derive(Debug, Clone)]
struct Root {
    components: Vec<OsString>,
    kind: RootKind,
    /// Set only on the root `with_home` pushed, so refusing the home removes
    /// that one root and never a same-valued root somebody else added.
    from_home: bool,
}

/// Where policy files may land. Every requested path must resolve inside one of
/// the allowed roots; anything else is refused before a single syscall runs.
///
/// The default is `/tmp`, plus `/run/secrets` for files directly beneath it
/// while it is a root-owned mount made at that place. The only other widening is
/// the sandbox home, whose created directories are handed to the workload, while
/// `/tmp` keeps them root-owned and traverse-only. A path at or under `/run/secrets` binds only that root, and is
/// refused where it is absent. Any other path binds to the longest root that contains it, and to the last-added of
/// two equal ones, so a home nested inside another root — or duplicating one — still gets its own policy.
#[derive(Debug, Clone)]
struct FileRoots {
    roots: Vec<Root>,
    home: Option<Vec<OsString>>,
    mounts: Option<Arc<MountPoints>>,
}

impl Default for FileRoots {
    fn default() -> Self {
        Self {
            roots: vec![
                Root::fixed(DEFAULT_ROOT, RootKind::Tree(NewDirs::Waypoint)),
                Root::fixed(SECRETS_ROOT, RootKind::Secrets),
            ],
            home: None,
            mounts: None,
        }
    }
}

impl Root {
    fn fixed(path: &str, kind: RootKind) -> Self {
        Self {
            components: path
                .split('/')
                .filter(|s| !s.is_empty())
                .map(OsString::from)
                .collect(),
            kind,
            from_home: false,
        }
    }
}

impl FileRoots {
    /// The roots policy files are allowed to land in for a given sandbox user:
    /// the default `/tmp`, plus that user's home so a `~/…` path resolves. A
    /// user whose passwd home is `/` contributes no root — widening to the
    /// whole filesystem is never implied.
    fn for_sandbox(sandbox_creds: Option<&SandboxCredentials>) -> Self {
        Self::rooted_at_home(sandbox_creds.map(SandboxCredentials::home))
    }

    /// The fallback is deliberate and loud: an unusable home contributes no
    /// root, so a `~/…` path is refused outright rather than quietly landing
    /// somewhere the sender did not name.
    fn rooted_at_home(home: Option<&str>) -> Self {
        let base = Self::default();
        let Some(home) = home else {
            return base;
        };
        match base.clone().with_home(home) {
            Ok(roots) => roots,
            Err(reason) => {
                warn_once(format!("home {home}: {reason}"), || {
                    tracing::warn!(
                        home,
                        reason,
                        "sandbox home is unusable as a policy-file root; `~/` paths will be refused"
                    );
                });
                base
            }
        }
    }

    /// A request file never lands under `/run/secrets`, which holds only what a policy frame delivers.
    fn for_requests(sandbox_creds: Option<&SandboxCredentials>) -> Self {
        Self::for_sandbox(sandbox_creds).without_secrets()
    }

    fn without_secrets(mut self) -> Self {
        self.roots.retain(|r| r.kind != RootKind::Secrets);
        self
    }

    fn on_mounts(mut self, mounts: Option<Arc<MountPoints>>) -> Self {
        self.mounts = mounts;
        self
    }

    /// Set the home directory a leading `~` expands against, and allow it as a
    /// root.
    fn with_home(mut self, home: impl AsRef<Path>) -> Result<Self, String> {
        let components = root_components(home.as_ref())?;
        if components.is_empty() {
            return Err("sandbox home must not be the filesystem root".to_string());
        }
        if components.starts_with(&secrets_components()) {
            return Err(format!(
                "sandbox home must not be at or inside {SECRETS_ROOT}, which takes only policy-frame files"
            ));
        }
        self.home = Some(components.clone());
        self.roots.push(Root {
            components,
            kind: RootKind::Tree(NewDirs::WorkloadOwned),
            from_home: true,
        });
        Ok(self)
    }

    /// Drop a sandbox home this machine cannot safely use as a root, so an
    /// unusable home costs `~/` expansion rather than the whole batch.
    ///
    /// The home comes from passwd, which a custom image controls, so it is the
    /// one root that has to earn its place: a home pointing somewhere the
    /// sandbox user does not own would let `owner: root` plant a file in a
    /// privileged directory. The check reads the uid off the fd `open_root`
    /// returns rather than off the path, so it describes the inode the walk
    /// opened. It is still advisory across calls — the walk re-opens by path
    /// later, so a rename between the two is not covered; `O_NOFOLLOW` means a
    /// swap to a symlink fails closed, and a swap to another real directory the
    /// sandbox user owns grants nothing it did not already have.
    fn usable(&self, fs: &dyn TempFs, sandbox_uid: Option<u32>) -> Self {
        let Some(home) = &self.home else {
            return self.clone();
        };
        let path = render(home, &[]);
        let refuse = |reason: String| {
            warn_once(format!("refused home {}: {reason}", path.display()), || {
                tracing::warn!(
                    home = %path.display(),
                    reason,
                    "refusing the sandbox home as a policy-file root; `~/` paths will be refused"
                );
            });
            Self {
                roots: self
                    .roots
                    .iter()
                    .filter(|r| !r.from_home)
                    .cloned()
                    .collect(),
                home: None,
                mounts: self.mounts.clone(),
            }
        };
        let dir = match fs.open_root(&path) {
            Ok(dir) => dir,
            Err(e) => return refuse(format!("it cannot be opened ({e})")),
        };
        match (dir.owner_uid(), sandbox_uid) {
            (_, None) => {
                refuse("the sandbox uid is unknown, so its ownership cannot be checked".to_string())
            }
            (Err(e), _) => refuse(format!("its owner cannot be read ({e})")),
            (Ok(owner), Some(uid)) if owner != uid => refuse(format!(
                "it is owned by uid {owner}, not the sandbox user {uid}"
            )),
            _ => self.clone(),
        }
    }

    fn primary(&self) -> &[OsString] {
        self.roots
            .first()
            .map(|r| r.components.as_slice())
            .unwrap_or(&[])
    }

    /// Validate a requested path lexically and bind it to the allowed root it
    /// belongs to.
    ///
    /// Every separator-delimited segment must be a normal name; `..` and `.` are
    /// rejected so no component can redirect the directory walk. A leading `~/`
    /// expands against the sandbox home. A relative path resolves under the
    /// primary root. An absolute path must sit strictly inside one of the roots.
    /// One at or under `/run/secrets` binds that root whatever else covers it;
    /// any other binds to the longest root — the last added, where two are
    /// equal, so a home that duplicates an existing root still gets its own policy.
    fn resolve(&self, requested: &str) -> Result<ResolvedPath, String> {
        if requested.is_empty() {
            return Err("temp file path is empty".to_string());
        }
        let absolute = self.to_absolute(requested)?;
        let root = if absolute.starts_with(&secrets_components()) {
            self.roots
                .iter()
                .find(|r| r.kind == RootKind::Secrets)
                .ok_or_else(|| {
                    format!(
                        "temp file path is outside the allowed roots: {requested} ({SECRETS_ROOT} takes only policy-frame files)"
                    )
                })?
        } else {
            self.longest_root_holding(&absolute).ok_or_else(|| {
                format!("temp file path is outside the allowed roots: {requested}")
            })?
        };

        let components = absolute[root.components.len()..].to_vec();
        if components.is_empty() {
            return Err(format!(
                "temp file path names no file under it: {requested}"
            ));
        }
        if root.kind == RootKind::Secrets && components.len() != 1 {
            return Err(format!(
                "temp file path must name a file directly under {SECRETS_ROOT}: {requested}"
            ));
        }

        Ok(ResolvedPath {
            root: root.components.clone(),
            components,
            kind: root.kind,
            mounts: self.mounts.clone(),
        })
    }

    fn longest_root_holding(&self, absolute: &[OsString]) -> Option<&Root> {
        self.roots
            .iter()
            .filter(|root| absolute.starts_with(&root.components))
            .max_by_key(|root| root.components.len())
    }

    fn to_absolute(&self, requested: &str) -> Result<Vec<OsString>, String> {
        let bytes = requested.as_bytes();

        if bytes.first() == Some(&b'~') {
            let rest = match bytes.get(1) {
                None => {
                    return Err(format!(
                        "temp file path names no file under it: {requested}"
                    ));
                }
                Some(&b'/') => &bytes[2..],
                Some(_) => {
                    return Err(format!(
                        "temp file path may only use `~/` for the sandbox home: {requested}"
                    ));
                }
            };
            let home = self.home.as_ref().ok_or_else(|| {
                format!("temp file path uses `~` but no sandbox home is known: {requested}")
            })?;
            return join(home, rest, requested);
        }

        if bytes.first() == Some(&b'/') {
            return join(&[], &bytes[1..], requested);
        }

        join(self.primary(), bytes, requested)
    }
}

fn secrets_components() -> Vec<OsString> {
    Root::fixed(SECRETS_ROOT, RootKind::Secrets).components
}

/// An allowed root plus the safe, root-relative component sequence beneath it.
#[derive(Debug)]
struct ResolvedPath {
    root: Vec<OsString>,
    components: Vec<OsString>,
    kind: RootKind,
    mounts: Option<Arc<MountPoints>>,
}

impl ResolvedPath {
    fn display(&self) -> String {
        render(&self.root, &self.components)
            .to_string_lossy()
            .to_string()
    }

    fn root_path(&self) -> PathBuf {
        render(&self.root, &[])
    }

    /// A directory is admitted only on a trusted mount that still sits at or above it.
    fn admits(&self, dir: &dyn DirHandle, depth: usize) -> bool {
        let Some(mounts) = &self.mounts else {
            return true;
        };
        let path: Vec<OsString> = self
            .root
            .iter()
            .chain(&self.components[..depth])
            .cloned()
            .collect();
        dir.mount_id().is_ok_and(|id| mounts.holds(id, &path))
    }

    /// The secrets root fails closed unless it is still the root-owned mount the guest init made at that place.
    fn refuse_unless_secrets_root(&self, dir: &dyn DirHandle) -> Result<(), String> {
        let refuse = |why: String| {
            Err(format!(
                "refusing to write under {}: {why}",
                self.root_path().display()
            ))
        };
        let Some(mounts) = &self.mounts else {
            return refuse("no trusted mounts to check it against".to_string());
        };
        match dir.mount_id() {
            Err(e) => return refuse(format!("its mount cannot be read ({e})")),
            Ok(id) if !mounts.sits_at(id, &self.root) => {
                return refuse("it is not a mount made at that place".to_string());
            }
            Ok(_) => {}
        }
        match dir.owner_uid() {
            Ok(0) => Ok(()),
            Ok(uid) => refuse(format!("it is owned by uid {uid}, not root")),
            Err(e) => refuse(format!("its owner cannot be read ({e})")),
        }
    }

    /// Whether the directory holding the file, reached at `depth`, is still one this module may unlink from.
    fn removable_from(&self, dir: &dyn DirHandle, depth: usize) -> bool {
        match self.kind {
            RootKind::Secrets => self.refuse_unless_secrets_root(dir).is_ok(),
            RootKind::Tree(_) => self.admits(dir, depth),
        }
    }

    fn refuse_unless_admitted(&self, dir: &dyn DirHandle, depth: usize) -> Result<(), String> {
        if self.admits(dir, depth) {
            return Ok(());
        }
        Err(format!(
            "refusing to write under {}: it is not on a mount trusted at that place",
            render(&self.root, &self.components[..depth]).display()
        ))
    }
}

fn render(root: &[OsString], components: &[OsString]) -> PathBuf {
    let mut path = PathBuf::from("/");
    for comp in root.iter().chain(components) {
        path.push(comp);
    }
    path
}

/// Append a requested tail to a prefix, one separator-delimited segment at a
/// time. An empty segment — a doubled or trailing separator — is dropped, which
/// is exactly what the `Path::strip_prefix` this replaced did via `Components`,
/// so a sender's `/tmp//x` or `/tmp/x/` keeps resolving instead of failing the
/// whole all-or-nothing batch. `.` and `..` are the unsafe forms and stay
/// rejected: they redirect the walk, whereas a redundant separator cannot.
fn join(prefix: &[OsString], tail: &[u8], requested: &str) -> Result<Vec<OsString>, String> {
    let mut components = prefix.to_vec();
    for segment in tail.split(|b| *b == b'/') {
        if segment.is_empty() {
            continue;
        }
        if segment == b"." || segment == b".." {
            return Err(format!(
                "temp file path contains an unsafe component: {requested}"
            ));
        }
        components.push(OsString::from_vec(segment.to_vec()));
    }
    Ok(components)
}

/// Split an allowed root into components, rejecting a relative root or one
/// carrying `.` / `..`. Repeated and trailing separators are tolerated because a
/// root is operator configuration, not an agent-supplied path.
fn root_components(root: &Path) -> Result<Vec<OsString>, String> {
    let bytes = root.as_os_str().as_bytes();
    if bytes.first() != Some(&b'/') {
        return Err(format!(
            "allowed root must be absolute: {}",
            root.to_string_lossy()
        ));
    }
    let mut components = Vec::new();
    for segment in bytes[1..].split(|b| *b == b'/') {
        if segment.is_empty() {
            continue;
        }
        if segment == b"." || segment == b".." {
            return Err(format!(
                "allowed root contains an unsafe component: {}",
                root.to_string_lossy()
            ));
        }
        components.push(OsString::from_vec(segment.to_vec()));
    }
    Ok(components)
}

/// Port over the directory-walk + file-create syscalls so symlink rejection,
/// EEXIST tolerance, O_EXCL collisions, chown, and chmod are unit-testable
/// without root or a real filesystem.
trait TempFs {
    fn open_root(&self, root: &Path) -> Result<Box<dyn DirHandle>, Errno>;
}

trait DirHandle {
    fn open_child_dir(&self, name: &OsStr) -> Result<Box<dyn DirHandle>, Errno>;
    fn make_child_dir(&self, name: &OsStr, mode: u32) -> Result<(), Errno>;
    fn create_child_file(&self, name: &OsStr, mode: u32) -> Result<Box<dyn FileHandle>, Errno>;
    /// Unlink a child of this directory by name. Operates on the directory fd,
    /// so a symlink at `name` unlinks the link itself rather than its target.
    fn unlink_child(&self, name: &OsStr) -> Result<(), Errno>;
    /// Remove an empty child directory. Only ever called on one this walk just
    /// created, to undo an open or a hand-over that failed after the mkdir.
    fn remove_child_dir(&self, name: &OsStr) -> Result<(), Errno>;
    /// Rename a child over another child of this same directory, replacing (never following) whatever `to` names.
    fn rename_child(&self, from: &OsStr, to: &OsStr) -> Result<(), Errno>;
    /// The uid owning this directory, read from the open fd rather than the
    /// path, so the answer describes the inode the caller already holds.
    fn owner_uid(&self) -> Result<u32, Errno>;
    fn mount_id(&self) -> Result<u64, Errno>;
    fn chown(&self, uid: u32, gid: u32) -> Result<(), Errno>;
    fn chmod(&self, mode: u32) -> Result<(), Errno>;
}

trait FileHandle {
    fn write_all(&mut self, data: &[u8]) -> Result<(), Errno>;
    fn chown(&self, uid: u32, gid: u32) -> Result<(), Errno>;
    fn chmod(&self, mode: u32) -> Result<(), Errno>;
}

/// Replace the policy files on disk, one file at a time, and say what landed.
///
/// Each file of the new set is written to a staging sibling and renamed over
/// its path, so it holds either its previous content or the new one, never
/// neither. A file that fails keeps its previous content, and stays tracked if
/// it was. Only then are the tracked paths the new set no longer lists removed,
/// and the files that failed are tried once more, since a removed path may have
/// been in their way.
/// A frame none of whose entries can be prepared leaves the last good set
/// exactly where it was and returns `tracked: None`.
fn refresh_policy_files_with(
    fs: &dyn TempFs,
    old_paths: &[String],
    files: Option<&[TempFile]>,
    creds: Option<(u32, u32)>,
    roots: &FileRoots,
) -> PolicyRefresh {
    let Some(files) = files.filter(|f| !f.is_empty()) else {
        warn_unremovable(remove_temp_files_with(fs, old_paths, roots));
        return PolicyRefresh {
            tracked: Some(Vec::new()),
            results: Vec::new(),
        };
    };

    let prepared = prepare_each(fs, files, creds, roots);
    if prepared.iter().all(Result::is_err) {
        let results = prepared
            .into_iter()
            .filter_map(Result::err)
            .map(Refused::into_result)
            .collect();
        tracing::warn!("refusing a malformed policy file set; keeping the previous one");
        return PolicyRefresh {
            tracked: None,
            results,
        };
    }

    let mut placed: Vec<Placement> = prepared
        .into_iter()
        .map(|entry| {
            entry.map(|entry| {
                let landed = place_one(fs, &entry, creds);
                (entry, landed)
            })
        })
        .collect();
    let listed: HashSet<String> = placed
        .iter()
        .flatten()
        .map(|(entry, _)| entry.resolved.display())
        .collect();

    let dropped: Vec<String> = old_paths
        .iter()
        .filter(|path| !listed.contains(path.as_str()))
        .cloned()
        .collect();
    warn_unremovable(remove_temp_files_with(fs, &dropped, roots));
    if !dropped.is_empty() {
        retry_failed(fs, &mut placed, creds);
    }

    let mut tracked: Vec<String> = Vec::new();
    let mut results = Vec::with_capacity(placed.len());
    for entry in placed {
        let (entry, landed) = match entry {
            Ok(placed) => placed,
            Err(refused) => {
                tracing::warn!(
                    reason = refused.reason,
                    "skipping one policy file; the rest of the batch still lands"
                );
                results.push(refused.into_result());
                continue;
            }
        };
        let display = entry.resolved.display();
        let keep = landed.is_ok() || old_paths.contains(&display);
        if keep && !tracked.contains(&display) {
            tracked.push(display);
        }
        results.push(match landed {
            Ok(()) => PolicyFileResult::written(entry.requested),
            Err(reason) => {
                tracing::warn!(reason, "policy file not written; any previous one stays");
                PolicyFileResult::failed(entry.requested, reason)
            }
        });
    }

    tracing::info!(count = tracked.len(), "placed policy files");
    PolicyRefresh {
        tracked: Some(tracked),
        results,
    }
}

/// An entry with the outcome of placing it, or the reason it could not be prepared.
type Placement = Result<(PreparedFile, Result<(), String>), Refused>;

/// A removed path can be what stood in a failed file's way, as a file does where the new set wants a directory, so each failure gets one more try.
fn retry_failed(fs: &dyn TempFs, placed: &mut [Placement], creds: Option<(u32, u32)>) {
    for (entry, landed) in placed.iter_mut().flatten() {
        if landed.is_err() {
            *landed = place_one(fs, entry, creds);
        }
    }
}

fn warn_unremovable(reasons: Vec<String>) {
    for reason in reasons {
        tracing::warn!(
            reason,
            "policy file left in place: it is no longer removable"
        );
    }
}

/// What a policy refresh left on disk, and what became of each file the frame asked for.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PolicyRefresh {
    /// `None` keeps the tracked set as it was; `Some` replaces it, empty included.
    pub tracked: Option<Vec<String>>,
    /// One per requested file, in the frame's order; empty when the frame named no files.
    pub results: Vec<PolicyFileResult>,
}

/// The real-filesystem entry point for the refresh described below.
///
/// The roots are derived here rather than passed in, so the only sandbox
/// credentials in play are the ones the caller hands over. Taking both would let
/// a call site resolve paths against one user's home and chown the files to
/// another — the same divergence `Prepared.workload` closes one level down.
pub async fn refresh_policy_files(
    old_paths: &[String],
    files: Option<&[TempFile]>,
    sandbox_creds: Option<&SandboxCredentials>,
    mounts: Option<Arc<MountPoints>>,
) -> PolicyRefresh {
    refresh_policy_files_with(
        &RealTempFs,
        old_paths,
        files,
        raw_creds(sandbox_creds),
        &FileRoots::for_sandbox(sandbox_creds).on_mounts(mounts),
    )
}

fn raw_creds(sandbox_creds: Option<&SandboxCredentials>) -> Option<(u32, u32)> {
    sandbox_creds.map(|c| {
        let (uid, gid) = c.uid_gid();
        (uid.as_raw(), gid.as_raw())
    })
}

/// One entry, resolved and decoded, with nothing left to fail but the syscalls.
#[derive(Debug)]
struct Prepared {
    entries: Vec<PreparedFile>,
    /// Carried from prepare so the write phase cannot be handed a different
    /// sandbox user — or none — and silently skip every directory hand-over.
    workload: Option<(u32, u32)>,
}

struct PreparedFile {
    requested: String,
    resolved: ResolvedPath,
    bytes: Vec<u8>,
    mode: Option<u32>,
    file_owner: Option<(u32, u32)>,
}

impl std::fmt::Debug for PreparedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedFile")
            .field("requested", &self.requested)
            .field("resolved", &self.resolved)
            .field("bytes", &Redacted)
            .field("mode", &self.mode)
            .field("file_owner", &self.file_owner)
            .finish()
    }
}

/// Resolve and decode a whole batch without touching the filesystem, so a
/// malformed entry is refused while the previous set is still on disk.
///
/// Every cheap check lives here — path resolution, `~` expansion, root
/// membership, the content-field arity, base64 decoding — and none of them can
/// fail once [`write_prepared_with`] starts. The one thing this does open is the
/// roots, read-only, to decide which of them are usable.
///
/// The refusal is per entry, not per batch. An image whose passwd home this
/// machine cannot use makes every `~/…` entry unresolvable, and failing the
/// whole frame on that would cost the sibling `/tmp` entries — the AWS
/// credentials and the kubeconfig — that resolve perfectly well. So each entry
/// that fails is dropped with a warning, and only a batch where *nothing*
/// survives is refused, which is what keeps the previous set on disk.
///
/// A dropped entry still costs its own previous file: [`refresh_policy_files_with`]
/// lists it nowhere, so it is removed with the paths the new set dropped. That
/// is the fail-closed side of the trade — a credential the new policy could not
/// restate is deleted rather than left behind stale.
fn prepare_with(
    fs: &dyn TempFs,
    files: &[TempFile],
    creds: Option<(u32, u32)>,
    roots: &FileRoots,
) -> Result<Prepared, String> {
    let mut entries = Vec::with_capacity(files.len());
    let mut refused = Vec::new();
    for entry in prepare_each(fs, files, creds, roots) {
        match entry {
            Ok(entry) => entries.push(entry),
            Err(Refused { reason, .. }) => refused.push(reason),
        }
    }

    if entries.is_empty() && !refused.is_empty() {
        return Err(refused.join("; "));
    }
    for reason in refused {
        tracing::warn!(
            reason,
            "skipping one policy file; the rest of the batch still lands"
        );
    }
    Ok(Prepared {
        entries,
        workload: creds,
    })
}

/// An entry that could not be prepared, under the path the frame spelled.
struct Refused {
    requested: String,
    reason: String,
}

impl Refused {
    fn into_result(self) -> PolicyFileResult {
        PolicyFileResult::failed(self.requested, self.reason)
    }
}

/// Each entry of a batch prepared on its own, in the batch's order.
fn prepare_each(
    fs: &dyn TempFs,
    files: &[TempFile],
    creds: Option<(u32, u32)>,
    roots: &FileRoots,
) -> Vec<Result<PreparedFile, Refused>> {
    let roots = roots.usable(fs, creds.map(|(uid, _)| uid));
    files
        .iter()
        .map(|f| {
            prepare_one(&roots, f, creds).map_err(|reason| Refused {
                requested: f.path.clone(),
                reason,
            })
        })
        .collect()
}

fn prepare_one(
    roots: &FileRoots,
    f: &TempFile,
    creds: Option<(u32, u32)>,
) -> Result<PreparedFile, String> {
    Ok(PreparedFile {
        requested: f.path.clone(),
        resolved: roots.resolve(&f.path)?,
        bytes: file_bytes(f)?,
        mode: f.mode,
        file_owner: owner_creds(f, creds),
    })
}

/// Write a prepared batch. Everything left here can only fail on a syscall.
///
/// All-or-nothing: if any file fails, roll back the files already created so
/// the batch never leaves half-written, sandbox-owned secret files behind.
/// A leaked partial would otherwise be untracked by the caller (never
/// cleaned) and, because creation is `O_EXCL`, would make every later
/// refresh of that path fail closed forever as a phantom "hostile pre-plant".
///
/// Rollback is file-only: `remove_one` unlinks the final (file) component but
/// does not `rmdir` the intermediate directories the walk may have created.
/// That residue is harmless — empty directories that the next refresh's
/// EEXIST-tolerant `mkdirat` + `O_NOFOLLOW` `openat` re-traverses cleanly — so
/// a fully clean, dir-inclusive rollback isn't worth the extra unwind.
fn write_prepared_with(fs: &dyn TempFs, prepared: &Prepared) -> Result<Vec<String>, String> {
    let mut written: Vec<(&ResolvedPath, String)> = Vec::with_capacity(prepared.entries.len());
    for e in &prepared.entries {
        match write_one(
            fs,
            &e.resolved,
            &e.bytes,
            e.mode,
            e.file_owner,
            prepared.workload,
        ) {
            Ok(path) => written.push((&e.resolved, path)),
            Err(failure) => {
                for (resolved, _) in &written {
                    remove_one(fs, resolved);
                }
                return Err(failure);
            }
        }
    }
    Ok(written.into_iter().map(|(_, path)| path).collect())
}

fn write_temp_files_with(
    fs: &dyn TempFs,
    files: &[TempFile],
    creds: Option<(u32, u32)>,
    roots: &FileRoots,
) -> Result<Vec<String>, String> {
    write_prepared_with(fs, &prepare_with(fs, files, creds, roots)?)
}

/// Write the files one request carries — an `exec`, a `spawn`, an agent turn —
/// for the caller to remove with [`remove_temp_files`] when that request ends.
///
/// The policy path is [`refresh_policy_files`], and the two differ in who
/// keeps the books. A policy set is tracked across frames by this crate, so a
/// malformed batch keeps the previous set and returns nothing to the caller.
/// Request files are tracked by the caller, live for one child process, and a
/// malformed entry is that request's error to report — so this returns it.
/// Same roots and ownership hand-over, except `/run/secrets`, which takes only
/// policy-frame files; unlike a policy refresh, the write is all-or-nothing and
/// never replaces a file already at a path.
pub fn write_temp_files(
    files: &[TempFile],
    sandbox_creds: Option<&SandboxCredentials>,
) -> Result<Vec<String>, String> {
    write_temp_files_with(
        &RealTempFs,
        files,
        raw_creds(sandbox_creds),
        &FileRoots::for_requests(sandbox_creds),
    )
}

/// Remove what [`write_temp_files`] wrote.
///
/// Takes the same credentials, because a `~/…` path resolves against that
/// user's home and nothing else; handing over different ones would resolve the
/// recorded paths somewhere the writer never touched. A path that no longer
/// resolves is left in place and said so, not treated as an error — the file
/// was this process's own, and refusing the rest over one would strand more.
pub fn remove_temp_files(paths: &[String], sandbox_creds: Option<&SandboxCredentials>) {
    for reason in
        remove_temp_files_with(&RealTempFs, paths, &FileRoots::for_requests(sandbox_creds))
    {
        tracing::warn!(reason, "temp file left in place: it is no longer removable");
    }
}

/// The exact bytes to deliver. `content` and `contentB64` are mutually
/// exclusive, and one of them is required — an entry that sets both, or
/// neither, is a malformed policy and fails the batch rather than silently
/// picking one or writing an empty file.
fn file_bytes(f: &TempFile) -> Result<Vec<u8>, String> {
    match (&f.content, &f.content_b64) {
        (Some(_), Some(_)) => Err(format!(
            "temp file sets both content and contentB64: {}",
            f.path
        )),
        (Some(text), None) => Ok(text.as_bytes().to_vec()),
        (None, Some(encoded)) => base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| format!("temp file contentB64 is not valid base64: {}", f.path)),
        (None, None) => Err(format!(
            "temp file sets neither content nor contentB64: {}",
            f.path
        )),
    }
}

/// The uid/gid the delivered file is chowned to, or `None` to leave it owned by
/// the root supervisor that created it.
fn owner_creds(f: &TempFile, sandbox: Option<(u32, u32)>) -> Option<(u32, u32)> {
    match f.owner.unwrap_or(FileOwner::Workload) {
        FileOwner::Workload => sandbox,
        FileOwner::Root => None,
    }
}

/// Best-effort symlink-safe removal of a previously-written temp file. Re-walks
/// the path with `O_NOFOLLOW` exactly like the writer, then unlinks the final
/// component via the directory fd — so a parent component the agent swapped for
/// a symlink between refreshes can't redirect the root supervisor's unlink at
/// an attacker-chosen target. A missing or planted-symlink component is treated
/// as "nothing safe to remove" and skipped.
fn remove_one(fs: &dyn TempFs, resolved: &ResolvedPath) {
    let Some((file_name, dir_components)) = resolved.components.split_last() else {
        return;
    };
    let Ok(mut dir) = fs.open_root(&resolved.root_path()) else {
        return;
    };
    for comp in dir_components {
        match dir.open_child_dir(comp) {
            Ok(child) => dir = child,
            Err(_) => return,
        }
    }
    if resolved.removable_from(dir.as_ref(), dir_components.len()) {
        let _ = dir.unlink_child(file_name);
    }
}

/// Open the directory that holds the delivered file, creating the missing
/// components on the way. A component this walk creates is finished according to
/// the root's [`NewDirs`] policy; a component that already exists is opened and
/// otherwise untouched.
fn walk_to_parent(
    fs: &dyn TempFs,
    resolved: &ResolvedPath,
    dir_components: &[OsString],
    workload: Option<(u32, u32)>,
) -> Result<Box<dyn DirHandle>, String> {
    let root = resolved.root_path();
    let mut dir = fs
        .open_root(&root)
        .map_err(|e| format!("open root {}: {e}", root.display()))?;

    let new_dirs = match resolved.kind {
        RootKind::Secrets if dir_components.is_empty() => {
            resolved.refuse_unless_secrets_root(dir.as_ref())?;
            return Ok(dir);
        }
        RootKind::Secrets => {
            return Err(format!(
                "refusing to create a directory under {SECRETS_ROOT}"
            ));
        }
        RootKind::Tree(new_dirs) => new_dirs,
    };
    let dir_mode = new_dirs.mode();

    for (depth, comp) in dir_components.iter().enumerate() {
        resolved.refuse_unless_admitted(dir.as_ref(), depth)?;
        let created = match dir.make_child_dir(comp, dir_mode) {
            Ok(()) => true,
            Err(Errno::EEXIST) => false,
            Err(e) => return Err(format!("mkdir {}: {e}", comp.to_string_lossy())),
        };
        let parent = dir;
        let finished = parent
            .open_child_dir(comp)
            .map_err(|e| {
                format!(
                    "open dir component {} under {}: {e}",
                    comp.to_string_lossy(),
                    root.display()
                )
            })
            .and_then(|child| {
                if created && new_dirs == NewDirs::WorkloadOwned {
                    hand_dir_to_workload(child.as_ref(), comp, dir_mode, workload)?;
                }
                Ok(child)
            });
        dir = match finished {
            Ok(child) => child,
            // A dir left half-finished is wedged: the next refresh reads EEXIST
            // as pre-existing and by design never retries the hand-over, so undo
            // what this walk created and let that refresh start over.
            Err(failure) => {
                if created && let Err(e) = parent.remove_child_dir(comp) {
                    tracing::warn!(
                        dir = %comp.to_string_lossy(),
                        error = %e,
                        "could not undo a half-created policy directory; a later refresh will read it as pre-existing and skip the hand-over"
                    );
                }
                return Err(failure);
            }
        };
    }
    resolved.refuse_unless_admitted(dir.as_ref(), dir_components.len())?;

    Ok(dir)
}

/// Finish a directory this walk just created so the workload can actually use
/// it: `0o700` and owned by the sandbox user. The chmod is explicit because the
/// supervisor's umask can strip bits off the `mkdirat` mode.
fn hand_dir_to_workload(
    dir: &dyn DirHandle,
    name: &OsStr,
    mode: u32,
    workload: Option<(u32, u32)>,
) -> Result<(), String> {
    let name = name.to_string_lossy();
    dir.chmod(mode)
        .map_err(|e| format!("chmod dir {name}: {e}"))?;
    if let Some((uid, gid)) = workload {
        dir.chown(uid, gid)
            .map_err(|e| format!("chown dir {name}: {e}"))?;
    }
    Ok(())
}

fn write_one(
    fs: &dyn TempFs,
    resolved: &ResolvedPath,
    content: &[u8],
    mode: Option<u32>,
    file_owner: Option<(u32, u32)>,
    workload: Option<(u32, u32)>,
) -> Result<String, String> {
    let display = resolved.display();

    let (file_name, dir_components) = resolved
        .components
        .split_last()
        .ok_or_else(|| format!("temp file path is empty: {display}"))?;

    let dir = walk_to_parent(fs, resolved, dir_components, workload)?;

    let file_mode = mode.unwrap_or(DEFAULT_FILE_MODE);
    let file = dir
        .create_child_file(file_name, file_mode)
        .map_err(|e| format!("create {display}: {e}"))?;
    fill(file, content, file_mode, file_owner, &display)?;
    Ok(display)
}

/// Write a policy file to a staging sibling and rename it over its path.
fn place_one(
    fs: &dyn TempFs,
    entry: &PreparedFile,
    workload: Option<(u32, u32)>,
) -> Result<(), String> {
    let resolved = &entry.resolved;
    let display = resolved.display();
    let (file_name, dir_components) = resolved
        .components
        .split_last()
        .ok_or_else(|| format!("temp file path is empty: {display}"))?;

    let dir = walk_to_parent(fs, resolved, dir_components, workload)?;

    let file_mode = entry.mode.unwrap_or(DEFAULT_FILE_MODE);
    let (staged, file) = create_staged(dir.as_ref(), file_mode)
        .map_err(|e| format!("create a staging file beside {display}: {e}"))?;
    let landed = fill(file, &entry.bytes, file_mode, entry.file_owner, &display).and_then(|()| {
        dir.rename_child(&staged, file_name)
            .map_err(|e| format!("rename over {display}: {e}"))
    });
    if landed.is_err()
        && let Err(e) = dir.unlink_child(&staged)
    {
        tracing::warn!(
            staged = %staged.to_string_lossy(),
            error = %e,
            "could not remove the staging file of a policy file that did not land"
        );
    }
    landed
}

/// Bounds the retries when a staging name is taken, as one the workload planted would be.
const STAGING_ATTEMPTS: usize = 8;

fn create_staged(dir: &dyn DirHandle, mode: u32) -> Result<(OsString, Box<dyn FileHandle>), Errno> {
    for _ in 0..STAGING_ATTEMPTS {
        let name = OsString::from(format!("{STAGING_PREFIX}{:016x}", rand::random::<u64>()));
        match dir.create_child_file(&name, mode) {
            Ok(file) => return Ok((name, file)),
            Err(Errno::EEXIST) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(Errno::EEXIST)
}

fn fill(
    mut file: Box<dyn FileHandle>,
    content: &[u8],
    mode: u32,
    file_owner: Option<(u32, u32)>,
    display: &str,
) -> Result<(), String> {
    file.write_all(content)
        .map_err(|e| format!("write {display}: {e}"))?;
    file.chmod(mode)
        .map_err(|e| format!("chmod {display}: {e}"))?;
    if let Some((uid, gid)) = file_owner {
        file.chown(uid, gid)
            .map_err(|e| format!("chown {display}: {e}"))?;
    }
    Ok(())
}

/// Deliberately does not call [`FileRoots::usable`]: these paths are ones the
/// writer produced and recorded, so re-validating them against roots that may
/// have changed since could strand a file this process created. `O_NOFOLLOW`
/// still guards the walk.
fn remove_temp_files_with(fs: &dyn TempFs, paths: &[String], roots: &FileRoots) -> Vec<String> {
    let mut unresolved = Vec::new();
    for path in paths {
        match roots.resolve(path) {
            Ok(resolved) => remove_one(fs, &resolved),
            Err(reason) => unresolved.push(reason),
        }
    }
    unresolved
}

struct RealTempFs;

struct RealDir(std::os::fd::OwnedFd);

struct RealFile(std::os::fd::OwnedFd);

impl TempFs for RealTempFs {
    /// Walk the root one component at a time with `O_NOFOLLOW` instead of
    /// opening it by full path, so a symlink anywhere in the root — not just its
    /// final component — fails closed rather than redirecting the whole batch.
    fn open_root(&self, root: &Path) -> Result<Box<dyn DirHandle>, Errno> {
        let mut fd = open_dir_nofollow(&nix::fcntl::AT_FDCWD, "/")?;
        for segment in root
            .as_os_str()
            .as_bytes()
            .split(|b| *b == b'/')
            .filter(|s| !s.is_empty())
        {
            fd = open_dir_nofollow(&fd, segment)?;
        }
        Ok(Box::new(RealDir(fd)))
    }
}

impl DirHandle for RealDir {
    fn open_child_dir(&self, name: &OsStr) -> Result<Box<dyn DirHandle>, Errno> {
        let fd = open_dir_nofollow(&self.0, name.as_bytes())?;
        Ok(Box::new(RealDir(fd)))
    }

    fn make_child_dir(&self, name: &OsStr, mode: u32) -> Result<(), Errno> {
        nix::sys::stat::mkdirat(&self.0, name.as_bytes(), mode_from(mode))
    }

    fn create_child_file(&self, name: &OsStr, mode: u32) -> Result<Box<dyn FileHandle>, Errno> {
        use nix::fcntl::OFlag;
        let flags =
            OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_WRONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let fd = nix::fcntl::openat(&self.0, name.as_bytes(), flags, mode_from(mode))?;
        Ok(Box::new(RealFile(fd)))
    }

    fn unlink_child(&self, name: &OsStr) -> Result<(), Errno> {
        nix::unistd::unlinkat(
            &self.0,
            name.as_bytes(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        )
    }

    fn remove_child_dir(&self, name: &OsStr) -> Result<(), Errno> {
        nix::unistd::unlinkat(
            &self.0,
            name.as_bytes(),
            nix::unistd::UnlinkatFlags::RemoveDir,
        )
    }

    fn rename_child(&self, from: &OsStr, to: &OsStr) -> Result<(), Errno> {
        nix::fcntl::renameat(&self.0, from.as_bytes(), &self.0, to.as_bytes())
    }

    fn owner_uid(&self) -> Result<u32, Errno> {
        nix::sys::stat::fstat(&self.0).map(|st| st.st_uid)
    }

    fn mount_id(&self) -> Result<u64, Errno> {
        crate::mount_points::mount_id(std::os::fd::AsFd::as_fd(&self.0))
    }

    fn chown(&self, uid: u32, gid: u32) -> Result<(), Errno> {
        nix::unistd::fchown(
            &self.0,
            Some(nix::unistd::Uid::from_raw(uid)),
            Some(nix::unistd::Gid::from_raw(gid)),
        )
    }

    fn chmod(&self, mode: u32) -> Result<(), Errno> {
        nix::sys::stat::fchmod(&self.0, mode_from(mode))
    }
}

impl FileHandle for RealFile {
    fn write_all(&mut self, mut data: &[u8]) -> Result<(), Errno> {
        while !data.is_empty() {
            match nix::unistd::write(&self.0, data) {
                // A signal interrupting the write (the PID-1 supervisor reaps
                // children, so EINTR is routine) is retried, not surfaced as a
                // hard failure.
                Err(Errno::EINTR) => continue,
                Err(e) => return Err(e),
                Ok(0) => return Err(Errno::EIO),
                Ok(n) => data = &data[n..],
            }
        }
        Ok(())
    }

    fn chown(&self, uid: u32, gid: u32) -> Result<(), Errno> {
        nix::unistd::fchown(
            &self.0,
            Some(nix::unistd::Uid::from_raw(uid)),
            Some(nix::unistd::Gid::from_raw(gid)),
        )
    }

    fn chmod(&self, mode: u32) -> Result<(), Errno> {
        nix::sys::stat::fchmod(&self.0, mode_from(mode))
    }
}

fn open_dir_nofollow<Fd, P>(dirfd: &Fd, path: &P) -> Result<std::os::fd::OwnedFd, Errno>
where
    Fd: std::os::fd::AsFd,
    P: ?Sized + nix::NixPath,
{
    use nix::fcntl::OFlag;
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    nix::fcntl::openat(dirfd, path, flags, nix::sys::stat::Mode::empty())
}

fn mode_from(mode: u32) -> nix::sys::stat::Mode {
    nix::sys::stat::Mode::from_bits_truncate(mode as nix::sys::stat::mode_t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    fn tmp() -> FileRoots {
        FileRoots::default()
    }

    fn home_roots() -> FileRoots {
        FileRoots::default().with_home("/home/sandbox").unwrap()
    }

    #[test]
    fn safe_relative_path() {
        let result = tmp().resolve("creds/aws.json").unwrap();
        assert_eq!(
            result.components,
            vec![OsString::from("creds"), OsString::from("aws.json")]
        );
        assert_eq!(result.display(), "/tmp/creds/aws.json");
    }

    #[test]
    fn safe_already_under_tmp() {
        let result = tmp().resolve("/tmp/lens-sandbox/creds/aws.json").unwrap();
        assert_eq!(
            result.components,
            vec![
                OsString::from("lens-sandbox"),
                OsString::from("creds"),
                OsString::from("aws.json")
            ]
        );
    }

    #[test]
    fn safe_sandbox_kubeconfig() {
        let result = tmp().resolve("/tmp/sandbox-kubeconfig-abc123").unwrap();
        assert_eq!(
            result.components,
            vec![OsString::from("sandbox-kubeconfig-abc123")]
        );
    }

    #[test]
    fn reject_dotdot_component() {
        assert!(tmp().resolve("../etc/passwd").is_err());
    }

    #[test]
    fn reject_dotdot_mid_path() {
        assert!(tmp().resolve("creds/../../etc/passwd").is_err());
    }

    #[test]
    fn reject_single_dot_component() {
        assert!(tmp().resolve("creds/./aws.json").is_err());
    }

    #[test]
    fn reject_absolute_outside_tmp() {
        assert!(tmp().resolve("/etc/passwd").is_err());
    }

    #[test]
    fn reject_dotdot_in_tmp() {
        assert!(tmp().resolve("/tmp/../etc/passwd").is_err());
    }

    #[test]
    fn preparing_a_wholly_malformed_batch_touches_nothing() {
        // The whole point of the split: a batch that cannot be prepared is
        // refused before the caller destroys the working set, so a bad frame
        // costs nothing the guest already had.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let roots = home_roots();
        let files = vec![
            no_content("/tmp/bad.json"),
            file("/etc/outside.json", "fine", None),
        ];

        let err = prepare_with(&fs, &files, Some((1000, 2000)), &roots).unwrap_err();

        assert!(err.contains("bad.json"), "got: {err}");
        assert!(err.contains("outside.json"), "got: {err}");
        let events = rec.borrow().events.clone();
        assert!(
            events.iter().all(|e| matches!(e, Event::OpenRoot(_))),
            "preparing may read the roots and do nothing else: {events:?}"
        );
    }

    #[test]
    fn one_malformed_entry_costs_only_itself() {
        // The blast radius is one entry, not the frame. A batch that refused as
        // a unit would drop the sibling credentials with the bad entry, and the
        // gateway would still see a frame it delivered successfully.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![
            file("/tmp/good.json", "fine", None),
            no_content("/tmp/bad.json"),
        ];

        let prepared = prepare_with(&fs, &files, Some((1000, 2000)), &home_roots()).unwrap();

        let kept: Vec<String> = prepared
            .entries
            .iter()
            .map(|e| e.resolved.display())
            .collect();
        assert_eq!(kept, vec!["/tmp/good.json".to_string()]);
    }

    #[test]
    fn an_unusable_home_costs_the_tilde_entry_and_not_its_siblings() {
        // The reachable case this matters for: an image with a numeric `USER`
        // and no passwd line reports `/` as its home, so no home root exists and
        // every `~/…` entry is unresolvable. The AWS credentials under /tmp must
        // still land.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let roots = FileRoots::rooted_at_home(Some("/"));
        let files = vec![
            file("~/.claude/.credentials.json", "tok", None),
            file("/tmp/aws.json", "secret", None),
        ];

        let written = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap();

        assert_eq!(written, vec!["/tmp/aws.json".to_string()]);
    }

    #[test]
    fn a_refused_batch_leaves_the_previous_files_alone() {
        // The state the old ordering could not reach: the frame is malformed, so
        // nothing is removed and the caller keeps tracking files that are still
        // on disk. Returning Some(vec![]) here would orphan every one of them.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let malformed = vec![TempFile {
            path: "/tmp/bad.json".to_string(),
            content: None,
            content_b64: None,
            mode: None,
            owner: None,
        }];

        let refresh = refresh_policy_files_with(
            &fs,
            &["/tmp/old.json".to_string()],
            Some(&malformed),
            Some((1000, 2000)),
            &tmp(),
        );

        assert!(
            refresh.tracked.is_none(),
            "a refused batch must not retrack anything"
        );
        assert_eq!(refresh.results.len(), 1, "{:?}", refresh.results);
        assert_eq!(refresh.results[0].path, "/tmp/bad.json");
        assert!(!refresh.results[0].is_written());
        let events = rec.borrow().events.clone();
        assert!(
            !events.iter().any(|e| matches!(e, Event::Unlink(_))),
            "the previous set must survive a batch that never got written: {events:?}"
        );
    }

    #[test]
    fn a_dropped_entry_still_costs_its_previous_file() {
        // The fail-closed half of the per-entry refusal: a credential the new
        // policy could not restate is removed rather than left behind stale.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![
            file("/tmp/aws.json", "secret", None),
            no_content("/tmp/kube.json"),
        ];

        let refresh = refresh_policy_files_with(
            &fs,
            &["/tmp/aws.json".to_string(), "/tmp/kube.json".to_string()],
            Some(&files),
            Some((1000, 2000)),
            &tmp(),
        );

        assert_eq!(refresh.tracked, Some(vec!["/tmp/aws.json".to_string()]));
        assert!(refresh.results[0].is_written());
        assert!(!refresh.results[1].is_written());
        let unlinked: Vec<String> = rec
            .borrow()
            .events
            .iter()
            .filter_map(|e| match e {
                Event::Unlink(name) => Some(name.clone()),
                _ => None,
            })
            .collect();
        assert!(
            unlinked.contains(&"kube.json".to_string()),
            "the dropped entry's previous file must go too: {unlinked:?}"
        );
        assert!(
            !unlinked.contains(&"aws.json".to_string()),
            "the restated entry is replaced, never removed first: {unlinked:?}"
        );
    }

    #[test]
    fn a_new_file_that_fails_to_write_is_not_tracked_and_a_dropped_one_still_goes() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.write_err = Some(Errno::ENOSPC);
        let files = vec![file("/tmp/new.json", "x", None)];

        let refresh = refresh_policy_files_with(
            &fs,
            &["/tmp/old.json".to_string()],
            Some(&files),
            Some((1000, 2000)),
            &tmp(),
        );

        assert_eq!(refresh.tracked, Some(Vec::new()));
        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::Unlink("old.json".to_string())),
            "a path the new set no longer lists is removed: {events:?}"
        );
    }

    #[test]
    fn a_batch_that_writes_tracks_what_it_wrote() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![file("/tmp/new.json", "x", None)];

        let refresh = refresh_policy_files_with(
            &fs,
            &["/tmp/old.json".to_string()],
            Some(&files),
            Some((1000, 2000)),
            &tmp(),
        );

        assert_eq!(refresh.tracked, Some(vec!["/tmp/new.json".to_string()]));
        assert_eq!(
            refresh.results,
            vec![PolicyFileResult::written("/tmp/new.json")]
        );
    }

    #[test]
    fn an_empty_batch_clears_the_tracked_set() {
        // A frame carrying `files: []` and one carrying no `files` key at all
        // mean the same thing, and the predicate that collapses them is only
        // exercised by the first.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());

        for files in [None, Some(&[][..])] {
            let refresh = refresh_policy_files_with(
                &fs,
                &["/tmp/old.json".to_string()],
                files,
                Some((1000, 2000)),
                &tmp(),
            );
            assert_eq!(
                refresh,
                PolicyRefresh {
                    tracked: Some(Vec::new()),
                    results: Vec::new(),
                },
                "for {files:?}"
            );
        }
    }

    #[test]
    fn a_tracked_path_that_no_longer_resolves_neither_unlinks_nor_fails_the_batch() {
        // A home usable last refresh can be refused this one, stranding a
        // tracked path outside every root. The batch still has to land, and a
        // path that is no longer ours must not be unlinked. That it is also
        // warned about is not pinned here — nothing in this module captures
        // tracing output.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![file("/tmp/new.json", "x", None)];

        let refresh = refresh_policy_files_with(
            &fs,
            &["/etc/passwd".to_string()],
            Some(&files),
            Some((1000, 2000)),
            &tmp(),
        );

        assert_eq!(refresh.tracked, Some(vec!["/tmp/new.json".to_string()]));
        let events = rec.borrow().events.clone();
        assert!(
            !events.iter().any(|e| matches!(e, Event::Unlink(_))),
            "a path outside the roots is not ours to unlink: {events:?}"
        );
    }

    #[test]
    fn a_prepared_batch_carries_the_creds_it_was_prepared_with() {
        // The write phase takes no creds of its own, so it cannot be handed a
        // different sandbox user — or none — and silently skip every directory
        // hand-over. That omission would leave `.claude` root-owned with the
        // credential inside it unreachable, and still return Ok.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let roots = FileRoots::default().with_home("/home/sandbox").unwrap();
        let files = vec![file("~/.claude/creds", "tok", None)];

        let prepared = prepare_with(&fs, &files, Some((1000, 2000)), &roots).unwrap();
        write_prepared_with(&fs, &prepared).unwrap();

        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::ChownDir(".claude".to_string(), 1000, 2000)),
            "the hand-over must not depend on a second creds argument: {events:?}"
        );
    }

    #[test]
    fn a_prepared_batch_has_no_cheap_failures_left() {
        // The other half of the guarantee: once prepared, nothing but a syscall
        // can fail, so the caller can destroy the old set knowing the new one
        // will either land or roll back cleanly.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![
            file("/tmp/one.json", "a", None),
            file("/tmp/two.json", "b", None),
        ];

        let prepared = prepare_with(&fs, &files, Some((1000, 2000)), &tmp()).unwrap();
        let written = write_prepared_with(&fs, &prepared).unwrap();

        assert_eq!(written, vec!["/tmp/one.json", "/tmp/two.json"]);
    }

    #[test]
    fn reject_empty_path() {
        // Three mistakes, three messages: nothing at all, a root with no file
        // under it, and the home with no file under it. This error is what gets
        // logged when a whole batch is dropped, so it has to say which one the
        // sender wrote rather than trailing off after the colon.
        let home = FileRoots::default().with_home("/home/sandbox").unwrap();
        for (roots, path, want) in [
            (tmp(), "", "is empty"),
            (tmp(), "/tmp", "names no file"),
            (home, "~", "names no file"),
        ] {
            let err = roots.resolve(path).unwrap_err();
            assert!(
                err.contains(want),
                "{path:?} should say {want:?}, got: {err}"
            );
        }
    }

    #[test]
    fn reject_path_outside_the_allowed_roots() {
        let roots = FileRoots::default().with_home("/opt/lens").unwrap();
        let err = roots.resolve("/etc/passwd").unwrap_err();
        assert!(err.contains("/etc/passwd"), "{err}");
        assert!(roots.resolve("/opt/lens/x.json").is_ok());
        assert!(roots.resolve("/tmp/x.json").is_ok());
    }

    #[test]
    fn reject_root_prefix_that_is_only_a_string_prefix() {
        let roots = FileRoots::default().with_home("/opt/lens").unwrap();
        assert!(roots.resolve("/opt/lens-evil/x").is_err());
        assert!(roots.resolve("/tmpfoo/x").is_err());
    }

    #[test]
    fn reject_dotdot_that_would_escape_an_allowed_root() {
        let roots = home_roots();
        assert!(roots.resolve("/home/sandbox/../../etc/passwd").is_err());
        assert!(roots.resolve("~/../../etc/passwd").is_err());
        assert!(roots.resolve("~/..").is_err());
    }

    #[test]
    fn tilde_resolves_under_the_sandbox_home() {
        let resolved = home_roots().resolve("~/.claude/settings.json").unwrap();
        assert_eq!(resolved.display(), "/home/sandbox/.claude/settings.json");
        assert_eq!(
            resolved.components,
            vec![OsString::from(".claude"), OsString::from("settings.json")]
        );
    }

    #[test]
    fn tilde_without_a_configured_home_is_refused() {
        assert!(tmp().resolve("~/x").is_err());
    }

    #[test]
    fn tilde_user_form_is_refused() {
        assert!(home_roots().resolve("~root/.ssh/authorized_keys").is_err());
        assert!(home_roots().resolve("~").is_err());
    }

    #[test]
    fn a_root_must_be_absolute_and_lexically_safe() {
        assert!(FileRoots::default().with_home("relative/dir").is_err());
        assert!(FileRoots::default().with_home("/opt/../etc").is_err());
        assert!(FileRoots::default().with_home("/").is_err());
    }

    #[test]
    fn for_sandbox_without_creds_is_the_default_root_set() {
        let roots = FileRoots::for_sandbox(None);
        assert!(roots.resolve("/tmp/x").is_ok());
        assert!(roots.resolve("/home/sandbox/x").is_err());
    }

    #[test]
    fn an_unusable_sandbox_home_keeps_the_default_roots_and_refuses_tilde() {
        let roots = FileRoots::rooted_at_home(Some("/"));
        assert!(roots.resolve("/tmp/x").is_ok());
        let err = roots.resolve("~/x").unwrap_err();
        assert!(err.contains("no sandbox home"), "{err}");
    }

    #[test]
    fn redundant_separators_resolve_like_the_old_strip_prefix() {
        // `Path::strip_prefix` normalised through `Components`, so an existing
        // sender's `//tmp/x`, `/tmp/x/` and `/tmp//x` were all accepted. The
        // batch is all-or-nothing, so rejecting them now would turn one sloppy
        // path into zero delivered policy files. Only `.` and `..` are unsafe.
        for requested in ["//tmp/x", "/tmp/x/", "/tmp//x"] {
            let resolved = tmp()
                .resolve(requested)
                .unwrap_or_else(|e| panic!("{requested}: {e}"));
            assert_eq!(resolved.display(), "/tmp/x", "{requested}");
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Event {
        MakeDir(String, u32),
        OpenDir(String),
        CreateFile(String, u32),
        Write(String, Vec<u8>),
        Chmod(String, u32),
        Chown(String, u32, u32),
        ChmodDir(String, u32),
        ChownDir(String, u32, u32),
        Unlink(String),
        RemoveDir(String),
        Rename(String, String),
        OpenRoot(String),
    }

    #[derive(Default)]
    struct Recorder {
        events: Vec<Event>,
        // Names a rename left as plain files, so a later walk through one finds a file in its way.
        plain_files: Vec<String>,
    }

    struct FakeTempFs {
        recorder: Rc<RefCell<Recorder>>,
        // Names that should fail to open as a directory with ELOOP (planted symlink).
        symlink_dirs: Vec<String>,
        // Names that already exist as a file (O_EXCL collision).
        existing_files: Vec<String>,
        // Directory components whose mkdir returns EEXIST.
        existing_dirs: Vec<String>,
        // If set, chown returns this error.
        chown_err: Option<Errno>,
        // If set, write returns this error.
        write_err: Option<Errno>,
        // Writes of exactly these bytes fail with ENOSPC.
        failing_writes: Vec<Vec<u8>>,
        // If set, every file create returns this error.
        create_err: Option<Errno>,
        // If set, rename returns this error.
        rename_err: Option<Errno>,
        // If set, opening a child directory returns this error.
        open_err: Option<Errno>,
        // Roots that cannot be opened, and the errno each fails with.
        root_errs: std::collections::HashMap<String, Errno>,
        // The uid every directory not in `dir_uids` reports as its owner.
        dir_uid: u32,
        dir_uids: std::collections::HashMap<String, u32>,
        // If set, reading a directory's owner returns this error.
        owner_uid_err: Option<Errno>,
        // The mount each named directory sits on; any other is on mount 1.
        mount_ids: std::collections::HashMap<String, u64>,
    }

    impl FakeTempFs {
        fn new(recorder: Rc<RefCell<Recorder>>) -> Self {
            Self {
                recorder,
                symlink_dirs: Vec::new(),
                existing_files: Vec::new(),
                existing_dirs: Vec::new(),
                chown_err: None,
                write_err: None,
                failing_writes: Vec::new(),
                create_err: None,
                rename_err: None,
                open_err: None,
                root_errs: std::collections::HashMap::new(),
                dir_uid: 1000,
                dir_uids: std::collections::HashMap::new(),
                owner_uid_err: None,
                mount_ids: std::collections::HashMap::new(),
            }
        }
    }

    struct FakeDir {
        recorder: Rc<RefCell<Recorder>>,
        name: String,
        symlink_dirs: Vec<String>,
        existing_files: Vec<String>,
        existing_dirs: Vec<String>,
        chown_err: Option<Errno>,
        write_err: Option<Errno>,
        failing_writes: Vec<Vec<u8>>,
        create_err: Option<Errno>,
        rename_err: Option<Errno>,
        open_err: Option<Errno>,
        dir_uid: u32,
        dir_uids: std::collections::HashMap<String, u32>,
        owner_uid_err: Option<Errno>,
        mount_ids: std::collections::HashMap<String, u64>,
    }

    struct FakeFile {
        recorder: Rc<RefCell<Recorder>>,
        name: String,
        chown_err: Option<Errno>,
        write_err: Option<Errno>,
        failing_writes: Vec<Vec<u8>>,
    }

    impl TempFs for FakeTempFs {
        fn open_root(&self, root: &Path) -> Result<Box<dyn DirHandle>, Errno> {
            let n = root.to_string_lossy().to_string();
            if let Some(e) = self.root_errs.get(&n) {
                return Err(*e);
            }
            self.recorder.borrow_mut().events.push(Event::OpenRoot(n));
            Ok(Box::new(FakeDir {
                recorder: self.recorder.clone(),
                name: root.to_string_lossy().to_string(),
                symlink_dirs: self.symlink_dirs.clone(),
                existing_files: self.existing_files.clone(),
                existing_dirs: self.existing_dirs.clone(),
                chown_err: self.chown_err,
                write_err: self.write_err,
                failing_writes: self.failing_writes.clone(),
                create_err: self.create_err,
                rename_err: self.rename_err,
                open_err: self.open_err,
                dir_uid: self.dir_uid,
                dir_uids: self.dir_uids.clone(),
                owner_uid_err: self.owner_uid_err,
                mount_ids: self.mount_ids.clone(),
            }))
        }
    }

    impl DirHandle for FakeDir {
        fn open_child_dir(&self, name: &OsStr) -> Result<Box<dyn DirHandle>, Errno> {
            let n = name.to_string_lossy().to_string();
            if self.symlink_dirs.contains(&n) {
                return Err(Errno::ELOOP);
            }
            if self.recorder.borrow().plain_files.contains(&n) {
                return Err(Errno::ENOTDIR);
            }
            if let Some(e) = self.open_err {
                return Err(e);
            }
            self.recorder
                .borrow_mut()
                .events
                .push(Event::OpenDir(n.clone()));
            Ok(Box::new(FakeDir {
                recorder: self.recorder.clone(),
                name: n,
                symlink_dirs: self.symlink_dirs.clone(),
                existing_files: self.existing_files.clone(),
                existing_dirs: self.existing_dirs.clone(),
                chown_err: self.chown_err,
                write_err: self.write_err,
                failing_writes: self.failing_writes.clone(),
                create_err: self.create_err,
                rename_err: self.rename_err,
                open_err: self.open_err,
                dir_uid: self.dir_uid,
                dir_uids: self.dir_uids.clone(),
                owner_uid_err: self.owner_uid_err,
                mount_ids: self.mount_ids.clone(),
            }))
        }

        fn make_child_dir(&self, name: &OsStr, mode: u32) -> Result<(), Errno> {
            let n = name.to_string_lossy().to_string();
            if self.existing_dirs.contains(&n) || self.recorder.borrow().plain_files.contains(&n) {
                return Err(Errno::EEXIST);
            }
            self.recorder
                .borrow_mut()
                .events
                .push(Event::MakeDir(n, mode));
            Ok(())
        }

        fn create_child_file(&self, name: &OsStr, mode: u32) -> Result<Box<dyn FileHandle>, Errno> {
            let n = name.to_string_lossy().to_string();
            if self.existing_files.contains(&n) {
                return Err(Errno::EEXIST);
            }
            if let Some(e) = self.create_err {
                return Err(e);
            }
            self.recorder
                .borrow_mut()
                .events
                .push(Event::CreateFile(n.clone(), mode));
            Ok(Box::new(FakeFile {
                recorder: self.recorder.clone(),
                name: n,
                chown_err: self.chown_err,
                write_err: self.write_err,
                failing_writes: self.failing_writes.clone(),
            }))
        }

        fn remove_child_dir(&self, name: &OsStr) -> Result<(), Errno> {
            let n = name.to_string_lossy().to_string();
            self.recorder.borrow_mut().events.push(Event::RemoveDir(n));
            Ok(())
        }

        fn rename_child(&self, from: &OsStr, to: &OsStr) -> Result<(), Errno> {
            if let Some(e) = self.rename_err {
                return Err(e);
            }
            let to = to.to_string_lossy().to_string();
            let mut recorder = self.recorder.borrow_mut();
            recorder.events.push(Event::Rename(
                from.to_string_lossy().to_string(),
                to.clone(),
            ));
            recorder.plain_files.push(to);
            Ok(())
        }

        fn owner_uid(&self) -> Result<u32, Errno> {
            match self.owner_uid_err {
                Some(e) => Err(e),
                None => Ok(self
                    .dir_uids
                    .get(&self.name)
                    .copied()
                    .unwrap_or(self.dir_uid)),
            }
        }

        fn mount_id(&self) -> Result<u64, Errno> {
            Ok(self.mount_ids.get(&self.name).copied().unwrap_or(1))
        }

        fn unlink_child(&self, name: &OsStr) -> Result<(), Errno> {
            let n = name.to_string_lossy().to_string();
            let mut recorder = self.recorder.borrow_mut();
            recorder.plain_files.retain(|f| f != &n);
            recorder.events.push(Event::Unlink(n));
            Ok(())
        }

        fn chown(&self, uid: u32, gid: u32) -> Result<(), Errno> {
            if let Some(e) = self.chown_err {
                return Err(e);
            }
            self.recorder
                .borrow_mut()
                .events
                .push(Event::ChownDir(self.name.clone(), uid, gid));
            Ok(())
        }

        fn chmod(&self, mode: u32) -> Result<(), Errno> {
            self.recorder
                .borrow_mut()
                .events
                .push(Event::ChmodDir(self.name.clone(), mode));
            Ok(())
        }
    }

    impl FileHandle for FakeFile {
        fn write_all(&mut self, data: &[u8]) -> Result<(), Errno> {
            if let Some(e) = self.write_err {
                return Err(e);
            }
            if self.failing_writes.iter().any(|bad| bad == data) {
                return Err(Errno::ENOSPC);
            }
            self.recorder
                .borrow_mut()
                .events
                .push(Event::Write(self.name.clone(), data.to_vec()));
            Ok(())
        }

        fn chown(&self, uid: u32, gid: u32) -> Result<(), Errno> {
            if let Some(e) = self.chown_err {
                return Err(e);
            }
            self.recorder
                .borrow_mut()
                .events
                .push(Event::Chown(self.name.clone(), uid, gid));
            Ok(())
        }

        fn chmod(&self, mode: u32) -> Result<(), Errno> {
            self.recorder
                .borrow_mut()
                .events
                .push(Event::Chmod(self.name.clone(), mode));
            Ok(())
        }
    }

    fn file(path: &str, content: &str, mode: Option<u32>) -> TempFile {
        TempFile {
            path: path.to_string(),
            content: Some(content.to_string()),
            content_b64: None,
            mode,
            owner: None,
        }
    }

    /// An entry that names neither `content` nor `contentB64`, which is the
    /// cheapest way to make one entry of a batch malformed.
    fn no_content(path: &str) -> TempFile {
        TempFile {
            path: path.to_string(),
            content: None,
            content_b64: None,
            mode: None,
            owner: None,
        }
    }

    /// The root filesystem on mount 1 and a share on mount 7 at `/work`, as they sat when they were trusted.
    fn trusted_mounts() -> Option<Arc<MountPoints>> {
        Some(Arc::new(MountPoints::parse(
            b"1 0 0:1 / / rw - overlay overlay rw\n7 1 0:7 / /work rw - virtiofs share rw\n9 1 0:9 / /run/secrets rw - tmpfs tmpfs rw\n",
        )))
    }

    fn write_provider_config(fs: &FakeTempFs) -> Result<Vec<String>, String> {
        write_temp_files_with(
            fs,
            &[file("~/.provider/config", "secret", None)],
            Some((1000, 1000)),
            &home_roots().on_mounts(trusted_mounts()),
        )
    }

    fn assert_nothing_created(rec: &Rc<RefCell<Recorder>>) {
        assert!(
            !rec.borrow()
                .events
                .iter()
                .any(|e| matches!(e, Event::CreateFile(..) | Event::MakeDir(..))),
            "a refused walk must not create anything on the mount it refused"
        );
    }

    #[test]
    fn a_policy_file_lands_on_a_trusted_mount_where_that_mount_sat() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        assert_eq!(
            write_provider_config(&fs).unwrap(),
            ["/home/sandbox/.provider/config"]
        );
    }

    #[test]
    fn a_policy_file_is_refused_on_a_mount_made_after_the_mounts_were_trusted() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.existing_dirs.push(".provider".to_string());
        fs.mount_ids.insert(".provider".to_string(), 99);
        let err = write_provider_config(&fs).unwrap_err();
        assert!(err.contains("/home/sandbox/.provider"), "{err}");
        assert_nothing_created(&rec);
    }

    #[test]
    fn a_policy_file_is_refused_on_a_trusted_mount_moved_from_where_it_sat() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.existing_dirs.push(".provider".to_string());
        fs.mount_ids.insert(".provider".to_string(), 7);
        assert!(
            write_provider_config(&fs).is_err(),
            "a share moved over the home keeps its mount id, so the id alone must not admit it"
        );
        assert_nothing_created(&rec);
    }

    #[test]
    fn a_policy_file_is_refused_when_its_root_is_on_a_mount_made_since() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.mount_ids.insert("/home/sandbox".to_string(), 99);
        assert!(
            write_provider_config(&fs).is_err(),
            "no directory may be made on a mount laid over the home itself"
        );
        assert_nothing_created(&rec);
    }

    #[test]
    fn a_policy_file_is_not_removed_through_a_mount_made_since_it_was_written() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.mount_ids.insert(".provider".to_string(), 99);
        let roots = home_roots().on_mounts(trusted_mounts());
        remove_temp_files_with(&fs, &["/home/sandbox/.provider/config".to_string()], &roots);
        assert!(
            !rec.borrow()
                .events
                .iter()
                .any(|e| matches!(e, Event::Unlink(..))),
            "the same name on a share laid there since is a host file, not the one this process wrote"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_real_directory_sits_on_a_mount_the_mountinfo_puts_there() {
        let dir = RealTempFs.open_root(Path::new("/")).unwrap();
        let mounts = MountPoints::current().unwrap();
        assert!(mounts.holds(dir.mount_id().unwrap(), &[]));
    }

    #[test]
    fn symlinked_parent_component_fails_closed() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.symlink_dirs.push("creds".to_string());
        let files = vec![file("creds/aws.json", "secret", None)];

        let result = write_temp_files_with(&fs, &files, Some((1000, 1000)), &tmp());
        let err = result.unwrap_err();
        assert!(
            err.contains("creds"),
            "error should name the bad component: {err}"
        );

        let events = &rec.borrow().events;
        // No file create, write, chown, or chmod recorded against the target.
        assert!(!events.iter().any(|e| matches!(
            e,
            Event::CreateFile(..) | Event::Write(..) | Event::Chown(..) | Event::Chmod(..)
        )));
    }

    #[test]
    fn existing_final_file_fails_closed() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.existing_files.push("aws.json".to_string());
        let files = vec![file("aws.json", "secret", None)];

        let result = write_temp_files_with(&fs, &files, Some((1000, 1000)), &tmp());
        assert!(result.is_err());

        let events = &rec.borrow().events;
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::Write(..) | Event::Chown(..) | Event::Chmod(..)))
        );
    }

    #[test]
    fn happy_path_records_mode_and_chown_on_fd() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![file("creds/aws.json", "secret", Some(0o640))];

        let written = write_temp_files_with(&fs, &files, Some((1000, 2000)), &tmp()).unwrap();
        assert_eq!(written, vec!["/tmp/creds/aws.json".to_string()]);

        let events = rec.borrow().events.clone();
        assert_eq!(
            events,
            vec![
                Event::OpenRoot("/tmp".to_string()),
                Event::MakeDir("creds".to_string(), WAYPOINT_DIR_MODE),
                Event::OpenDir("creds".to_string()),
                Event::CreateFile("aws.json".to_string(), 0o640),
                Event::Write("aws.json".to_string(), b"secret".to_vec()),
                Event::Chmod("aws.json".to_string(), 0o640),
                Event::Chown("aws.json".to_string(), 1000, 2000),
            ]
        );
    }

    #[test]
    fn default_mode_when_unspecified() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![file("aws.json", "secret", None)];

        write_temp_files_with(&fs, &files, None, &tmp()).unwrap();
        let events = rec.borrow().events.clone();
        assert!(events.contains(&Event::CreateFile(
            "aws.json".to_string(),
            DEFAULT_FILE_MODE
        )));
        assert!(events.contains(&Event::Chmod("aws.json".to_string(), DEFAULT_FILE_MODE)));
    }

    #[test]
    fn no_creds_creates_but_does_not_chown() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![file("aws.json", "secret", None)];

        write_temp_files_with(&fs, &files, None, &tmp()).unwrap();
        let events = rec.borrow().events.clone();
        assert!(events.iter().any(|e| matches!(e, Event::CreateFile(..))));
        assert!(events.iter().any(|e| matches!(e, Event::Write(..))));
        assert!(!events.iter().any(|e| matches!(e, Event::Chown(..))));
    }

    #[test]
    fn intermediate_dir_eexist_tolerated_and_walk_continues() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.existing_dirs.push("creds".to_string());
        let files = vec![file("creds/aws.json", "secret", None)];

        let written = write_temp_files_with(&fs, &files, None, &tmp()).unwrap();
        assert_eq!(written, vec!["/tmp/creds/aws.json".to_string()]);

        let events = rec.borrow().events.clone();
        // mkdir returned EEXIST (not recorded), but the walk still opened the dir and created the file.
        assert!(events.contains(&Event::OpenDir("creds".to_string())));
        assert!(events.iter().any(|e| matches!(e, Event::CreateFile(..))));
    }

    #[test]
    fn chown_eperm_propagates() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.chown_err = Some(Errno::EPERM);
        let files = vec![file("aws.json", "secret", None)];

        let result = write_temp_files_with(&fs, &files, Some((1000, 1000)), &tmp());
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("chown"));
    }

    #[test]
    fn write_error_propagates() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.write_err = Some(Errno::EIO);
        let files = vec![file("aws.json", "secret", None)];

        let result = write_temp_files_with(&fs, &files, None, &tmp());
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("write"));
    }

    #[test]
    fn partial_failure_rolls_back_already_written_files() {
        // A mid-batch failure must not leave the files created before it on
        // disk: they'd be untracked (never cleaned) and, being O_EXCL, would
        // wedge that path's future refreshes closed forever.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.existing_files.push("second.json".to_string()); // 2nd create hits O_EXCL
        let files = vec![
            file("first.json", "one", None),
            file("second.json", "two", None),
        ];

        let result = write_temp_files_with(&fs, &files, None, &tmp());
        assert!(result.is_err(), "the batch must fail when any file fails");

        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::CreateFile(
                "first.json".to_string(),
                DEFAULT_FILE_MODE
            )),
            "first file should have been created: {events:?}"
        );
        assert!(
            events.contains(&Event::Unlink("first.json".to_string())),
            "the file written before the failure must be rolled back: {events:?}"
        );
    }

    #[test]
    fn remove_unlinks_via_nofollow_walk() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());

        remove_temp_files_with(&fs, &["/tmp/creds/aws.json".to_string()], &tmp());

        let events = rec.borrow().events.clone();
        assert!(events.contains(&Event::OpenDir("creds".to_string())));
        assert!(events.contains(&Event::Unlink("aws.json".to_string())));
    }

    #[test]
    fn remove_skips_symlinked_parent_component() {
        // The cleanup walk must refuse to follow a parent component the agent
        // swapped for a symlink — otherwise the root supervisor's unlink could
        // be redirected at an attacker-chosen target.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.symlink_dirs.push("creds".to_string());

        remove_temp_files_with(&fs, &["/tmp/creds/aws.json".to_string()], &tmp());

        let events = rec.borrow().events.clone();
        assert!(
            !events.iter().any(|e| matches!(e, Event::Unlink(..))),
            "must not unlink through a symlinked parent: {events:?}"
        );
    }

    #[test]
    fn symlinked_parent_under_the_home_root_fails_closed() {
        // Widening the allowed roots must not weaken the component walk: a
        // directory the agent swapped for a symlink between refreshes still
        // stops the root supervisor before it creates anything.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.symlink_dirs.push(".claude".to_string());
        let files = vec![file("~/.claude/.credentials.json", "secret", None)];

        let err = write_temp_files_with(&fs, &files, Some((1000, 1000)), &home_roots())
            .expect_err("a symlinked parent must fail closed");
        assert!(err.contains(".claude"), "{err}");

        let events = &rec.borrow().events;
        assert!(!events.iter().any(|e| matches!(
            e,
            Event::CreateFile(..) | Event::Write(..) | Event::Chown(..) | Event::Chmod(..)
        )));
    }

    #[test]
    fn tilde_path_is_written_under_the_sandbox_home() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![file("~/.claude/.credentials.json", "tok", None)];

        let written =
            write_temp_files_with(&fs, &files, Some((1000, 1000)), &home_roots()).unwrap();
        assert_eq!(
            written,
            vec!["/home/sandbox/.claude/.credentials.json".to_string()]
        );
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    fn binary_file(path: &str, bytes: &[u8]) -> TempFile {
        TempFile {
            path: path.to_string(),
            content: None,
            content_b64: Some(b64(bytes)),
            mode: None,
            owner: None,
        }
    }

    #[test]
    fn base64_content_round_trips_byte_exact() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let bytes: Vec<u8> = vec![0x00, 0xff, 0x80, 0x0a, b'a', 0xc3, 0x28];
        let files = vec![binary_file("blob.bin", &bytes)];

        write_temp_files_with(&fs, &files, None, &tmp()).unwrap();
        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::Write("blob.bin".to_string(), bytes)),
            "{events:?}"
        );
    }

    #[test]
    fn invalid_base64_content_is_refused() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![TempFile {
            path: "blob.bin".to_string(),
            content: None,
            content_b64: Some("not base64!!".to_string()),
            mode: None,
            owner: None,
        }];

        let err = write_temp_files_with(&fs, &files, None, &tmp()).unwrap_err();
        assert!(err.contains("contentB64"), "{err}");
        let events = rec.borrow().events.clone();
        assert!(!events.iter().any(|e| matches!(e, Event::CreateFile(..))));
    }

    #[test]
    fn content_and_content_b64_together_is_refused() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![TempFile {
            path: "both.json".to_string(),
            content: Some("text".to_string()),
            content_b64: Some(b64(b"bytes")),
            mode: None,
            owner: None,
        }];

        let err = write_temp_files_with(&fs, &files, None, &tmp()).unwrap_err();
        assert!(err.contains("both"), "{err}");
        let events = rec.borrow().events.clone();
        assert!(!events.iter().any(|e| matches!(e, Event::CreateFile(..))));
    }

    #[test]
    fn neither_content_nor_content_b64_is_refused() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![TempFile {
            path: "empty.json".to_string(),
            content: None,
            content_b64: None,
            mode: None,
            owner: None,
        }];

        assert!(write_temp_files_with(&fs, &files, None, &tmp()).is_err());
        let events = rec.borrow().events.clone();
        assert!(!events.iter().any(|e| matches!(e, Event::CreateFile(..))));
    }

    #[test]
    fn owner_root_leaves_the_file_root_owned() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![TempFile {
            path: "root-only.json".to_string(),
            content: Some("secret".to_string()),
            content_b64: None,
            mode: None,
            owner: Some(FileOwner::Root),
        }];

        write_temp_files_with(&fs, &files, Some((1000, 2000)), &tmp()).unwrap();
        let events = rec.borrow().events.clone();
        assert!(events.iter().any(|e| matches!(e, Event::Write(..))));
        assert!(
            !events.iter().any(|e| matches!(e, Event::Chown(..))),
            "owner root must not chown to the sandbox user: {events:?}"
        );
    }

    /// The public pair round-trips on the real filesystem. Linux only: the
    /// default root is `/tmp`, which macOS makes a symlink, and the walk
    /// refuses a symlinked root component by design.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_request_file_is_written_and_then_removed() {
        let name = format!("/tmp/lens-sandbox-core-{}", std::process::id());
        let path = format!("{name}/one.txt");
        let files = vec![TempFile {
            path: path.clone(),
            content: Some("hello".into()),
            content_b64: None,
            mode: None,
            owner: None,
        }];

        let written = write_temp_files(&files, None).expect("write");
        assert_eq!(written, vec![path.clone()]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello");

        remove_temp_files(&written, None);
        assert!(!Path::new(&path).exists(), "the file must be gone");
        let _ = std::fs::remove_dir(&name);
    }

    #[test]
    fn real_root_walk_refuses_a_symlinked_root_component() {
        // Widening the roots must not hand the agent a followed symlink: the
        // root prefix is walked with O_NOFOLLOW just like the path beneath it.
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir_all(real.join("inner")).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(RealTempFs.open_root(&real.join("inner")).is_ok());
        let err = RealTempFs
            .open_root(&link.join("inner"))
            .err()
            .expect("a symlinked root component must fail closed");
        assert!(
            matches!(err, Errno::ENOTDIR | Errno::ELOOP),
            "unexpected errno: {err}"
        );
    }

    #[test]
    fn a_created_dir_under_the_home_root_is_handed_to_the_workload() {
        // The motivating case: `~/.claude/.credentials.json`. If `.claude` were
        // left root-owned and traverse-only, the agent could not create
        // `settings.json` or `todos/` beside the delivered file.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![file("~/.claude/.credentials.json", "tok", None)];

        write_temp_files_with(&fs, &files, Some((1000, 2000)), &home_roots()).unwrap();

        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::MakeDir(".claude".to_string(), WORKLOAD_DIR_MODE)),
            "{events:?}"
        );
        assert!(
            events.contains(&Event::ChmodDir(".claude".to_string(), WORKLOAD_DIR_MODE)),
            "{events:?}"
        );
        assert!(
            events.contains(&Event::ChownDir(".claude".to_string(), 1000, 2000)),
            "{events:?}"
        );
    }

    #[test]
    fn refusing_a_home_that_duplicates_a_root_keeps_the_root() {
        // /tmp is uid 0 in every image, so a passwd home of exactly /tmp always
        // fails the ownership check. Removing the home by value would take the
        // hardcoded default with it and refuse the entire batch.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.dir_uid = 0;
        let roots = FileRoots::default().with_home("/tmp").unwrap();
        let files = vec![file("/tmp/aws.json", "secret", None)];

        let written = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap();

        assert_eq!(written, vec!["/tmp/aws.json"]);
    }

    #[test]
    fn refusing_a_home_that_duplicates_a_root_keeps_the_primary() {
        // The same collateral, seen through a relative path: it resolves under
        // the primary root, which is gone entirely if the refusal over-removes.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.dir_uid = 0;
        let roots = FileRoots::default().with_home("/tmp").unwrap();
        let files = vec![file("aws.json", "secret", None)];

        let written = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap();

        assert_eq!(written, vec!["/tmp/aws.json"]);
    }

    #[test]
    fn a_home_whose_owner_cannot_be_read_is_refused() {
        // The third refusal reason. An fstat that fails leaves the ownership
        // question unanswered, and unanswered is not the same as answered yes.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.owner_uid_err = Some(Errno::EACCES);
        let roots = FileRoots::default().with_home("/etc/cron.d").unwrap();
        let files = vec![file("~/payload", "x", None)];

        let err = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap_err();

        assert!(err.contains("no sandbox home is known"), "got: {err}");
        let events = rec.borrow().events.clone();
        assert!(
            !events.iter().any(|e| matches!(e, Event::CreateFile(..))),
            "a home whose owner we could not read must not be written to: {events:?}"
        );
    }

    #[test]
    fn a_home_is_refused_when_the_sandbox_uid_is_unknown() {
        // Nothing to compare the owner against is not a pass. This module fails
        // closed, and an unverifiable home is exactly the escalation vector the
        // ownership check exists to shut.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.dir_uid = 0;
        let roots = FileRoots::default().with_home("/etc/cron.d").unwrap();
        let files = vec![file("~/payload", "x", None)];

        let err = write_temp_files_with(&fs, &files, None, &roots).unwrap_err();

        assert!(err.contains("no sandbox home is known"), "got: {err}");
        let events = rec.borrow().events.clone();
        assert!(
            !events.iter().any(|e| matches!(e, Event::CreateFile(..))),
            "an unverifiable home must not be written to: {events:?}"
        );
    }

    #[test]
    fn a_home_the_sandbox_user_does_not_own_is_refused_as_a_root() {
        // passwd is image-controlled, so a home can point at a privileged
        // directory. Trusting it would let `owner: root` plant a file there.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.dir_uid = 0;
        let roots = FileRoots::default().with_home("/etc/cron.d").unwrap();
        let files = vec![file("~/payload", "x", None)];

        let err = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap_err();

        assert!(
            err.contains("no sandbox home is known"),
            "the refusal must read as a missing home, not a mangled path: {err}"
        );
        let events = rec.borrow().events.clone();
        assert!(
            !events.iter().any(|e| matches!(e, Event::CreateFile(..))),
            "nothing may land under a home we refused: {events:?}"
        );
    }

    #[test]
    fn a_home_that_is_not_there_is_refused_before_the_walk_reaches_it() {
        // A user made without -m has a passwd home that does not exist. Caught
        // up front it reads as a missing home; left to the walk it surfaces as
        // an ENOENT on a root the operator never named, which is the same
        // outcome described far less usefully.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.root_errs
            .insert("/home/sandbox".to_string(), Errno::ENOENT);
        let roots = FileRoots::default().with_home("/home/sandbox").unwrap();
        let files = vec![file("~/.claude/creds", "tok", None)];

        let err = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap_err();

        assert!(
            err.contains("no sandbox home is known"),
            "an absent home must read as a missing home, not as a failed walk: {err}"
        );
    }

    #[test]
    fn a_failed_walk_leaves_a_directory_it_did_not_create_alone() {
        // The other half of the undo, and the security-relevant one: a dir that
        // was already there belongs to whoever made it. Removing it on a failure
        // this walk caused would let a policy frame delete a directory it only
        // ever traversed.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.existing_dirs = vec![".claude".to_string()];
        fs.open_err = Some(Errno::EMFILE);
        let roots = FileRoots::default().with_home("/home/sandbox").unwrap();
        let files = vec![file("~/.claude/.credentials.json", "tok", None)];

        let err = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap_err();

        assert!(err.contains("open dir component"), "got: {err}");
        let events = rec.borrow().events.clone();
        assert!(
            !events.iter().any(|e| matches!(e, Event::RemoveDir(_))),
            "a pre-existing directory is not this walk's to remove: {events:?}"
        );
    }

    #[test]
    fn a_failed_open_removes_the_directory_it_just_created() {
        // The sibling edge of the same wedge: mkdir succeeded, so the dir is
        // there, but the open that follows it can fail for reasons that have
        // nothing to do with a swap — EMFILE, ENFILE, ENOMEM. Returning then
        // leaves the same never-handed-over dir behind.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.open_err = Some(Errno::EMFILE);
        let roots = FileRoots::default().with_home("/home/sandbox").unwrap();
        let files = vec![file("~/.claude/.credentials.json", "tok", None)];

        let err = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap_err();

        assert!(err.contains("open dir component"), "got: {err}");
        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::RemoveDir(".claude".to_string())),
            "a created dir must not outlive the walk that failed to finish it: {events:?}"
        );
    }

    #[test]
    fn a_failed_hand_over_removes_the_directory_it_created() {
        // Leaving the dir behind wedges it forever: it is root-owned, and the
        // next refresh sees EEXIST, calls it pre-existing, and by design never
        // retries the hand-over. Removing it lets the next refresh start over.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.chown_err = Some(Errno::EPERM);
        let roots = FileRoots::default().with_home("/home/sandbox").unwrap();
        let files = vec![file("~/.claude/.credentials.json", "tok", None)];

        let err = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap_err();

        assert!(err.contains("chown dir"), "got: {err}");
        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::RemoveDir(".claude".to_string())),
            "a half-handed-over dir must not survive to be mistaken for pre-existing: {events:?}"
        );
    }

    #[test]
    fn a_home_equal_to_an_existing_root_still_binds_to_the_home() {
        // The tie the length comparison cannot see: a passwd home of exactly
        // /tmp duplicates the default root, and taking the earlier one gives
        // ~/.claude the waypoint semantics the home root exists to override.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let roots = FileRoots::default().with_home("/tmp").unwrap();
        let files = vec![file("~/.claude/.credentials.json", "tok", None)];

        let written = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap();

        assert_eq!(written, vec!["/tmp/.claude/.credentials.json"]);
        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::ChownDir(".claude".to_string(), 1000, 2000)),
            "the home root was added last and must win the tie: {events:?}"
        );
    }

    #[test]
    fn a_home_nested_inside_another_root_still_binds_to_the_home() {
        // A sandbox user whose passwd home sits under /tmp puts one root inside
        // another. The path must bind to the longest match: taking /tmp instead
        // would give ~/.claude root-owned waypoint semantics and lock the agent
        // out of its own home.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let roots = FileRoots::default().with_home("/tmp/sandbox").unwrap();
        let files = vec![file("~/.claude/.credentials.json", "tok", None)];

        let written = write_temp_files_with(&fs, &files, Some((1000, 2000)), &roots).unwrap();

        assert_eq!(written, vec!["/tmp/sandbox/.claude/.credentials.json"]);
        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::MakeDir(".claude".to_string(), WORKLOAD_DIR_MODE)),
            "{events:?}"
        );
        assert!(
            events.contains(&Event::ChownDir(".claude".to_string(), 1000, 2000)),
            "{events:?}"
        );
    }

    #[test]
    fn a_created_dir_under_tmp_stays_a_root_owned_waypoint() {
        // `/tmp` is shared, so its intermediate dirs stay root-owned and
        // unlistable — exactly what this module always did.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![file("creds/aws.json", "secret", None)];

        write_temp_files_with(&fs, &files, Some((1000, 2000)), &tmp()).unwrap();

        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::MakeDir("creds".to_string(), WAYPOINT_DIR_MODE)),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::ChmodDir(..) | Event::ChownDir(..))),
            "a /tmp waypoint must stay root-owned: {events:?}"
        );
    }

    #[test]
    fn an_existing_dir_is_never_chowned_or_chmoded() {
        // Handing over a directory the walk did not create would be a
        // privilege-escalation primitive: a policy frame naming `~/..`-free but
        // pre-existing paths could give the workload any directory the root
        // supervisor can traverse.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.existing_dirs.push(".claude".to_string());
        let files = vec![file("~/.claude/.credentials.json", "tok", None)];

        write_temp_files_with(&fs, &files, Some((1000, 2000)), &home_roots()).unwrap();

        let events = rec.borrow().events.clone();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::ChmodDir(..) | Event::ChownDir(..))),
            "an existing directory must be left alone: {events:?}"
        );
        assert!(events.iter().any(|e| matches!(e, Event::CreateFile(..))));
    }

    #[test]
    fn a_root_owned_file_still_lands_in_a_workload_owned_home_dir() {
        // Directory ownership follows the root the path resolves in, not the
        // file's `owner` — otherwise a root-owned credential file would make its
        // whole parent directory unusable to the agent.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![TempFile {
            path: "~/.claude/.credentials.json".to_string(),
            content: Some("tok".to_string()),
            content_b64: None,
            mode: None,
            owner: Some(FileOwner::Root),
        }];

        write_temp_files_with(&fs, &files, Some((1000, 2000)), &home_roots()).unwrap();

        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::ChownDir(".claude".to_string(), 1000, 2000)),
            "{events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(e, Event::Chown(..))),
            "the file itself stays root-owned: {events:?}"
        );
    }

    #[test]
    fn remove_reports_a_path_it_can_no_longer_resolve() {
        // A file written under an older root policy would otherwise be skipped
        // in silence and never cleaned up.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());

        let unresolved = remove_temp_files_with(
            &fs,
            &["/tmp/a.json".to_string(), "/var/old.json".to_string()],
            &tmp(),
        );

        assert_eq!(unresolved.len(), 1, "{unresolved:?}");
        assert!(unresolved[0].contains("/var/old.json"), "{unresolved:?}");
        let events = rec.borrow().events.clone();
        assert!(events.contains(&Event::Unlink("a.json".to_string())));
    }

    /// `/run/secrets` as the guest init leaves it: a root-owned tmpfs mounted at exactly that place.
    fn secrets_fs(rec: &Rc<RefCell<Recorder>>) -> FakeTempFs {
        let mut fs = FakeTempFs::new(rec.clone());
        fs.mount_ids.insert("/run/secrets".to_string(), 9);
        fs.dir_uids.insert("/run/secrets".to_string(), 0);
        fs
    }

    fn write_secret(fs: &FakeTempFs, path: &str) -> Result<Vec<String>, String> {
        place_secret(fs, path, &tmp().on_mounts(trusted_mounts()))
    }

    /// A secret goes through the policy refresh, the only path that may place a file under `/run/secrets`.
    fn place_secret(fs: &FakeTempFs, path: &str, roots: &FileRoots) -> Result<Vec<String>, String> {
        let refresh = refresh_policy_files_with(
            fs,
            &[],
            Some(&[file(path, "hunter2", Some(0o400))]),
            Some((1000, 2000)),
            roots,
        );
        match &refresh.results[0].outcome {
            crate::protocol::PolicyFileOutcome::Written => Ok(refresh.tracked.unwrap_or_default()),
            crate::protocol::PolicyFileOutcome::Failed(reason) => Err(reason.clone()),
        }
    }

    fn assert_refused_secret(fs: &FakeTempFs, rec: &Rc<RefCell<Recorder>>, reason: &str) {
        let err = write_secret(fs, "/run/secrets/db").unwrap_err();
        assert!(err.contains("/run/secrets"), "{err}");
        assert!(err.contains(reason), "want {reason:?}: {err}");
        assert_nothing_created(rec);
    }

    #[test]
    fn a_secret_lands_directly_under_its_root_owned_mount() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = secrets_fs(&rec);

        let written = write_secret(&fs, "/run/secrets/db").unwrap();

        assert_eq!(written, vec!["/run/secrets/db"]);
        let staged = staged_names(&rec)[0].clone();
        let events = rec.borrow().events.clone();
        assert!(
            events.contains(&Event::Chmod(staged.clone(), 0o400)),
            "{events:?}"
        );
        assert!(
            events.contains(&Event::Chown(staged.clone(), 1000, 2000)),
            "{events:?}"
        );
        assert!(
            events.contains(&Event::Rename(staged, "db".to_string())),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::ChmodDir(..) | Event::ChownDir(..))),
            "the secrets mount itself is never handed over: {events:?}"
        );
    }

    #[test]
    fn a_secret_is_refused_when_its_root_is_missing() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = secrets_fs(&rec);
        fs.root_errs
            .insert("/run/secrets".to_string(), Errno::ENOENT);
        assert_refused_secret(&fs, &rec, "open root /run/secrets: ENOENT");
    }

    #[test]
    fn a_secret_is_refused_when_its_root_is_a_symlink() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = secrets_fs(&rec);
        fs.root_errs
            .insert("/run/secrets".to_string(), Errno::ELOOP);
        assert_refused_secret(&fs, &rec, "open root /run/secrets: ELOOP");
    }

    #[test]
    fn a_secret_is_refused_when_the_workload_owns_its_root() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = secrets_fs(&rec);
        fs.dir_uids.insert("/run/secrets".to_string(), 1000);
        assert_refused_secret(&fs, &rec, "owned by uid 1000");
    }

    #[test]
    fn a_secret_is_refused_when_its_root_is_not_a_mount_made_there() {
        // The workload owns /run, so a plain directory it made at /run/secrets sits on the root filesystem's mount.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = secrets_fs(&rec);
        fs.mount_ids.insert("/run/secrets".to_string(), 1);
        assert_refused_secret(&fs, &rec, "not a mount made at that place");
    }

    #[test]
    fn a_secret_is_refused_when_no_mounts_were_trusted() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = secrets_fs(&rec);
        let err = place_secret(&fs, "/run/secrets/db", &tmp()).unwrap_err();
        assert!(err.contains("no trusted mounts"), "{err}");
        assert_nothing_created(&rec);
    }

    #[test]
    fn a_secret_must_sit_directly_under_its_root() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = secrets_fs(&rec);
        let err = write_secret(&fs, "/run/secrets/db/password").unwrap_err();
        assert!(err.contains("directly under /run/secrets"), "{err}");
        assert!(tmp().resolve("/run/secrets").is_err());
        assert!(tmp().resolve("/run/other").is_err());
        assert_nothing_created(&rec);
    }

    #[test]
    fn a_request_file_is_refused_under_the_policy_frame_only_secrets_root() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = secrets_fs(&rec);
        let roots = FileRoots::for_requests(None).on_mounts(trusted_mounts());

        let err = write_temp_files_with(
            &fs,
            &[file("/run/secrets/db", "hunter2", None)],
            Some((1000, 2000)),
            &roots,
        )
        .unwrap_err();

        assert!(err.contains("outside the allowed roots"), "{err}");
        assert!(
            err.contains("/run/secrets takes only policy-frame files"),
            "{err}"
        );
        assert_nothing_created(&rec);
        assert!(roots.resolve("/tmp/db").is_ok());
    }

    /// A passwd home of `/run` that the sandbox user owns, so `usable` keeps it as a root covering `/run/secrets`.
    fn requests_under_a_run_home(rec: &Rc<RefCell<Recorder>>) -> (FakeTempFs, FileRoots) {
        let mut fs = secrets_fs(rec);
        fs.dir_uids.insert("/run".to_string(), 1000);
        let roots = FileRoots::default()
            .with_home("/run")
            .unwrap()
            .without_secrets()
            .on_mounts(trusted_mounts());
        (fs, roots)
    }

    #[test]
    fn a_request_file_is_refused_under_secrets_when_the_home_covers_it() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let (fs, roots) = requests_under_a_run_home(&rec);

        for path in ["/run/secrets/db", "~/secrets/db", "/run/secrets"] {
            let err = write_temp_files_with(
                &fs,
                &[file(path, "hunter2", None)],
                Some((1000, 2000)),
                &roots,
            )
            .unwrap_err();
            assert!(
                err.contains("/run/secrets takes only policy-frame files"),
                "{path}: {err}"
            );
        }
        assert_nothing_created(&rec);
        assert!(roots.resolve("~/other").is_ok());
    }

    #[test]
    fn a_request_file_removal_never_unlinks_a_secret_when_the_home_covers_it() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let (fs, roots) = requests_under_a_run_home(&rec);

        let unresolved = remove_temp_files_with(
            &fs,
            &["/run/secrets/db".to_string(), "~/secrets/db".to_string()],
            &roots,
        );

        assert_eq!(unresolved.len(), 2, "{unresolved:?}");
        assert!(
            !rec.borrow()
                .events
                .iter()
                .any(|e| matches!(e, Event::Unlink(..))),
            "a delivered secret must never be unlinked as a request file"
        );
    }

    #[test]
    fn a_home_at_or_inside_secrets_is_refused() {
        for home in ["/run/secrets", "/run/secrets/sandbox"] {
            let err = FileRoots::default().with_home(home).unwrap_err();
            assert!(err.contains("/run/secrets"), "{home}: {err}");
        }
        assert!(
            FileRoots::rooted_at_home(Some("/run/secrets"))
                .home
                .is_none()
        );
    }

    #[test]
    fn a_policy_frame_file_under_secrets_binds_the_secrets_root_over_an_equal_home() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = secrets_fs(&rec);
        fs.dir_uids.insert("/run/secrets".to_string(), 1000);
        let mut roots = FileRoots::default().on_mounts(trusted_mounts());
        roots.home = Some(Root::fixed(SECRETS_ROOT, RootKind::Secrets).components);
        roots.roots.push(Root {
            components: Root::fixed(SECRETS_ROOT, RootKind::Secrets).components,
            kind: RootKind::Tree(NewDirs::WorkloadOwned),
            from_home: true,
        });

        assert_eq!(
            roots.resolve("/run/secrets/db").unwrap().kind,
            RootKind::Secrets
        );
        let err = place_secret(&fs, "/run/secrets/db", &roots).unwrap_err();
        assert!(err.contains("owned by uid 1000, not root"), "{err}");
        assert_nothing_created(&rec);
    }

    #[test]
    fn a_secret_is_not_removed_through_a_root_that_is_no_longer_trusted() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = secrets_fs(&rec);
        fs.dir_uids.insert("/run/secrets".to_string(), 1000);
        let roots = tmp().on_mounts(trusted_mounts());
        remove_temp_files_with(&fs, &["/run/secrets/db".to_string()], &roots);
        assert!(
            !rec.borrow()
                .events
                .iter()
                .any(|e| matches!(e, Event::Unlink(..))),
            "a root the workload owns is not the one the secret was written to"
        );
    }

    #[test]
    fn a_secret_is_removed_from_its_trusted_root() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = secrets_fs(&rec);
        let roots = tmp().on_mounts(trusted_mounts());
        remove_temp_files_with(&fs, &["/run/secrets/db".to_string()], &roots);
        assert!(
            rec.borrow()
                .events
                .contains(&Event::Unlink("db".to_string()))
        );
    }

    fn refresh(fs: &FakeTempFs, old: &[&str], files: &[TempFile]) -> PolicyRefresh {
        let old: Vec<String> = old.iter().map(|p| p.to_string()).collect();
        refresh_policy_files_with(
            fs,
            &old,
            Some(files),
            Some((1000, 2000)),
            &home_roots().on_mounts(trusted_mounts()),
        )
    }

    fn staged_names(rec: &Rc<RefCell<Recorder>>) -> Vec<String> {
        rec.borrow()
            .events
            .iter()
            .filter_map(|e| match e {
                Event::CreateFile(name, _) => Some(name.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_refresh_renames_a_finished_sibling_over_the_file() {
        // The file is never absent and never half-written: the workload sees the old content until the rename, then the new.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());

        let result = refresh(
            &fs,
            &["/tmp/aws.json"],
            &[file("/tmp/aws.json", "new", Some(0o400))],
        );

        assert_eq!(result.tracked, Some(vec!["/tmp/aws.json".to_string()]));
        let staged = staged_names(&rec);
        assert_eq!(staged.len(), 1, "{staged:?}");
        let staged = staged[0].clone();
        assert!(staged.starts_with(STAGING_PREFIX), "{staged}");
        let events = rec.borrow().events.clone();
        let tail: Vec<Event> = events
            .iter()
            .skip_while(|e| !matches!(e, Event::CreateFile(..)))
            .cloned()
            .collect();
        assert_eq!(
            tail,
            vec![
                Event::CreateFile(staged.clone(), 0o400),
                Event::Write(staged.clone(), b"new".to_vec()),
                Event::Chmod(staged.clone(), 0o400),
                Event::Chown(staged.clone(), 1000, 2000),
                Event::Rename(staged, "aws.json".to_string()),
            ],
            "nothing is unlinked: the rename replaces the old file"
        );
    }

    #[test]
    fn a_refresh_removes_only_the_tracked_paths_it_no_longer_lists() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());

        let result = refresh(
            &fs,
            &["/tmp/kept.json", "/tmp/dropped.json"],
            &[file("/tmp/kept.json", "x", None)],
        );

        assert_eq!(result.tracked, Some(vec!["/tmp/kept.json".to_string()]));
        let events = rec.borrow().events.clone();
        assert!(events.contains(&Event::Unlink("dropped.json".to_string())));
        assert!(!events.contains(&Event::Unlink("kept.json".to_string())));
    }

    #[test]
    fn a_file_that_becomes_a_directory_lands_once_the_old_file_is_removed() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let first = refresh(&fs, &[], &[file("/tmp/creds", "v1", None)]);
        let first = first.tracked.unwrap();
        assert_eq!(first, vec!["/tmp/creds".to_string()]);

        let old: Vec<&str> = first.iter().map(String::as_str).collect();
        let second = refresh(&fs, &old, &[file("/tmp/creds/db", "v2", None)]);

        assert_eq!(
            second.results,
            vec![PolicyFileResult::written("/tmp/creds/db")]
        );
        assert_eq!(second.tracked, Some(vec!["/tmp/creds/db".to_string()]));
        let events = rec.borrow().events.clone();
        let unlinked = events
            .iter()
            .position(|e| *e == Event::Unlink("creds".to_string()))
            .expect("the old file is removed");
        let landed = events
            .iter()
            .position(|e| matches!(e, Event::Rename(_, to) if to == "db"))
            .expect("the new file lands");
        assert!(unlinked < landed, "{events:?}");
    }

    #[test]
    fn a_file_that_still_fails_after_the_removal_is_tried_once_more_and_reported() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.failing_writes.push(b"x".to_vec());

        let result = refresh(&fs, &["/tmp/old"], &[file("/tmp/db", "x", None)]);

        assert_eq!(result.tracked, Some(Vec::new()));
        assert!(!result.results[0].is_written());
        assert_eq!(staged_names(&rec).len(), 2, "one try, then one retry");
    }

    #[test]
    fn a_failed_write_keeps_the_previous_file_and_says_why() {
        // A secret whose refresh fails must stay the working secret, not vanish.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.failing_writes.push(b"rotated".to_vec());

        let result = refresh(
            &fs,
            &["/tmp/db", "/tmp/api"],
            &[
                file("/tmp/db", "rotated", None),
                file("/tmp/api", "fine", None),
            ],
        );

        assert_eq!(
            result.tracked,
            Some(vec!["/tmp/db".to_string(), "/tmp/api".to_string()]),
            "the failed file is still ours on disk"
        );
        assert_eq!(result.results[0].path, "/tmp/db");
        match &result.results[0].outcome {
            crate::protocol::PolicyFileOutcome::Failed(reason) => {
                assert!(reason.contains("write /tmp/db"), "{reason}");
                assert!(!reason.contains("rotated"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(result.results[1], PolicyFileResult::written("/tmp/api"));
        let events = rec.borrow().events.clone();
        assert!(
            !events.contains(&Event::Unlink("db".to_string())),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::Rename(_, to) if to == "db")),
            "{events:?}"
        );
    }

    #[test]
    fn a_failed_write_unlinks_its_staging_file() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.failing_writes.push(b"x".to_vec());

        refresh(&fs, &[], &[file("/tmp/db", "x", None)]);

        let staged = staged_names(&rec);
        assert_eq!(staged.len(), 1, "{staged:?}");
        assert!(
            rec.borrow()
                .events
                .contains(&Event::Unlink(staged[0].clone()))
        );
    }

    #[test]
    fn a_failed_rename_unlinks_its_staging_file_and_says_why() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.rename_err = Some(Errno::EISDIR);

        let result = refresh(&fs, &["/tmp/db"], &[file("/tmp/db", "x", None)]);

        assert_eq!(result.tracked, Some(vec!["/tmp/db".to_string()]));
        assert!(!result.results[0].is_written());
        let staged = staged_names(&rec);
        assert!(
            rec.borrow()
                .events
                .contains(&Event::Unlink(staged[0].clone()))
        );
    }

    #[test]
    fn a_staging_name_that_stays_taken_fails_the_file_and_not_the_frame() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.create_err = Some(Errno::EEXIST);

        let result = refresh(&fs, &[], &[file("/tmp/db", "x", None)]);

        assert_eq!(result.tracked, Some(Vec::new()));
        assert!(!result.results[0].is_written());
        assert_eq!(staged_names(&rec).len(), 0);
    }

    #[test]
    fn a_file_the_workload_left_at_a_home_path_is_replaced() {
        // A persistent home can hold a file at the path from an earlier run; the policy file wins over it.
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let mut fs = FakeTempFs::new(rec.clone());
        fs.existing_dirs.push(".provider".to_string());
        fs.existing_files.push("config".to_string());

        let result = refresh(&fs, &[], &[file("~/.provider/config", "x", None)]);

        assert_eq!(
            result.results,
            vec![PolicyFileResult::written("~/.provider/config")]
        );
        assert_eq!(
            result.tracked,
            Some(vec!["/home/sandbox/.provider/config".to_string()])
        );
    }

    #[test]
    fn a_refused_secret_costs_only_itself() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());

        let result = refresh(
            &fs,
            &[],
            &[
                file("/run/secrets/db", "hunter2", Some(0o400)),
                file("/tmp/aws.json", "x", None),
            ],
        );

        assert_eq!(result.tracked, Some(vec!["/tmp/aws.json".to_string()]));
        assert_eq!(result.results[0].path, "/run/secrets/db");
        assert!(!result.results[0].is_written());
        assert!(result.results[1].is_written());
    }

    #[test]
    fn a_result_names_the_path_as_the_frame_spelled_it() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());

        let result = refresh(&fs, &[], &[file("aws.json", "x", None)]);

        assert_eq!(result.results, vec![PolicyFileResult::written("aws.json")]);
        assert_eq!(result.tracked, Some(vec!["/tmp/aws.json".to_string()]));
    }

    #[test]
    fn invalid_base64_is_refused_without_echoing_any_of_it() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let entry = TempFile {
            path: "/tmp/db".to_string(),
            content: None,
            content_b64: Some("hun!er2".to_string()),
            mode: None,
            owner: None,
        };

        let result = refresh(&fs, &[], &[entry]);

        let shown = format!("{:?}", result.results);
        assert!(shown.contains("contentB64"), "{shown}");
        assert!(!shown.contains('!') && !shown.contains("33"), "{shown}");
    }

    #[test]
    fn a_real_rename_replaces_a_symlink_at_the_target_without_following_it() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "untouched").unwrap();
        std::fs::create_dir(dir.path().join("root")).unwrap();
        std::fs::write(dir.path().join("root/.staged"), "new").unwrap();
        std::os::unix::fs::symlink(&outside, dir.path().join("root/target")).unwrap();

        let root = RealTempFs.open_root(&dir.path().join("root")).unwrap();
        root.rename_child(OsStr::new(".staged"), OsStr::new("target"))
            .unwrap();

        let target = dir.path().join("root/target");
        assert!(target.symlink_metadata().unwrap().file_type().is_file());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "untouched");
    }

    #[test]
    fn a_prepared_batch_never_prints_the_bytes_it_carries() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![file("/tmp/db", "hunter2", None)];

        let prepared = prepare_with(&fs, &files, Some((1000, 2000)), &tmp()).unwrap();
        let shown = format!("{prepared:?}");

        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(
            !shown.contains("104, 117, 110"),
            "nor as a byte list: {shown}"
        );
        assert!(shown.contains("db"), "{shown}");
    }

    #[test]
    fn owner_workload_chowns_like_the_default() {
        let rec = Rc::new(RefCell::new(Recorder::default()));
        let fs = FakeTempFs::new(rec.clone());
        let files = vec![TempFile {
            path: "workload.json".to_string(),
            content: Some("secret".to_string()),
            content_b64: None,
            mode: None,
            owner: Some(FileOwner::Workload),
        }];

        write_temp_files_with(&fs, &files, Some((1000, 2000)), &tmp()).unwrap();
        let events = rec.borrow().events.clone();
        assert!(events.contains(&Event::Chown("workload.json".to_string(), 1000, 2000)));
    }
}
