//! case.db index and integrity checks. Verdicts must match `crypto.verify_case` in Python.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::{fs, io};

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::timestamp::{self, Roots};

pub const MANIFEST: &str = "manifest.json";
pub const TSR: &str = "manifest.json.tsr";

pub struct Row {
    pub created_utc: String,
    pub filename: String,
    pub source_url: Option<String>,
    pub note: Option<String>,
    pub tags: String,
    pub manifest_sha256: String,
}

/// Refuse a folder that is not a case.
pub fn check_case(case_dir: &Path) -> Result<(), String> {
    let database = case_dir.join("case.db");
    if is_link(&database) || !database.is_file() {
        return Err(format!("no case.db in {}", case_dir.display()));
    }
    Ok(())
}

/// Read case.db (artifact id -> row) without ever writing to it.
pub fn read_index(case_dir: &Path) -> rusqlite::Result<BTreeMap<String, Row>> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = Connection::open_with_flags(case_dir.join("case.db"), flags)?;
    let mut query = db.prepare(
        "SELECT id, created_utc, filename, source_url, note, tags, manifest_sha256 FROM artifacts",
    )?;
    let rows = query.query_map([], |r| {
        let row = Row {
            created_utc: r.get(1)?,
            filename: r.get(2)?,
            source_url: r.get(3)?,
            note: r.get(4)?,
            tags: r.get(5)?,
            manifest_sha256: r.get(6)?,
        };
        Ok((r.get(0)?, row))
    })?;
    rows.collect()
}

/// Problems by path, in the order Python sorts paths. On Windows that ignores case, and so does
/// path equality: names that differ only in case are one entry.
#[derive(Default)]
pub struct Problems(BTreeMap<Vec<String>, (PathBuf, String)>);

impl Problems {
    fn key(path: &Path) -> Vec<String> {
        path.components()
            .map(|c| fold(&c.as_os_str().to_string_lossy()))
            .collect()
    }

    pub fn set(&mut self, path: PathBuf, problem: &str) {
        let entry = self.0.entry(Self::key(&path));
        entry.or_insert((path, String::new())).1 = problem.to_owned();
    }

    pub fn get(&self, path: &Path) -> Option<&str> {
        let found = self.0.get(&Self::key(path));
        found.map(|(_, problem)| problem.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = &(PathBuf, String)> {
        self.0.values()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn fold(name: &str) -> String {
    if cfg!(windows) {
        name.to_lowercase()
    } else {
        name.to_owned()
    }
}

/// Join and tidy a path the way pathlib does: native separators, no "." parts.
pub fn join(folder: &Path, relative: &str) -> PathBuf {
    folder
        .join(relative)
        .components()
        .filter(|c| *c != Component::CurDir)
        .collect()
}

/// One artifact's state. It is intact if problems is empty.
pub struct Verdict {
    pub folder: PathBuf,
    pub problems: Problems,
    pub signed_at: Option<DateTime<Utc>>,
    pub timestamp_error: Option<String>,
}

impl Verdict {
    /// The verdict on something that must not be opened.
    fn tampered(path: PathBuf, problem: &str) -> Self {
        let mut problems = Problems::default();
        problems.set(path.clone(), problem);
        Self {
            folder: path,
            problems,
            signed_at: None,
            timestamp_error: None,
        }
    }
}

/// A file or folder that exists but could not be read.
pub struct Unreadable(PathBuf);

fn sha256_file(path: &Path) -> Result<String, Unreadable> {
    let mut hasher = Sha256::new();
    fs::File::open(path)
        .and_then(|mut file| io::copy(&mut file, &mut hasher))
        .map_err(|_| Unreadable(path.to_owned()))?;
    Ok(format!("{:x}", hasher.finalize()))
}

pub fn sha256_manifest(folder: &Path) -> Option<String> {
    sha256_file(&folder.join(MANIFEST)).ok()
}

/// Whether path is a symlink or Windows junction. Looks at path itself, never at its target.
pub fn is_link(path: &Path) -> bool {
    // On Windows, Rust calls every kind of link a symlink, but not e.g. OneDrive files.
    path.symlink_metadata().is_ok_and(|m| m.is_symlink())
}

/// Find every file and every link under folder, folder included.
///
/// Links are never followed: they could leave the case or make Windows log in to another server.
fn scan(folder: &Path) -> Result<(Vec<PathBuf>, Vec<PathBuf>), Unreadable> {
    let (mut files, mut links) = (Vec::new(), Vec::new());
    let mut queue = VecDeque::from([folder.to_owned()]);
    while let Some(path) = queue.pop_front() {
        if is_link(&path) {
            links.push(path);
        } else if path.is_dir() {
            let entries = fs::read_dir(&path).and_then(|e| e.collect::<io::Result<Vec<_>>>());
            let entries = entries.map_err(|_| Unreadable(path))?;
            queue.extend(entries.iter().map(|entry| entry.path()));
        } else if path.is_file() {
            files.push(path);
        }
    }
    Ok((files, links))
}

/// Whether folder itself holds a file called name. A link does not count.
pub fn has_file(folder: &Path, name: &str) -> bool {
    let path = folder.join(name);
    !is_link(folder) && !is_link(&path) && path.is_file()
}

/// The path of a file as manifests write it.
pub fn relative(folder: &Path, path: &Path) -> String {
    // shortcut: a name that is not valid Unicode is altered here and so reported as a problem; use
    // OsString keys if evault ever learns to index such names.
    let parts = path.strip_prefix(folder).unwrap_or(path).iter();
    let parts: Vec<_> = parts.map(|part| part.to_string_lossy()).collect();
    parts.join("/")
}

/// Hash every file under folder except its own manifest and the timestamp of that manifest.
pub fn hash_files(folder: &Path) -> Result<BTreeMap<String, String>, Unreadable> {
    let files = scan(folder)?.0.into_iter();
    files
        .map(|path| (relative(folder, &path), path))
        .filter(|(name, _)| !["", MANIFEST, TSR].contains(&fold(name).as_str()))
        .map(|(name, path)| Ok((name, sha256_file(&path)?)))
        .collect()
}

fn verify_files(folder: &Path, manifest_sha256: Option<&str>) -> Result<Problems, Unreadable> {
    let mut problems = Problems::default();
    for link in scan(folder)?.1 {
        problems.set(link, "TAMPERED");
    }
    let manifest = folder.join(MANIFEST);
    for path in [folder, &manifest] {
        if problems.get(path).is_some() {
            return Ok(problems);
        }
        if !path.exists() {
            problems.set(path.to_owned(), "MISSING");
            return Ok(problems);
        }
    }
    let raw = fs::read(&manifest).map_err(|_| Unreadable(manifest.clone()))?;
    if manifest_sha256
        .is_some_and(|sha| !sha.is_empty() && sha != format!("{:x}", Sha256::digest(&raw)))
    {
        problems.set(manifest.clone(), "TAMPERED");
    }
    let parsed: Value = serde_json::from_slice(&raw).unwrap_or_default();
    // shortcut: Python also accepts odd forms evault never writes, such as "files": [] or UTF-16.
    let Some(expected) = parsed.get("files").and_then(Value::as_object) else {
        problems.set(manifest, "TAMPERED");
        return Ok(problems);
    };
    let actual = hash_files(folder)?;
    for name in expected
        .keys()
        .chain(actual.keys())
        .collect::<BTreeSet<_>>()
    {
        let problem = match (expected.get(name), actual.get(name)) {
            (_, None) => "MISSING",
            (None, _) => "UNEXPECTED",
            (Some(want), Some(got)) if want != got => "TAMPERED",
            _ => continue,
        };
        let path = join(folder, name);
        // What the manifest calls a file may be a link now, which is already listed.
        if problem != "MISSING" || problems.get(&path).is_none() {
            problems.set(path, problem);
        }
    }
    Ok(problems)
}

fn verify_artifact(folder: PathBuf, manifest_sha256: Option<&str>, roots: &Roots) -> Verdict {
    let mut verdict = Verdict {
        problems: Problems::default(),
        signed_at: None,
        timestamp_error: None,
        folder,
    };
    let (manifest, tsr) = (verdict.folder.join(MANIFEST), verdict.folder.join(TSR));
    let read = |path: &Path| fs::read(path).map_err(|_| Unreadable(path.to_owned()));
    let result = verify_files(&verdict.folder, manifest_sha256).and_then(|problems| {
        verdict.problems = problems;
        if has_file(&verdict.folder, TSR) && has_file(&verdict.folder, MANIFEST) {
            match timestamp::verify(&read(&tsr)?, &read(&manifest)?, roots) {
                Ok(signed_at) => verdict.signed_at = Some(signed_at),
                Err(e) => {
                    verdict.problems.set(tsr, "BAD_TIMESTAMP");
                    verdict.timestamp_error = Some(format!("{e:#}"));
                }
            }
        }
        Ok(())
    });
    if let Err(Unreadable(path)) = result {
        verdict.problems.set(path, "UNREADABLE");
    }
    verdict
}

/// Whether name can only mean a folder directly inside its parent. Never looks at the disk.
/// Windows rules apply on every system, because cases move between them.
pub fn is_plain_name(name: &str) -> bool {
    let device = name.split('.').next().unwrap_or_default();
    let device = device.trim_end_matches(' ').to_uppercase();
    let port = device
        .strip_prefix("COM")
        .or_else(|| device.strip_prefix("LPT"))
        .and_then(|number| number.parse::<char>().ok());
    !(name.is_empty()
        || name.ends_with(['.', ' '])
        || name.contains(|c: char| c.is_control() || r#"/\:*?"<>|"#.contains(c))
        || ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&device.as_str())
        || port.is_some_and(|number| "123456789¹²³".contains(number)))
}

/// Check every artifact in the index or found on disk.
pub fn verify_case(case_dir: &Path, index: &BTreeMap<String, Row>, roots: &Roots) -> Vec<Verdict> {
    let root = join(case_dir, "artifacts");
    if is_link(&root) {
        return vec![Verdict::tampered(root, "TAMPERED")];
    }
    let on_disk = fs::read_dir(&root).into_iter().flatten().flatten();
    let mut names: BTreeSet<String> = on_disk
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    let mut verdicts: Vec<Verdict> = Vec::new();
    // A forged ID could name any folder or server, so it must never become part of a path.
    let (plain, forged): (Vec<_>, Vec<_>) = index.keys().partition(|id| is_plain_name(id));
    if !forged.is_empty() {
        let quoted = |id: &&String| format!("\"{}\"", id.replace(char::is_control, "\u{fffd}"));
        let ids = forged.iter().map(quoted).collect::<Vec<_>>().join(", ");
        let problem = format!("TAMPERED (invalid artifact ID {ids})");
        verdicts.push(Verdict::tampered(join(case_dir, "case.db"), &problem));
    }
    names.extend(plain.into_iter().cloned());

    let mut positions = HashMap::new();
    for name in names {
        let row = index.get(&name).filter(|_| is_plain_name(&name));
        let mut verdict = verify_artifact(
            root.join(&name),
            row.map(|r| r.manifest_sha256.as_str()),
            roots,
        );
        if row.is_none() && verdict.problems.get(&verdict.folder).is_none() {
            verdict.problems.set(verdict.folder.clone(), "UNINDEXED");
        }
        // As in Python, on Windows a folder renamed only in case is still the same artifact.
        let position = *positions.entry(fold(&name)).or_insert(verdicts.len());
        match verdicts.get_mut(position) {
            Some(same) => {
                verdict.folder = std::mem::take(&mut same.folder);
                *same = verdict;
            }
            None => verdicts.push(verdict),
        }
    }
    verdicts
}
