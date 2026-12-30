//! Read-only local timeline viewer: a port of evault's web.py that serves the same UI files.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf, absolute};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::extract::{Path as UrlPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use axum::serve::IncomingStream;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use minijinja::Environment;
use minijinja::value::Serde;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use rust_embed::Embed;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tower::ServiceExt;
use tower_http::services::ServeFile;

use crate::case::{self, MANIFEST, Row, TSR, Verdict};
use crate::exif;
use crate::gui;
use crate::timestamp::Roots;

#[derive(Embed)]
#[folder = "../src/evault/"]
#[include = "static/*"]
#[include = "templates/*"]
struct Assets;

const IMAGE: &[&str] = &["png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "avif"];
const EXIF_IMAGE: &[&str] = &["jpg", "jpeg", "tif", "tiff", "png", "webp"];
const VIDEO: &[&str] = &[
    "mp4", "webm", "mkv", "mov", "avi", "m4v", "ts", "flv", "wmv", "3gp", "ogv",
];
const AUDIO: &[&str] = &["mp3", "wav", "ogg", "opus", "m4a", "aac", "flac", "wma"];
const OTHER_MEDIA: &[&str] = &["tif", "tiff", "heic", "heif"];
const PLAYABLE_VIDEO: &[&str] = &["mp4", "webm", "m4v", "ogv", "mov"];
const PLAYABLE_AUDIO: &[&str] = &["mp3", "wav", "ogg", "opus", "m4a", "aac", "flac"];

const VIEWER_CSP: &str = "default-src 'self'; img-src 'self' data:; media-src 'self'; \
    style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; connect-src 'self'; \
    object-src 'none'; base-uri 'self'";

/// Label, the metadata keys that can fill it, and whether it always reads left to right.
const HIGHLIGHTS: &[(&str, &[&str], bool)] = &[
    ("Camera Make", &["Make", "CameraMake"], false),
    (
        "Camera Model",
        &["Model", "CameraModelName", "CameraModel"],
        false,
    ),
    ("Lens", &["LensModel", "Lens", "LensID"], false),
    (
        "Date Taken",
        &[
            "DateTimeOriginal",
            "CreateDate",
            "Creation Time",
            "ModifyDate",
        ],
        true,
    ),
    ("Dimensions", &["Dimensions", "ImageSize"], true),
    ("GPS Coordinates", &["GPSCoordinates", "GPSPosition"], true),
    ("GPS Altitude", &["GPSAltitude"], true),
    (
        "Exposure",
        &["ExposureTime", "ShutterSpeedValue", "ShutterSpeed"],
        true,
    ),
    ("Aperture", &["FNumber", "Aperture", "ApertureValue"], true),
    ("ISO", &["ISO", "ISOSpeedRatings"], true),
    ("Focal Length", &["FocalLength"], true),
    ("Duration", &["Duration", "duration_string"], true),
    ("Video / Audio Codec", &["Codecs", "VideoCodec"], true),
    ("Software", &["Software", "Encoder", "CreatorTool"], false),
    (
        "Artist / Author",
        &["Artist", "Author", "Uploader", "uploader"],
        false,
    ),
    ("Copyright", &["Copyright"], false),
    ("Description", &["ImageDescription", "Description"], false),
];

fn content_type(extension: &str) -> Option<&'static str> {
    Some(match extension {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "bmp" => "image/bmp",
        "tif" | "tiff" => "image/tiff",
        "avif" => "image/avif",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "ogv" => "video/ogg",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "opus" => "audio/ogg",
        "m4a" => "audio/mp4",
        "aac" => "audio/aac",
        "flac" => "audio/flac",
        "mhtml" | "mht" => "multipart/related",
        "har" | "json" => "application/json; charset=utf-8",
        "txt" | "log" | "csv" | "md" => "text/plain; charset=utf-8",
        "pdf" => "application/pdf",
        "tsr" => "application/timestamp-reply",
        "css" => "text/css; charset=utf-8",
        "js" => "application/javascript; charset=utf-8",
        _ => return None,
    })
}

fn extension(name: &str) -> String {
    Path::new(name)
        .extension()
        .map_or_else(String::new, |e| e.to_string_lossy().to_lowercase())
}

fn is(name: &str, kinds: &[&str]) -> bool {
    kinds.contains(&extension(name).as_str())
}

fn file_name(relative: &str) -> &str {
    relative.rsplit('/').next().unwrap_or(relative)
}

fn stem(relative: &str) -> String {
    Path::new(relative)
        .file_stem()
        .map_or_else(String::new, |s| s.to_string_lossy().to_lowercase())
}

/// Python's truth value of a JSON value.
pub fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// Text to show for a JSON value, as Python's str() gives for all but lists and objects.
pub fn text(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The text of a metadata field, or None if it is missing or empty.
fn field(value: &Value, name: &str) -> Option<String> {
    value.get(name).filter(|v| truthy(v)).map(text)
}

fn trimmed(value: &Value, name: &str) -> Option<String> {
    field(value, name)
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
}

fn is_blank(value: &Value) -> bool {
    value.is_null() || value == ""
}

fn format_utc(iso: &str) -> String {
    if iso.is_empty() {
        return "Unknown UTC".into();
    }
    let time = DateTime::parse_from_rfc3339(iso)
        .map(|t| t.to_utc())
        .or_else(|_| {
            NaiveDateTime::parse_from_str(iso, "%Y-%m-%dT%H:%M:%S%.f").map(|t| t.and_utc())
        })
        .or_else(|_| {
            iso.parse::<NaiveDate>()
                .map(|d| d.and_time(Default::default()).and_utc())
        });
    time.map_or_else(|_| iso.to_owned(), display_utc)
}

fn display_utc(time: DateTime<Utc>) -> String {
    time.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

fn format_bytes(bytes: i64) -> String {
    let digits = bytes.unsigned_abs().to_string();
    let groups: Vec<&str> = digits
        .as_bytes()
        .rchunks(3)
        .rev()
        .map(|g| std::str::from_utf8(g).unwrap_or(""))
        .collect();
    let exact = format!("{}{} B", if bytes < 0 { "-" } else { "" }, groups.join(","));
    let mut size = bytes as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if size < 1024.0 || unit == "GB" {
            return if unit == "B" {
                exact
            } else {
                format!("{size:.1} {unit} ({exact})")
            };
        }
        size /= 1024.0;
    }
    exact
}

fn file_url(id: &str, relative: &str) -> String {
    const PLAIN: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'_')
        .remove(b'.')
        .remove(b'-')
        .remove(b'~');
    const PATH: &AsciiSet = &PLAIN.remove(b'/');
    let (id, file) = (
        utf8_percent_encode(id, PLAIN),
        utf8_percent_encode(relative, PATH),
    );
    format!("/artifacts/{id}/files/{file}")
}

fn read_json(path: &Path) -> Value {
    fs::read(path)
        .ok()
        .and_then(|raw| serde_json::from_slice(&raw).ok())
        .unwrap_or_default()
}

fn read_exif(folder: &Path, manifest_meta: &Value, files: &[String]) -> Vec<Value> {
    let mut merged = exif::Meta::new();
    let update = |merged: &mut exif::Meta, values: &Value| {
        for (key, value) in values.as_object().into_iter().flatten() {
            if !is_blank(value) {
                merged.insert(key.clone(), value.clone());
            }
        }
    };
    // 1. Metadata embedded in the manifest.
    for key in ["exif", "exif_highlights"] {
        update(&mut merged, &manifest_meta[key]);
    }
    // 2. Sidecar files from exiftool and yt-dlp.
    for relative in files {
        let lower = relative.to_lowercase();
        if lower.ends_with("exif.json") {
            let parsed = read_json(&folder.join(relative));
            update(&mut merged, parsed.get(0).unwrap_or(&parsed));
        } else if lower.ends_with(".info.json") {
            let info = read_json(&folder.join(relative));
            let size = field(&info, "resolution").or_else(|| {
                Some(format!(
                    "{} × {}",
                    field(&info, "width")?,
                    field(&info, "height")?
                ))
            });
            let duration = field(&info, "duration_string")
                .or_else(|| Some(format!("{:.1} s", info.get("duration")?.as_f64()?)));
            let codecs = ["vcodec", "acodec"].iter().filter_map(|k| field(&info, k));
            let codecs: Vec<String> = codecs.filter(|codec| codec != "none").collect();
            let codecs = (!codecs.is_empty()).then(|| codecs.join(" / "));
            let found = [
                ("Dimensions", size),
                ("Duration", duration),
                ("Codecs", codecs),
                ("Uploader", field(&info, "uploader")),
            ];
            for (key, value) in found {
                if let Some(value) = value {
                    merged.entry(key).or_insert(value.into());
                }
            }
        }
    }
    // 3. The images themselves, but not page screenshots.
    for relative in files
        .iter()
        .filter(|f| !f.starts_with("web_capture/") && is(f, EXIF_IMAGE))
    {
        for (key, value) in exif::read(&folder.join(relative)) {
            merged.entry(key).or_insert(value);
        }
    }
    exif::finalize_dimensions(&mut merged);
    if let (Some(lat), Some(lon)) = (merged.get("GPSLatitude"), merged.get("GPSLongitude")) {
        let both = format!("{}, {}", text(lat), text(lon));
        merged.entry("GPSCoordinates").or_insert(both.into());
    }

    let mut rows = Vec::new();
    let mut used = vec![
        "SourceFile",
        "ImageWidth",
        "ImageHeight",
        "GPSLatitude",
        "GPSLongitude",
    ];
    for (label, keys, ltr) in HIGHLIGHTS {
        let Some(value) = keys
            .iter()
            .filter_map(|k| merged.get(*k))
            .find(|v| !is_blank(v))
        else {
            continue;
        };
        let mut value = text(value);
        if *label == "ISO" && !value.to_uppercase().starts_with("ISO") {
            value = format!("ISO {value}");
        }
        rows.push(json!({"label": label, "value": value, "ltr": ltr}));
        used.extend(*keys);
    }
    let extras = merged.iter().filter(|(key, value)| {
        !used.contains(&key.as_str())
            && !["ExifTool", "File", "Directory"]
                .iter()
                .any(|prefix| key.starts_with(prefix))
            && !(is_blank(value) || value.is_array() || value.is_object())
    });
    rows.extend(
        extras
            .take(6)
            .map(|(k, v)| json!({"label": k, "value": text(v), "ltr": false})),
    );
    rows
}

fn classify(
    filename: &str,
    paths: &BTreeSet<&String>,
    meta: &Value,
    tools: &Value,
) -> &'static str {
    match trimmed(meta, "artifact_type")
        .map(|t| t.to_lowercase())
        .as_deref()
    {
        Some("web") => return "Web",
        Some("media") => return "Media",
        Some("file") => return "File",
        _ => {}
    }
    let is_media = |name: &str| {
        [IMAGE, VIDEO, AUDIO, OTHER_MEDIA]
            .iter()
            .any(|kinds| is(name, kinds))
    };
    let any_in = |folder: &str| paths.iter().any(|p| p.starts_with(folder));
    if any_in("web_capture/") || is(filename, &["mhtml", "mht"]) {
        "Web"
    } else if any_in("keyframes/")
        || any_in("frames/")
        || ["yt-dlp", "ffmpeg", "exiftool"]
            .iter()
            .any(|tool| tools.get(tool).is_some())
        || is_media(filename)
        || paths
            .iter()
            .any(|p| p.starts_with("raw_media/") && is_media(p))
    {
        "Media"
    } else {
        "File"
    }
}

/// Return the preview, inline player and direct links of an artifact card.
fn preview_and_links(
    id: &str,
    kind: &str,
    filename: &str,
    files: &[String],
    folder: &Path,
) -> [Value; 3] {
    let url = |relative: &str| file_url(id, relative);
    let is_keyframe = |p: &str| {
        is(p, IMAGE)
            && (p.starts_with("keyframes/")
                || p.starts_with("frames/")
                || stem(p).contains("keyframe"))
    };
    let keyframes: Vec<Value> = files
        .iter()
        .filter(|p| is_keyframe(p))
        .map(|p| json!({"path": p, "name": file_name(p), "url": url(p)}))
        .collect();
    let raw: Vec<&String> = files
        .iter()
        .filter(|p| p.starts_with("raw_media/"))
        .collect();
    let raw_first = || raw.iter().copied().chain(files);

    let mut primary = extension(filename);
    if primary.is_empty() {
        primary = raw.first().map_or_else(String::new, |p| extension(p));
    }
    let badge = if primary.is_empty() {
        kind.to_uppercase()
    } else {
        primary.to_uppercase()
    };

    let playable = |kinds| raw_first().find(|p| !p.starts_with("web_capture/") && is(p, kinds));
    let player = playable(PLAYABLE_VIDEO)
        .map(|p| json!({"kind": "video", "url": url(p), "path": p}))
        .or_else(|| {
            playable(PLAYABLE_AUDIO).map(|p| json!({"kind": "audio", "url": url(p), "path": p}))
        });

    let make = |kind: &str, target: Option<String>, icon: &str, label: &str, frames: &[Value]| {
        json!({
            "kind": kind, "url": target, "icon": icon, "label": label,
            "keyframes": &frames[..frames.len().min(4)],
            "all_keyframes": frames, "total_keyframes": frames.len(),
        })
    };
    let preview = match kind {
        "Web" => {
            let shot = ["web_capture/fullpage.png", "web_capture/screenshot.png"]
                .into_iter()
                .find(|name| files.iter().any(|p| p == name))
                .or_else(|| {
                    let mut captures = files.iter().filter(|p| p.starts_with("web_capture/"));
                    captures.find(|p| is(p, IMAGE)).map(String::as_str)
                });
            let kind = if shot.is_some() {
                "image"
            } else {
                "placeholder"
            };
            make(kind, shot.map(url), "web", "WEB", &[])
        }
        "Media" => {
            let has = |kinds: &[&str]| {
                files.iter().any(|p| is(p, kinds)) || kinds.contains(&primary.as_str())
            };
            let has_video = has(VIDEO);
            let is_still = |p: &&String| !is_keyframe(p) && is(p, IMAGE);
            if let Some(first) = keyframes.first() {
                make(
                    "keyframes",
                    first["url"].as_str().map(str::to_owned),
                    "video",
                    &badge,
                    &keyframes,
                )
            } else if let Some(p) = files.iter().find(is_still).filter(|_| has_video) {
                make("video_thumb", Some(url(p)), "video", &badge, &[])
            } else if let Some(p) = raw_first().find(is_still) {
                make("image", Some(url(p)), "image", &badge, &[])
            } else if let Some(video) = player.as_ref().filter(|p| p["kind"] == "video") {
                make(
                    "video",
                    video["url"].as_str().map(str::to_owned),
                    "video",
                    &badge,
                    &[],
                )
            } else {
                let icon = if has(AUDIO) {
                    "audio"
                } else if has_video {
                    "video"
                } else {
                    "image"
                };
                make("placeholder", None, icon, &badge, &[])
            }
        }
        _ => make("placeholder", None, "file", &badge, &[]),
    };

    let mut links = Vec::new();
    if kind == "Web" {
        for (relative, label) in [
            ("web_capture/fullpage.png", "Open Screenshot (.png)"),
            ("web_capture/page.mhtml", "Open Snapshot (.mhtml)"),
            ("web_capture/capture.har", "Open Network HAR (.har)"),
            ("web_capture/meta.json", "Open Capture Meta (.json)"),
        ] {
            if files.iter().any(|p| p == relative) {
                links.push(json!({"label": label, "url": url(relative)}));
            }
        }
    } else {
        let label = if kind == "Media" {
            "Open Raw Media"
        } else {
            "Open File"
        };
        let link =
            |label: &str, p: &str| json!({"label": label, "filename": file_name(p), "url": url(p)});
        links.extend(raw.iter().map(|p| link(label, p)));
        let others = files
            .iter()
            .filter(|p| !raw.contains(p) && !is_keyframe(p) && !p.ends_with(".json"));
        links.extend(others.map(|p| link("Open", p)));
    }
    for (name, label) in [
        (MANIFEST, "Open manifest.json"),
        (TSR, "Download RFC 3161 (.tsr)"),
    ] {
        if case::has_file(folder, name) {
            links.push(json!({"label": label, "url": url(name)}));
        }
    }
    [preview, player.unwrap_or_default(), links.into()]
}

fn build_record(verdict: &Verdict, row: Option<&Row>) -> Value {
    let folder = &verdict.folder;
    let id = folder
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let read_real = |name: &str, exists: bool| match exists {
        true => read_json(&folder.join(name)),
        false => Value::Null,
    };
    let has_manifest = case::has_file(folder, MANIFEST);
    let manifest = read_real(MANIFEST, has_manifest);
    let (meta, tools) = (&manifest["metadata"], &manifest["tool_versions"]);
    let expected: HashMap<String, String> = manifest["files"]
        .as_object()
        .map(|files| {
            files
                .iter()
                .map(|(name, hash)| (name.clone(), text(hash)))
                .collect()
        })
        .unwrap_or_default();
    let actual = case::hash_files(folder).unwrap_or_default();
    let manifest_hash = has_manifest
        .then(|| case::sha256_manifest(folder))
        .flatten();

    let problems: Vec<Value> = verdict
        .problems
        .iter()
        .map(|(path, problem)| {
            let shown = Some(case::relative(folder, path)).filter(|name| !name.is_empty());
            json!({"path": shown.unwrap_or(".".into()), "problem": problem})
        })
        .collect();
    let (status, status_label) = if !problems.is_empty() {
        ("tampered", "Tampered")
    } else if verdict.signed_at.is_some() {
        ("timestamped", "Timestamped via RFC 3161")
    } else {
        ("verified", "Verified")
    };

    let from_row = |column: fn(&Row) -> Option<&str>| {
        row.and_then(column)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    let created = from_row(|r| Some(&r.created_utc)).or_else(|| field(&manifest, "created_utc"));
    let created = created.unwrap_or_default();
    let filename = from_row(|r| Some(&r.filename))
        .or_else(|| field(meta, "original_filename"))
        .unwrap_or_else(|| id.clone());
    let source_url = from_row(|r| r.source_url.as_deref()).or_else(|| field(meta, "source_url"));
    let note = from_row(|r| r.note.as_deref()).or_else(|| field(meta, "note"));
    let mut tags: Vec<String> = Vec::new();
    for tag in row
        .iter()
        .flat_map(|r| r.tags.split(','))
        .map(|t| t.trim().to_owned())
    {
        if !tag.is_empty() {
            tags.push(tag);
        }
    }
    for tag in meta["tags"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| text(t).trim().to_owned())
    {
        if !tag.is_empty() && !tags.contains(&tag) {
            tags.push(tag);
        }
    }

    let paths: BTreeSet<&String> = expected.keys().chain(actual.keys()).collect();
    let files: Vec<String> = actual.keys().cloned().collect();
    let kind = classify(&filename, &paths, meta, tools);
    let web_meta = "web_capture/meta.json";
    let web_meta = read_real(web_meta, actual.contains_key(web_meta));
    let title = trimmed(meta, "title")
        .or_else(|| trimmed(&web_meta, "title"))
        .unwrap_or_else(|| filename.clone());
    let final_url = trimmed(&web_meta, "final_url");
    let [preview, player, links] = preview_and_links(&id, kind, &filename, &files, folder);
    let highlights = read_exif(folder, meta, &files);

    let detail =
        |label: &str, value: String, ltr: bool| json!({"label": label, "value": value, "ltr": ltr});
    let mut details = vec![
        detail("Artifact ID", id.clone(), true),
        detail("Primary File", filename.clone(), false),
    ];
    if let Some(size) = meta["size_bytes"].as_i64() {
        details.push(detail("Original Size", format_bytes(size), true));
    }
    if let Some(time) = field(meta, "original_mtime_utc") {
        details.push(detail("Original MTime", format_utc(&time), true));
    }
    if let Some(url) = final_url
        .as_ref()
        .filter(|url| Some(*url) != source_url.as_ref())
    {
        details.push(detail("Final URL", url.clone(), true));
    }
    if !web_meta["http_status"].is_null() {
        details.push(detail("HTTP Status", text(&web_meta["http_status"]), true));
    }
    if let Some(width) = field(&web_meta["viewport"], "width") {
        let height = text(&web_meta["viewport"]["height"]);
        details.push(detail("Viewport", format!("{width} × {height}"), true));
    }
    if let Some(tools) = tools.as_object().filter(|t| !t.is_empty()) {
        let mut list: Vec<_> = tools
            .iter()
            .map(|(k, v)| format!("{k} {}", text(v)))
            .collect();
        list.sort();
        details.push(detail("Tooling", list.join(", "), true));
    }

    let entries: Vec<Value> = paths
        .iter()
        .map(|path| {
            let (want, got) = (expected.get(*path), actual.get(*path));
            let default = if got.is_some() && got == want {
                "OK"
            } else {
                "UNVERIFIED"
            };
            json!({
                "path": path,
                "url": got.map(|_| file_url(&id, path)),
                "sha256_expected": want,
                "sha256_actual": got,
                "status": verdict.problems.get(&case::join(folder, path)).unwrap_or(default),
            })
        })
        .collect();
    let manifest_status = match has_manifest {
        true => verdict.problems.get(&folder.join(MANIFEST)).unwrap_or("OK"),
        false => "MISSING",
    };

    let mut search: Vec<String> = vec![
        id.clone(),
        kind.into(),
        status_label.into(),
        title.clone(),
        filename.clone(),
        source_url.clone().unwrap_or_default(),
        final_url.clone().unwrap_or_default(),
        note.clone().unwrap_or_default(),
        tags.join(" "),
        row.map_or_else(String::new, |r| r.manifest_sha256.clone()),
        manifest_hash.clone().unwrap_or_default(),
    ];
    let hash_of = |path: &&String| actual.get(*path).or(expected.get(*path)).cloned();
    search.push(
        paths
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    );
    search.push(
        paths
            .iter()
            .filter_map(hash_of)
            .collect::<Vec<_>>()
            .join(" "),
    );
    let highlight_text = highlights
        .iter()
        .map(|h| format!("{} {}", text(&h["label"]), text(&h["value"])));
    search.push(highlight_text.collect::<Vec<_>>().join(" "));
    search.retain(|part| !part.is_empty());

    json!({
        "id": id,
        "created_utc": created,
        "created_display": format_utc(&created),
        "artifact_type": kind,
        "type_slug": kind.to_lowercase(),
        "title": title,
        "filename": filename,
        "source_url": source_url,
        "final_url": final_url,
        "note": note,
        "tags": tags,
        "integrity": {
            "status": status,
            "label": status_label,
            "tsa_signed_utc": verdict.signed_at.map(|t| t.to_rfc3339()),
            "tsa_signed_display": verdict.signed_at.map(display_utc),
            "problems": problems,
        },
        "preview": preview,
        "media_player": player,
        "quick_links": links,
        "exif_highlights": highlights,
        "capture_meta": details,
        "manifest_url": has_manifest.then(|| file_url(&id, MANIFEST)),
        "manifest_status": manifest_status,
        "manifest_sha256_db": row.map(|r| &r.manifest_sha256),
        "manifest_sha256_actual": manifest_hash,
        "files": entries,
        "search_blob": search.join(" "),
    })
}

/// Read and re-verify the whole case. Runs on every page load, so the badges are always live.
fn build_case_data(case_dir: &Path, roots: &Roots) -> Result<Value> {
    let index = case::read_index(case_dir)?;
    let verdicts = case::verify_case(case_dir, &index, roots);
    let mut records: Vec<Value> = verdicts
        .iter()
        .map(|v| {
            build_record(
                v,
                v.folder
                    .file_name()
                    .and_then(|n| index.get(&*n.to_string_lossy())),
            )
        })
        .collect();
    let key = |r: &Value| (text(&r["created_utc"]), text(&r["id"]));
    records.sort_by_key(key);

    let count = |of: &dyn Fn(&Value) -> bool| records.iter().filter(|r| of(r)).count();
    let with_status = |status: &str| count(&|r| r["integrity"]["status"] == status);
    let of_type = |kind: &str| count(&|r| r["artifact_type"] == kind);
    let (verified, timestamped) = (with_status("verified"), with_status("timestamped"));
    let mut tags: HashMap<&str, usize> = HashMap::new();
    for tag in records
        .iter()
        .filter_map(|r| r["tags"].as_array())
        .flatten()
    {
        *tags.entry(tag.as_str().unwrap_or_default()).or_default() += 1;
    }
    let mut tags: Vec<_> = tags.into_iter().collect();
    tags.sort_by_key(|(name, count)| (std::cmp::Reverse(*count), *name));
    let tags: Vec<_> = tags
        .iter()
        .map(|(name, count)| json!({"name": name, "count": count}))
        .collect();

    let now = Utc::now();
    Ok(json!({
        "case_name": case_dir.file_name().map(|n| n.to_string_lossy()).unwrap_or_default(),
        "case_path": case_dir.to_string_lossy(),
        "verified_at_utc": now.format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
        "verified_at_display": display_utc(now),
        "summary": {
            "total": records.len(),
            "verified": verified + timestamped,
            "verified_only": verified,
            "timestamped": timestamped,
            "tampered": with_status("tampered"),
            "counts_by_type": {
                "Web": of_type("Web"), "Media": of_type("Media"), "File": of_type("File"),
            },
            "all_tags": tags,
        },
        "artifacts": records,
    }))
}

type Filters = HashMap<String, String>;

/// Take the artifacts out of data and keep those that match the filters in the URL.
fn filter(data: &mut Value, filters: &Filters) -> Vec<Value> {
    let mut records: Vec<Value> = data["artifacts"]
        .as_array_mut()
        .map(std::mem::take)
        .unwrap_or_default();
    let get = |name: &str| filters.get(name).map_or("", String::as_str);
    let kind = get("type").to_lowercase();
    if !kind.is_empty() && kind != "all" {
        records.retain(|r| r["type_slug"] == kind.as_str());
    }
    for tag in get("tag")
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        records.retain(|r| {
            r["tags"]
                .as_array()
                .is_some_and(|tags| tags.iter().any(|t| t == tag))
        });
    }
    // shortcut: "ß" does not find "ss" as it does in Python; add a case folding crate if it matters.
    for term in get("q").to_lowercase().split_whitespace() {
        records.retain(|r| text(&r["search_blob"]).to_lowercase().contains(term));
    }
    records
}

/// What the window shows for a case it cannot read, since only its page can switch case or quit.
const UNREADABLE: &str = r#"<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>evault</title>
<link rel="stylesheet" href="/static/app.css">
<main class="container empty-state">
  <h2>Could not read the case</h2>
  <p>Its case.db is missing, damaged or in use.</p>
  <button type="button" id="open-folder-btn" class="chip-btn">Open Folder…</button>
  <button type="button" id="quit-btn" class="chip-btn">Quit</button>
</main>
<script src="/static/app.js"></script>
"#;

struct Viewer {
    case_dir: Mutex<PathBuf>,
    roots: Roots,
    pages: Environment<'static>,
    /// The --host it was started with.
    host: String,
    /// Address of the page if it has a window of its own, which can switch the case and quit.
    window: Option<String>,
    quit: Notify,
}

impl Viewer {
    fn new(case_dir: &Path, host: &str, roots: Roots, window: Option<String>) -> Result<Self> {
        let template =
            Assets::get("templates/index.html").context("the page template is missing")?;
        let mut pages = Environment::new();
        pages.add_template_owned("index.html", String::from_utf8(template.data.into_owned())?)?;
        Ok(Self {
            case_dir: Mutex::new(absolute(case_dir)?),
            roots,
            pages,
            host: host.to_owned(),
            window,
            quit: Notify::new(),
        })
    }

    fn case_dir(&self) -> PathBuf {
        self.case_dir.lock().unwrap().clone()
    }

    fn switch(&self, case_dir: PathBuf) -> Result<(), String> {
        case::check_case(&case_dir)?;
        *self.case_dir.lock().unwrap() = case_dir;
        Ok(())
    }

    /// Whether a request comes from the script of the viewer's own page. Other websites have
    /// another origin, and a form in an evidence file cannot send the extra header.
    fn sent(&self, headers: &HeaderMap) -> bool {
        let origin = headers.get(header::ORIGIN).and_then(|o| o.to_str().ok());
        origin.is_some() && origin == self.window.as_deref() && headers.contains_key("x-evault")
    }
}

struct Failure(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for Failure {
    fn from(e: E) -> Self {
        Self(e.into())
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        eprintln!("{:#}", self.0);
        (StatusCode::INTERNAL_SERVER_ERROR, "Could not read the case").into_response()
    }
}

const NOSNIFF: (header::HeaderName, &str) = (header::X_CONTENT_TYPE_OPTIONS, "nosniff");

async fn load(viewer: &Arc<Viewer>, filters: &Filters) -> Result<(Value, Vec<Value>)> {
    let viewer = viewer.clone();
    let mut data =
        tokio::task::spawn_blocking(move || build_case_data(&viewer.case_dir(), &viewer.roots))
            .await??;
    let shown = filter(&mut data, filters);
    Ok((data, shown))
}

async fn timeline_page(
    State(viewer): State<Arc<Viewer>>,
    Query(filters): Query<Filters>,
) -> Result<Response, Failure> {
    let policy = (header::CONTENT_SECURITY_POLICY, VIEWER_CSP);
    let (case, artifacts) = match load(&viewer, &filters).await {
        Err(_) if viewer.window.is_some() => {
            let status = StatusCode::INTERNAL_SERVER_ERROR;
            return Ok((status, [NOSNIFF, policy], Html(UNREADABLE)).into_response());
        }
        loaded => loaded?,
    };
    let filtered = ["tag", "q", "type"]
        .iter()
        .any(|k| filters.get(*k).is_some_and(|v| !v.is_empty()));
    let html = viewer
        .pages
        .get_template("index.html")?
        .render(Serde(json!({
            "case": case,
            "artifacts": artifacts,
            "query_filter": filters.get("q"),
            "server_filtered": filtered,
            "own_window": viewer.window.is_some(),
        })))?;
    Ok(([NOSNIFF, policy], Html(html)).into_response())
}

async fn case_api(
    State(viewer): State<Arc<Viewer>>,
    Query(filters): Query<Filters>,
) -> Result<Response, Failure> {
    let (mut data, artifacts) = load(&viewer, &filters).await?;
    data["artifacts"] = artifacts.into();
    Ok(([NOSNIFF], Json(data)).into_response())
}

async fn static_asset(UrlPath(name): UrlPath<String>) -> Response {
    let Some(file) = Assets::get(&format!("static/{name}")).filter(|_| !name.contains(['/', '\\']))
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let kind = content_type(&extension(&name)).unwrap_or("application/octet-stream");
    ([NOSNIFF, (header::CONTENT_TYPE, kind)], file.data).into_response()
}

/// Find a file of the case, refusing anything that could lead outside artifacts/.
fn locate(case_dir: &Path, id: &str, file: &str) -> Option<PathBuf> {
    // Checked before touching the disk: on Windows, merely looking up a name like \\server\share
    // would make this computer log in to that server.
    let plain = Path::new(file)
        .components()
        .all(|c| matches!(c, Component::Normal(_)));
    if !case::is_plain_name(id) || !plain {
        return None;
    }
    // From the top down, because looking at anything beyond a link already follows it.
    let mut step = case_dir.to_owned();
    for part in Path::new("artifacts").join(id).join(file).iter() {
        step.push(part);
        if case::is_link(&step) {
            return None;
        }
    }
    let root = case_dir.join("artifacts").canonicalize().ok()?;
    let target = root.join(id).join(file).canonicalize().ok()?;
    (target.starts_with(&root) && target.is_file()).then_some(target)
}

async fn artifact_file(
    State(viewer): State<Arc<Viewer>>,
    UrlPath((id, file)): UrlPath<(String, String)>,
    request: Request,
) -> Response {
    let Some(target) = locate(&viewer.case_dir(), &id, &file) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    // ServeFile streams the file and answers Range requests, which video seeking needs.
    let Ok(response) = ServeFile::new(&target).oneshot(request).await;
    let mut response = response.into_response();
    let headers = response.headers_mut();
    if let Some(kind) = content_type(&extension(&file)) {
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    }
    headers.insert(NOSNIFF.0, HeaderValue::from_static(NOSNIFF.1));
    let policy = HeaderValue::from_static("script-src 'none'; object-src 'none'");
    headers.insert(header::CONTENT_SECURITY_POLICY, policy);
    response
}

/// Let the user choose another case. The page reloads if the answer is 200.
async fn switch_case(
    State(viewer): State<Arc<Viewer>>,
    headers: HeaderMap,
) -> Result<StatusCode, Failure> {
    if !viewer.sent(&headers) {
        return Ok(StatusCode::FORBIDDEN);
    }
    let switched = tokio::task::spawn_blocking(move || {
        let dialog = gui::folder_dialog().set_parent(&gui::ClickedWindow);
        let Some(case_dir) = dialog.pick_folder() else {
            return StatusCode::NO_CONTENT;
        };
        if let Err(problem) = viewer.switch(case_dir) {
            let dialog = gui::error_dialog(&problem).set_parent(&gui::ClickedWindow);
            dialog.show();
            return StatusCode::UNPROCESSABLE_ENTITY;
        }
        StatusCode::OK
    });
    Ok(switched.await?)
}

async fn shutdown(State(viewer): State<Arc<Viewer>>, headers: HeaderMap) -> StatusCode {
    if !viewer.sent(&headers) {
        return StatusCode::FORBIDDEN;
    }
    viewer.quit.notify_one();
    StatusCode::NO_CONTENT
}

/// The address of this PC that a browser reached.
#[derive(Clone)]
struct Reached(Option<SocketAddr>);

impl Connected<IncomingStream<'_, TcpListener>> for Reached {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        let address = stream.io().local_addr().ok();
        Self(address.map(|a| SocketAddr::new(a.ip().to_canonical(), a.port())))
    }
}

/// Whether a Host header names the address that the browser reached, or the --host name.
fn is_own_address(sent: &str, reached: SocketAddr, host: &str) -> bool {
    let (mut sent, port) = (sent.to_lowercase(), reached.port());
    if port == 80 && !sent.ends_with(":80") {
        sent += ":80"; // Browsers leave it out.
    }
    sent == reached.to_string()
        || sent == format!("{}:{port}", host.to_lowercase())
        || reached.ip().is_loopback() && sent == format!("localhost:{port}")
}

/// Refuse other host names: a website can point its own at this PC (DNS rebinding) and read the case.
async fn own_address_only(
    State(viewer): State<Arc<Viewer>>,
    ConnectInfo(Reached(reached)): ConnectInfo<Reached>,
    request: Request,
    next: Next,
) -> Response {
    let sent = request.headers().get(header::HOST);
    let sent = sent.and_then(|h| h.to_str().ok()).unwrap_or_default();
    if reached.is_some_and(|reached| is_own_address(sent, reached, &viewer.host)) {
        return next.run(request).await;
    }
    let refusal = "This is not the address of the viewer";
    (StatusCode::MISDIRECTED_REQUEST, refusal).into_response()
}

fn router(viewer: Arc<Viewer>) -> Router {
    let mut app = Router::new()
        .route("/", get(timeline_page))
        .route("/api/case", get(case_api))
        .route("/static/{name}", get(static_asset))
        .route(
            "/favicon.ico",
            get(|| static_asset(UrlPath("favicon.svg".into()))),
        )
        .route("/artifacts/{id}/files/{*path}", get(artifact_file));
    if viewer.window.is_some() {
        app = app
            .route("/api/switch-case", post(switch_case))
            .route("/api/shutdown", post(shutdown));
    }
    app.layer(from_fn_with_state(viewer.clone(), own_address_only))
        .with_state(viewer)
}

async fn run(listener: TcpListener, viewer: Arc<Viewer>) -> Result<()> {
    let quit = async {
        viewer.quit.notified().await;
        // Time to send the answer. axum's graceful shutdown could wait for a paused video forever.
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    let app = router(viewer.clone()).into_make_service_with_connect_info::<Reached>();
    tokio::select! {
        stopped = axum::serve(listener, app).into_future() => stopped?,
        () = quit => {}
    }
    Ok(())
}

/// Serve the viewer until the program is stopped or, in a window of its own, until the user quits.
pub fn serve(case_dir: &Path, host: &str, port: u16, roots: Roots, own_window: bool) -> Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async {
        let listener = TcpListener::bind((host, port))
            .await
            .with_context(|| format!("cannot listen on {host}:{port}"))?;
        let url = format!("http://{}", listener.local_addr()?);
        let viewer = Viewer::new(case_dir, host, roots, own_window.then(|| url.clone()))?;
        if own_window {
            gui::open_window(&url)?;
        } else {
            println!("Viewer: http://{host}:{port} (press Ctrl+C to stop)");
        }
        run(listener, Arc::new(viewer)).await
    });
    // Quitting must not wait until a large case has been checked.
    runtime.shutdown_background();
    result
}

#[cfg(test)]
mod tests {
    use axum::body::{Body, to_bytes};

    use super::*;

    /// A folder with a case.db that has no artifacts, inside verifier/target.
    fn empty_case(name: &str) -> PathBuf {
        let case = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target/tmp/unit")
            .join(name);
        let _ = fs::remove_dir_all(&case);
        fs::create_dir_all(&case).unwrap();
        let columns = "id, created_utc, filename, source_url, note, tags, manifest_sha256";
        rusqlite::Connection::open(case.join("case.db"))
            .unwrap()
            .execute_batch(&format!("CREATE TABLE artifacts ({columns})"))
            .unwrap();
        case
    }

    fn viewer(case: &Path, window: Option<&str>) -> Arc<Viewer> {
        let roots = Roots::load(None).unwrap();
        Arc::new(Viewer::new(case, "127.0.0.1", roots, window.map(str::to_owned)).unwrap())
    }

    /// Return the status and body of the answer to a request with these headers.
    async fn ask(viewer: &Arc<Viewer>, what: &str, headers: &[(&str, &str)]) -> (u16, String) {
        let (method, path) = what.split_once(' ').unwrap();
        let reached = Reached(Some("127.0.0.1:80".parse().unwrap()));
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "127.0.0.1")
            .extension(ConnectInfo(reached));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Body::empty()).unwrap();
        let answer = router(viewer.clone()).oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let body = to_bytes(answer.into_body(), usize::MAX).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[test]
    fn own_addresses_on_a_network() {
        let own = |sent, reached: &str, host| is_own_address(sent, reached.parse().unwrap(), host);
        // Started with --host MyPC, and reached at this PC's address in the network.
        for sent in ["192.168.1.5:8765", "mypc:8765", "MyPC:8765"] {
            assert!(own(sent, "192.168.1.5:8765", "MyPC"), "{sent}");
        }
        for sent in [
            "localhost:8765",
            "127.0.0.1:8765",
            "192.168.1.6:8765",
            "mypc",
            "mypc.example:8765",
        ] {
            assert!(!own(sent, "192.168.1.5:8765", "MyPC"), "{sent}");
        }
        // Browsers leave out port 80, and put IPv6 addresses in brackets.
        for sent in ["[::1]", "[::1]:80", "localhost"] {
            assert!(own(sent, "[::1]:80", "::1"), "{sent}");
        }
        assert!(!own("[::1]:8765", "[::1]:80", "::1"));
    }

    #[tokio::test]
    async fn windows_get_free_ports_and_only_their_own_page_can_quit() {
        let case = empty_case("quit");
        let mut servers = Vec::new();
        for _ in 0..2 {
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let viewer = viewer(&case, Some(&format!("http://{address}")));
            servers.push((address, viewer.clone(), tokio::spawn(run(listener, viewer))));
        }
        assert_ne!(servers[0].0.port(), 0);
        assert_ne!(servers[0].0, servers[1].0);

        for (address, viewer, server) in servers {
            let own = format!("http://{address}");
            for path in ["POST /api/shutdown", "POST /api/switch-case"] {
                for headers in [
                    &[("x-evault", "1")][..],
                    &[("x-evault", "1"), ("origin", "https://evil.example")],
                    &[("origin", own.as_str())], // A form in an evidence file.
                ] {
                    assert_eq!(
                        ask(&viewer, path, headers).await.0,
                        403,
                        "{path} {headers:?}"
                    );
                }
            }
            assert_eq!(ask(&viewer, "GET /api/shutdown", &[]).await.0, 405);
            assert!(!server.is_finished());

            // A connection that never ends must not keep the program running.
            let _open = tokio::net::TcpStream::connect(address).await.unwrap();
            let headers = [("origin", own.as_str()), ("x-evault", "1")];
            assert_eq!(ask(&viewer, "POST /api/shutdown", &headers).await.0, 204);
            let stopped = tokio::time::timeout(Duration::from_secs(10), server).await;
            stopped.unwrap().unwrap().unwrap();
            assert!(
                TcpListener::bind(address).await.is_ok(),
                "the port is free again"
            );
        }
    }

    #[tokio::test]
    async fn only_a_window_of_its_own_can_switch_case_and_quit() {
        let case = empty_case("buttons");
        let (window, served) = (
            viewer(&case, Some("http://127.0.0.1:1")),
            viewer(&case, None),
        );
        for button in ["open-folder-btn", "quit-btn"] {
            assert!(ask(&window, "GET /", &[]).await.1.contains(button));
            assert!(!ask(&served, "GET /", &[]).await.1.contains(button));
        }
        for path in ["POST /api/shutdown", "POST /api/switch-case"] {
            assert_eq!(ask(&served, path, &[("x-evault", "1")]).await.0, 404);
        }

        fs::write(case.join("case.db"), "damaged").unwrap();
        let (status, page) = ask(&window, "GET /", &[]).await;
        assert!(status == 500 && page.contains("quit-btn") && page.contains("open-folder-btn"));
        let (status, page) = ask(&served, "GET /", &[]).await;
        assert_eq!((status, page.as_str()), (500, "Could not read the case"));
    }

    #[tokio::test]
    async fn switching_keeps_the_current_case_if_the_new_folder_is_not_one() {
        let (old, new) = (empty_case("old"), empty_case("new"));
        let viewer = viewer(&old, Some("http://127.0.0.1:1"));
        let not_a_case = old.join("artifacts");
        fs::create_dir(&not_a_case).unwrap();
        assert!(
            viewer
                .switch(not_a_case)
                .unwrap_err()
                .starts_with("no case.db in ")
        );
        assert_eq!(viewer.case_dir(), old);

        viewer.switch(new.clone()).unwrap();
        let shown: Value =
            serde_json::from_str(&ask(&viewer, "GET /api/case", &[]).await.1).unwrap();
        assert_eq!(shown["case_path"], new.to_str().unwrap());
    }
}
