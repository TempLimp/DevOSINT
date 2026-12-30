//! Runs this program and Python evault on the same cases and compares what they say.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::{collections::BTreeMap, fs};

use serde_json::Value;

const CRATE: &str = env!("CARGO_MANIFEST_DIR");
const DIGICERT_REPLY: &[u8] = include_bytes!("../../tests/data/digicert/manifest.json.tsr");

fn uv_run(args: &[&str]) -> Output {
    let mut uv = Command::new("uv");
    uv.args(["run", "--project"])
        .arg(Path::new(CRATE).join(".."));
    uv.args(args)
        .env("PYTHONUTF8", "1")
        .output()
        .expect("these tests need uv, to run Python evault")
}

fn python_side(args: &[&str]) -> String {
    let script = format!("{CRATE}/tests/python_side.py");
    let output = uv_run(&[&["python", script.as_str()], args].concat());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn verifier(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evault-verify"))
        .args(args)
        .output()
        .unwrap()
}

/// An empty folder for one test, inside verifier/target.
fn folder(name: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    folder
}

fn str(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// Verify with both programs, check that they agree, and return the lines and exit code.
fn verify_with_both(args: &[&str]) -> (Vec<String>, i32) {
    let read = |output: Output| {
        let text = String::from_utf8(output.stdout).unwrap();
        (
            text.lines().map(str::to_owned).collect::<Vec<_>>(),
            output.status.code().unwrap(),
        )
    };
    let rust = read(verifier(&[&["verify"], args].concat()));
    let python = read(uv_run(&[&["evault", "verify"], args].concat()));
    assert_eq!(rust, python, "left is Rust, right is Python");
    rust
}

fn only(folder: &Path) -> PathBuf {
    let mut entries = fs::read_dir(folder).unwrap();
    let path = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    path
}

fn overwrite(path: &Path, data: &[u8]) {
    let _ = fs::remove_file(path); // Evidence is read-only.
    fs::write(path, data).unwrap();
}

fn flip_one_byte(path: &Path) {
    let mut data = fs::read(path).unwrap();
    data[0] ^= 1;
    overwrite(path, &data);
}

/// The artifact folders of a case by the name of the file each was made from.
fn artifacts(case: &Path, viewer_data: &Value) -> BTreeMap<String, PathBuf> {
    let artifacts = viewer_data["artifacts"].as_array().unwrap();
    let entry = |a: &Value| {
        let name = a["title"].as_str().unwrap().to_owned();
        (name, case.join("artifacts").join(a["id"].as_str().unwrap()))
    };
    artifacts.iter().map(entry).collect()
}

/// Damage a rich case in every way the verifiers tell apart.
fn damage(case: &Path, by_title: &BTreeMap<String, PathBuf>) {
    let page = &by_title["page.mhtml"];
    let press = by_title
        .iter()
        .find(|(title, _)| title.contains("Press"))
        .unwrap()
        .1;
    flip_one_byte(&by_title["تقرير.txt"].join("raw_media/تقرير.txt"));
    fs::copy(
        press.join("manifest.json.tsr"),
        page.join("manifest.json.tsr"),
    )
    .unwrap(); // Replayed.
    overwrite(&press.join("manifest.json.tsr"), &DIGICERT_REPLY[..3000]);
    overwrite(&by_title["voice.mp3"].join("manifest.json"), b"not json");
    overwrite(
        &by_title["voice.mp3"].join("manifest.json.tsr"),
        DIGICERT_REPLY,
    );
    overwrite(
        &by_title["no extension"].join("manifest.json"),
        br#"{"files":{"a/./b//c":"x"}}"#,
    );
    let interview = &by_title["مقابلة"];
    fs::remove_file(interview.join("thumbnail.png")).unwrap();
    fs::create_dir(interview.join("مجلد فارغ")).unwrap();
    fs::create_dir_all(interview.join("B/deep")).unwrap();
    fs::write(interview.join("B/deep/.hidden"), "x").unwrap();
    fs::write(interview.join("a extra.txt"), "x").unwrap();
    fs::remove_dir_all(&by_title["with text.png"]).unwrap();
    let artifacts = case.join("artifacts");
    fs::create_dir(artifacts.join("مجلد دخيل")).unwrap();
    fs::create_dir(artifacts.join("Stray")).unwrap();
    fs::write(artifacts.join("Stray/manifest.json"), br#"{"files":{}}"#).unwrap();
    fs::write(artifacts.join("stray file.txt"), "x").unwrap();
}

fn without_clock(mut data: Value) -> Value {
    let data_map = data.as_object_mut().unwrap();
    data_map.remove("verified_at_utc").unwrap();
    data_map.remove("verified_at_display").unwrap();
    data
}

struct Server {
    process: Child,
    port: u16,
}

impl Server {
    fn start(case: &Path, ca_bundle: &Path) -> Self {
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut process = Command::new(env!("CARGO_BIN_EXE_evault-verify"))
            .args([
                "serve",
                str(case),
                "--port",
                &port.to_string(),
                "--ca-bundle",
                str(ca_bundle),
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(process.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(
            line,
            format!("Viewer: http://127.0.0.1:{port} (press Ctrl+C to stop)\n")
        );
        Self { process, port }
    }

    /// Return the head and body of the reply. The path is sent exactly as given.
    fn get(&self, path: &str, header: &str) -> (String, Vec<u8>) {
        let host = format!("Host: 127.0.0.1:{}\r\n", self.port);
        self.get_as(path, &(host + header))
    }

    /// The same, with nothing but the given headers.
    fn get_as(&self, path: &str, headers: &str) -> (String, Vec<u8>) {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n"
        )
        .unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).unwrap();
        let end = reply.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8(reply[..end].to_vec())
            .unwrap()
            .to_lowercase();
        (head, reply[end + 4..].to_vec())
    }

    fn data(&self, query: &str) -> Value {
        serde_json::from_slice(&self.get(&format!("/api/case{query}"), "").1).unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
    }
}

fn all_files(folder: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(folder).unwrap().map(Result::unwrap) {
        if entry.path().is_dir() {
            files.extend(all_files(&entry.path()));
        } else {
            files.insert(entry.path(), fs::read(entry.path()).unwrap());
        }
    }
    files
}

#[test]
fn fresh_case_from_the_evault_command() {
    let out = folder("fresh");
    let (case, source) = (out.join("قضية"), out.join("دليل #1 & 50%.txt"));
    fs::write(&source, "محتوى الدليل").unwrap();
    assert!(uv_run(&["evault", "init", str(&case)]).status.success());
    let ingest = [
        "evault",
        "ingest-file",
        str(&case),
        str(&source),
        "--note",
        "ملاحظة",
        "--no-tsa",
    ];
    assert!(uv_run(&ingest).status.success());

    let ok = vec!["OK: 1 artifact(s) verified, 0 timestamped".to_owned()];
    assert_eq!(verify_with_both(&[str(&case)]), (ok, 0));

    let copy = only(&only(&case.join("artifacts")).join("raw_media"));
    flip_one_byte(&copy);
    let failed = vec![
        format!("TAMPERED {}", copy.display()),
        "FAILED: 1 problem(s)".into(),
    ];
    assert_eq!(verify_with_both(&[str(&case)]), (failed, 1));

    fs::remove_file(&copy).unwrap();
    let failed = vec![
        format!("MISSING {}", copy.display()),
        "FAILED: 1 problem(s)".into(),
    ];
    assert_eq!(verify_with_both(&[str(&case)]), (failed, 1));
}

#[test]
fn every_kind_of_damage_gets_the_same_verdict() {
    let out = folder("damage");
    python_side(&["make_rich_case", str(&out)]);
    let (case, bundle) = (out.join("قضية 7"), out.join("roots.pem"));
    let with_bundle = [str(&case), "--ca-bundle", str(&bundle)];
    let (lines, code) = verify_with_both(&with_bundle);
    assert_eq!(
        (lines.last().unwrap().as_str(), code),
        ("OK: 10 artifact(s) verified, 2 timestamped", 0)
    );
    let (lines, code) = verify_with_both(&[str(&case)]);
    assert_eq!(
        (lines.last().unwrap().as_str(), code),
        ("FAILED: 2 problem(s)", 1)
    );

    let by_title = artifacts(&case, &Server::start(&case, &bundle).data(""));
    damage(&case, &by_title);
    // Written with "/" and "./", which Python tidies.
    let untidy = format!("./{}/", str(&case).replace('\\', "/"));
    let untidy = if cfg!(windows) {
        &untidy[2..]
    } else {
        str(&case)
    };
    let (lines, code) = verify_with_both(&[untidy, "--ca-bundle", str(&bundle)]);
    assert_eq!(code, 1);
    for (problem, count) in [
        ("TAMPERED", 3),
        ("BAD_TIMESTAMP", 3),
        ("MISSING", 5),
        ("UNEXPECTED", 3),
        ("UNINDEXED", 3),
    ] {
        let found = lines
            .iter()
            .filter(|line| line.starts_with(problem))
            .count();
        assert_eq!(found, count, "{problem} in {lines:#?}");
    }
}

#[cfg(windows)]
#[test]
fn windows_letter_case_is_treated_alike() {
    let out = folder("windows");
    python_side(&["make_rich_case", str(&out)]);
    let (case, bundle) = (out.join("قضية 7"), out.join("roots.pem"));
    let by_title = artifacts(&case, &Server::start(&case, &bundle).data(""));
    let upper = by_title["مقابلة"]
        .to_str()
        .unwrap()
        .replace("artifacts\\2", "artifacts\\x2");
    fs::rename(&by_title["مقابلة"], &upper).unwrap();
    let raw = by_title["with text.png"].join("raw_media");
    fs::rename(raw.join("with text.png"), raw.join("other.png")).unwrap();
    fs::remove_dir_all(by_title["UPPER.JPG"].join("raw_media")).unwrap();
    let (lines, _) = verify_with_both(&[str(&case), "--ca-bundle", str(&bundle)]);

    // Copied from a disc that only has upper-case names: still the same artifact.
    let page = &by_title["no extension"];
    let renamed = page.with_file_name(page.file_name().unwrap().to_str().unwrap().to_uppercase());
    fs::rename(page, renamed).unwrap();
    assert_eq!(
        verify_with_both(&[str(&case), "--ca-bundle", str(&bundle)])
            .0
            .len(),
        lines.len()
    );
}

#[test]
fn artifact_ids_cannot_lead_out_of_the_case() {
    let out = folder("forged");
    python_side(&["make_forged_cases", str(&out)]);
    let (case, outside) = (out.join("outside only"), out.join("outside"));
    let (id, database) = (outside.display(), case.join("case.db"));
    let failed = vec![
        format!(
            "TAMPERED (invalid artifact ID \"{id}\") {}",
            database.display()
        ),
        "FAILED: 1 problem(s)".into(),
    ];
    assert_eq!(verify_with_both(&[str(&case)]), (failed, 1));

    let case = out.join("odd ids");
    let (lines, code) = verify_with_both(&[str(&case)]);
    assert_eq!((lines.len(), code), (7, 1), "{lines:#?}");
    assert!(lines[5].contains(r#""\\attacker.invalid\share\ev""#));

    let bundle = format!("{CRATE}/cacert.pem");
    let server = Server::start(&case, Path::new(&bundle));
    let python = python_side(&["show_viewer_data", str(&case), &bundle]);
    let python = without_clock(serde_json::from_str(&python).unwrap());
    assert_eq!(without_clock(server.data("")), python);
    let id = str(&outside).replace('\\', "%5C").replace(':', "%3A");
    for id in [&id, "C%3A", "%5C%5Cattacker.invalid%5Cshare%5Cev", "NUL"] {
        let path = format!("/artifacts/{id}/files/manifest.json");
        assert!(
            server.get(&path, "").0.starts_with("http/1.1 404"),
            "{path}"
        );
    }
}

#[cfg(windows)]
#[test]
fn junctions_and_symlinks_are_refused_and_not_followed() {
    let out = folder("links");
    let urls = python_side(&["make_linked_cases", str(&out)]);
    let urls: Vec<String> = serde_json::from_str(&urls).unwrap();
    assert!(urls.len() >= 4, "the junctions at least");

    let all = out.join("all");
    let failed = vec![
        format!("TAMPERED {}", all.join("artifacts").display()),
        "FAILED: 1 problem(s)".into(),
    ];
    assert_eq!(verify_with_both(&[str(&all)]), (failed, 1));
    let some = out.join("some");
    let (lines, code) = verify_with_both(&[str(&some)]);
    let tampered = lines.iter().filter(|l| l.starts_with("TAMPERED ")).count();
    assert_eq!((tampered, code), (urls.len() - 1, 1), "{lines:#?}");

    let database = all.join("case.db");
    fs::rename(&database, out.join("outside.db")).unwrap();
    if std::os::windows::fs::symlink_file(out.join("outside.db"), &database).is_ok() {
        assert_eq!(verify_with_both(&[str(&all)]), (vec![], 2));
        fs::remove_file(&database).unwrap();
    }
    fs::rename(out.join("outside.db"), &database).unwrap();

    let bundle = format!("{CRATE}/cacert.pem");
    for case in [&all, &some] {
        let server = Server::start(case, Path::new(&bundle));
        let python = python_side(&["show_viewer_data", str(case), &bundle]);
        let python = without_clock(serde_json::from_str(&python).unwrap());
        assert_eq!(without_clock(server.data("")), python);
        for url in &urls {
            assert!(server.get(url, "").0.starts_with("http/1.1 404"), "{url}");
        }
    }
}

/// A named pipe has the form of a network path and lets in one visitor, so it shows any lookup.
#[cfg(windows)]
#[tokio::test]
async fn network_paths_in_ids_and_links_are_never_looked_up() {
    let (case, name) = (
        folder("pipe").join("case"),
        format!(r"\\.\pipe\evault-{}", std::process::id()),
    );
    python_side(&["forge_case", str(&case), &name]);
    let mut options = tokio::net::windows::named_pipe::ServerOptions::new();
    let pipe = options.max_instances(1).create(&name).unwrap();

    assert_eq!(verify_with_both(&[str(&case)]).1, 1);
    let server = Server::start(&case, Path::new(&format!("{CRATE}/cacert.pem")));
    assert_eq!(server.data("")["summary"]["tampered"], 2);
    let past_link = server.get("/artifacts/link/files/manifest.json", "").0;
    assert!(past_link.starts_with("http/1.1 404"));
    fs::File::open(&name).expect("an earlier visitor was let in");
    fs::File::open(&name).expect_err("only one visitor should be let in");
    drop(pipe);
}

#[test]
fn odd_timestamp_authorities_get_the_same_verdict() {
    let out = folder("authorities");
    python_side(&["make_odd_authorities", str(&out)]);
    let (case, bundle) = (out.join("case"), out.join("roots.pem"));
    let (lines, code) = verify_with_both(&[str(&case), "--ca-bundle", str(&bundle)]);
    assert_eq!(code, 1);
    let count = |start: &str| lines.iter().filter(|line| line.starts_with(start)).count();
    let total = fs::read_dir(case.join("artifacts")).unwrap().count();
    assert_eq!(count("TIMESTAMPED ") + count("BAD_TIMESTAMP "), total);
    assert!(
        count("TIMESTAMPED ") > 25 && count("BAD_TIMESTAMP ") > 30,
        "{lines:#?}"
    );
}

#[test]
fn built_in_roots_are_the_ones_python_uses() {
    let certifi = python_side(&["show_certifi"]);
    let same =
        fs::read(certifi.trim()).unwrap() == fs::read(format!("{CRATE}/cacert.pem")).unwrap();
    assert!(
        same,
        "certifi was updated: copy {} to verifier/cacert.pem",
        certifi.trim()
    );
}

#[test]
fn wrong_use_is_refused_and_creates_nothing() {
    let out = folder("wrong use");
    let not_a_case = verifier(&["verify", str(&out)]);
    assert_eq!(not_a_case.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&not_a_case.stderr).contains("no case.db in"));
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);

    fs::write(out.join("case.db"), "").unwrap();
    fs::write(out.join("bad.pem"), "not a certificate").unwrap();
    for command in ["verify", "serve"] {
        let bad = verifier(&[command, str(&out), "--ca-bundle", str(&out.join("bad.pem"))]);
        assert_eq!(bad.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&bad.stderr).contains("Unable to load PEM file"));
    }
    assert_eq!(
        verifier(&["verify", str(&out)]).status.code(),
        Some(1),
        "case.db without a table"
    );
}

#[test]
fn requests_for_another_host_name_are_refused() {
    let case = folder("host").join("case");
    assert!(uv_run(&["evault", "init", str(&case)]).status.success());
    let server = Server::start(&case, Path::new(&format!("{CRATE}/cacert.pem")));
    let port = server.port;
    let status = |path: &str, headers: &str| server.get_as(path, headers).0[9..12].to_owned();

    for name in ["127.0.0.1", "localhost", "LocalHost"] {
        let host = format!("Host: {name}:{port}\r\n");
        assert_eq!(status("/", &host), "200", "{host}");
        assert_eq!(status("/api/case", &host), "200", "{host}");
    }
    for host in [
        format!("Host: attacker.example:{port}\r\n"),
        format!("Host: localhost.attacker.example:{port}\r\n"),
        format!("Host: 127.0.0.1.attacker.example:{port}\r\n"),
        format!("Host: 192.168.1.5:{port}\r\n"),
        format!("Host: 127.0.0.1:{}\r\n", u32::from(port) + 1),
        "Host: 127.0.0.1\r\n".into(),
        "Host: \r\n".into(),
        String::new(),
    ] {
        for path in [
            "/",
            "/api/case",
            "/static/app.js",
            "/artifacts/x/files/y",
            "/none",
        ] {
            assert_eq!(status(path, &host), "421", "{path} {host}");
        }
    }
}

#[test]
fn viewer_shows_what_python_shows_and_stays_inside_the_case() {
    let out = folder("viewer");
    python_side(&["make_rich_case", str(&out)]);
    let (case, bundle) = (out.join("قضية 7"), out.join("roots.pem"));
    let before = all_files(&case);
    let server = Server::start(&case, &bundle);
    let compare = || -> Value {
        let python = python_side(&["show_viewer_data", str(&case), str(&bundle)]);
        let (rust, python) = (server.data(""), serde_json::from_str(&python).unwrap());
        let (rust, python) = (without_clock(rust), without_clock(python));
        for (rust, python) in rust["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .zip(python["artifacts"].as_array().unwrap())
        {
            assert_eq!(rust, python, "left is Rust, right is Python");
        }
        assert_eq!(rust, python);
        rust
    };
    let data = compare();
    let by_title = artifacts(&case, &data);

    let (head, html) = server.get("/", "");
    let html = String::from_utf8(html).unwrap();
    assert!(
        head.starts_with("http/1.1 200") && head.contains("default-src 'self'"),
        "{head}"
    );
    assert!(html.contains(r#"class="artifact-title" dir="auto""#));
    assert!(
        html.contains("بيان صحفي &lt;b&gt;رسمي&lt;"),
        "titles are escaped"
    );
    for quoted in ["src=\"/", "href=\"/"] {
        for link in html
            .split(quoted)
            .skip(1)
            .map(|rest| rest.split('"').next().unwrap())
        {
            let path = format!("/{}", link.replace("&#x2f;", "/").replace("#t=0.1", ""));
            assert!(
                server.get(&path, "").0.starts_with("http/1.1 200"),
                "{path}"
            );
        }
    }
    let titles = |query: &str| -> Vec<String> {
        let data = server.data(query);
        data["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["title"].to_string())
            .collect()
    };
    assert_eq!(titles("?q=canon%20R5"), [r#""دليل #1 & 50%.jpg""#]);
    assert_eq!(titles("?tag=%D8%B9%D8%A7%D8%AC%D9%84&type=web").len(), 2);

    let clip = by_title
        .values()
        .find(|f| f.join("keyframes").is_dir())
        .unwrap();
    let id = clip.file_name().unwrap().to_str().unwrap();
    let file = format!("/artifacts/{id}/files/raw_media/clip.mp4");
    let (head, body) = server.get(&file, "Range: bytes=4-7\r\n");
    assert!(
        head.starts_with("http/1.1 206") && head.contains("content-range: bytes 4-7/24"),
        "{head}"
    );
    assert!(
        head.contains("script-src 'none'") && head.contains("nosniff"),
        "{head}"
    );
    assert_eq!(body, b"ftyp");
    assert!(
        server
            .get(&file, "Range: bytes=99-\r\n")
            .0
            .starts_with("http/1.1 416")
    );

    fs::write(out.join("secret.txt"), "x").unwrap();
    let absolute = str(&out.join("secret.txt"))
        .replace('\\', "%5C")
        .replace(':', "%3A");
    let absolute: String = absolute.split('ق').next().unwrap().to_owned();
    for path in [
        "/artifacts/../case.db".into(),
        format!("/artifacts/{id}/files/../../case.db"),
        format!("/artifacts/{id}/files/..%2F..%2Fcase.db"),
        format!("/artifacts/{id}/files/..%5C..%5Ccase.db"),
        "/artifacts/..%2F..%2F/files/secret.txt".into(),
        "/artifacts/../files/case.db".into(),
        "/artifacts/%2E%2E/files/case.db".into(),
        format!("/artifacts/{id}/files/{absolute}"),
        format!("/artifacts/{id}/files//{absolute}"),
        format!("/artifacts/{id}/files/%5C%5C127.0.0.1%5Cshare%5Cx"),
        format!("/artifacts/{id}/files/raw_media"),
        "/static/..%2Fweb.py".into(),
        "/static/..%5Ctemplates%5Cindex.html".into(),
    ] {
        assert!(
            server.get(&path, "").0.starts_with("http/1.1 404"),
            "{path}"
        );
    }
    assert!(before == all_files(&case), "the viewer changed the case");

    // The same running viewer notices damage at once.
    damage(&case, &by_title);
    let data = compare();
    assert_eq!(data["summary"]["tampered"], 10);
}
