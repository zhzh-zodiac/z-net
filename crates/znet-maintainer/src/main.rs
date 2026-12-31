//! The packaged executable is an unprivileged IPC client. Only the separately
//! installed system copy is launched by the OS with --serve.
#![cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use znet_updater::{manifest::ServiceFile, verify, VERSION};

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;
#[cfg(not(any(windows, target_os = "macos")))]
mod platform {
    use super::*;
    const ERROR: &str = "desktop maintenance unsupported on this platform";
    pub fn connect() -> Result<File, String> {
        Err(ERROR.into())
    }
    pub fn serve() -> Result<(), String> {
        Err(ERROR.into())
    }
    pub fn installed(_: &str) -> Result<PathBuf, String> {
        Err(ERROR.into())
    }
    pub fn root() -> Result<PathBuf, String> {
        Err(ERROR.into())
    }
    pub fn perform(_: Action, _: Option<&Path>, _: &str) -> Result<Status, String> {
        Err(ERROR.into())
    }
}
mod transaction;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Status,
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
    Apply,
    Recover,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub running: bool,
    pub auto_start: bool,
    pub pending_start: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Target {
    id: String,
    version: String,
    platform: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    protocol: u8,
    action: Action,
    target: Option<Target>,
}
impl Request {
    fn validate(&self) -> Result<(), String> {
        if self.protocol != 1 || (self.action == Action::Apply) != self.target.is_some() {
            return Err("invalid maintenance request".into());
        }
        if let Some(t) = &self.target {
            if t.id.len() != 32
                || !t
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                || t.version.len() > 128
                || t.platform.len() > 32
            {
                return Err("invalid upgrade operation".into());
            }
            t.version.parse::<znet_updater::Version>()?;
        }
        Ok(())
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "lowercase")]
enum Reply {
    Available {
        protocol: u8,
    },
    Send,
    Done {
        #[serde(flatten)]
        status: Status,
        operation: Option<String>,
    },
    Error {
        error: String,
    },
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
fn send(w: &mut impl Write, bytes: &[u8]) -> Result<(), String> {
    let len = u32::try_from(bytes.len()).map_err(err)?;
    w.write_all(&len.to_be_bytes()).map_err(err)?;
    w.write_all(bytes).map_err(err)?;
    w.flush().map_err(err)
}
fn recv(r: &mut impl Read, max: usize) -> Result<Vec<u8>, String> {
    let mut len = [0; 4];
    r.read_exact(&mut len).map_err(err)?;
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > max {
        return Err("invalid maintenance frame size".into());
    }
    let mut data = vec![0; n];
    r.read_exact(&mut data).map_err(err)?;
    Ok(data)
}
fn respond(w: &mut impl Write, reply: &Reply) -> Result<(), String> {
    send(w, &serde_json::to_vec(reply).map_err(err)?)
}
fn response(r: &mut impl Read) -> Result<Reply, String> {
    serde_json::from_slice(&recv(r, 64 * 1024)?).map_err(err)
}

// Platform code must verify the caller before handing us a stream.
fn handle(stream: &mut (impl Read + Write)) {
    let reply = transaction::run(stream).unwrap_or_else(|error| Reply::Error {
        error: error.chars().take(2048).collect(),
    });
    let _ = respond(stream, &reply);
}

struct Package {
    raw: Vec<u8>,
    signature: String,
    files: Vec<ServiceFile>,
}
impl Package {
    fn verify(t: &Target, raw: Vec<u8>, signature: Vec<u8>) -> Result<Self, String> {
        let signature = String::from_utf8(signature).map_err(err)?;
        let files = verify::service_files(&raw, &signature, &t.platform, &t.version)?;
        Ok(Self {
            raw,
            signature,
            files,
        })
    }
    fn load(t: &Target, archive: &Path) -> Result<Self, String> {
        let read = |suffix: &str, limit: u64| {
            let mut path = archive.as_os_str().to_owned();
            path.push(suffix);
            let mut bytes = Vec::new();
            regular(&PathBuf::from(path))?
                .take(limit + 1)
                .read_to_end(&mut bytes)
                .map_err(err)?;
            Ok::<_, String>(bytes)
        };
        Self::verify(t, read(".json", 1024 * 1024)?, read(".json.sig", 4096)?)
    }
}

fn regular(path: &Path) -> Result<File, String> {
    let meta = fs::symlink_metadata(path).map_err(err)?;
    if !meta.is_file() {
        return Err("expected a regular update file".into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err("unexpected reparse point".into());
        }
    }
    File::open(path).map_err(err)
}

const PROBE: &[u8] = b"znet-maintenance/1";
fn client(args: &[String]) -> Result<Reply, String> {
    if args == ["--probe"] {
        let mut stream = platform::connect()?;
        send(&mut stream, PROBE)?;
        return response(&mut stream);
    }
    let (action, target, package) = match args {
        [action, id, platform, path] if action == "apply" => {
            let t = Target {
                id: id.clone(),
                version: VERSION.to_owned(),
                platform: platform.clone(),
            };
            let package = Package::load(&t, Path::new(path))?;
            (Action::Apply, Some(t), Some(package))
        }
        [action] => (
            Action::deserialize(serde_json::Value::String(action.clone())).map_err(err)?,
            None,
            None,
        ),
        _ => return Err("expected a fixed maintenance action".into()),
    };
    let req = Request {
        protocol: 1,
        action,
        target,
    };
    req.validate()?;
    let mut stream = platform::connect()?;
    send(&mut stream, &serde_json::to_vec(&req).map_err(err)?)?;
    if let Some(pkg) = package {
        send(&mut stream, &pkg.raw)?;
        send(&mut stream, pkg.signature.as_bytes())?;
        match response(&mut stream)? {
            Reply::Send => (),
            done => return Ok(done),
        }
        let exe = std::env::current_exe().map_err(err)?;
        let bin = exe.parent().ok_or("missing application directory")?;
        for entry in pkg.files {
            let f = regular(&bin.join(entry.name))?;
            if f.metadata().map_err(err)?.len() != entry.size
                || std::io::copy(&mut f.take(entry.size), &mut stream).map_err(err)? != entry.size
            {
                return Err("application file size mismatch".into());
            }
        }
        stream.flush().map_err(err)?;
    }
    response(&mut stream)
}
fn main() {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args == ["--version"] {
        println!("znet-maintainer {VERSION}");
        return;
    }
    if args == ["--serve"] {
        if let Err(error) = platform::serve() {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    let reply = client(&args).unwrap_or_else(|error| Reply::Error { error });
    println!(
        "{}",
        serde_json::to_string(&reply).expect("serialize maintenance response")
    );
    if !matches!(reply, Reply::Done { .. } | Reply::Available { protocol: 1 }) {
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_and_fixed_operations() {
        assert!(recv(&mut &u32::MAX.to_be_bytes()[..], 4096).is_err());
        for input in [
            r#"{"protocol":1,"action":"stop","path":"x"}"#,
            r#"{"protocol":1,"action":"exec"}"#,
        ] {
            assert!(serde_json::from_str::<Request>(input).is_err());
        }
        let mut req = Request {
            protocol: 1,
            action: Action::Apply,
            target: None,
        };
        assert!(req.validate().is_err());
        req.target = Some(Target {
            id: "../".into(),
            version: "1.2.3".into(),
            platform: "macos-arm64".into(),
        });
        assert!(req.validate().is_err());
        req.target.as_mut().unwrap().id = "a".repeat(32);
        req.validate().unwrap();
        req.action = Action::Stop;
        assert!(req.validate().is_err());
    }
}
