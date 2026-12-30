//! Only typed events cross the persistence boundary. Never persist free text,
//! control API responses, probe URLs, paths, or the session credential.
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use singport_ipc::{RoutingPolicy, TakeoverMode};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::Duration,
};

const LIMIT: u64 = 2 * 1024 * 1024;
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum ResultCode {
    Ok(u32),
    Timeout,
    Transport,
    Local,
    Auth,
    Http(u16),
    Tls,
    Dns,
}
#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum Event {
    Started(TakeoverMode, RoutingPolicy, bool),
    Stopped,
    KernelExit,
    GatewayExit,
    NetworkChange,
    Offline,
    Probe {
        primary: ResultCode,
        secondary: Option<ResultCode>,
        ingress: bool,
    },
    Recovering,
    Restarted,
    RecoveryFailed,
    ProxyDrift,
}
#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    at: DateTime<Utc>,
    session: u64,
    network: u64,
    event: Event,
}

pub(crate) struct Journal {
    queue: mpsc::SyncSender<Entry>,
    session: AtomicU64,
    network: AtomicU64,
    dropped: Arc<AtomicU64>,
    dir: PathBuf,
}
impl Journal {
    pub fn new(dir: PathBuf) -> Self {
        let (queue, rx) = mpsc::sync_channel(128);
        let dropped = Arc::new(AtomicU64::new(0));
        let errors = dropped.clone();
        let root = dir.clone();
        let _ = std::thread::Builder::new()
            .name("health-log".into())
            .spawn(move || {
                loop {
                    if prune(&root).is_err() {
                        errors.fetch_add(1, Ordering::Relaxed);
                    }
                    let start = std::time::Instant::now();
                    while start.elapsed() < Duration::from_secs(3600) {
                        match rx
                            .recv_timeout(Duration::from_secs(3600).saturating_sub(start.elapsed()))
                        {
                            Ok(entry) => {
                                if append(&root, &entry).is_err() {
                                    errors.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Disconnected) => return,
                            Err(mpsc::RecvTimeoutError::Timeout) => break,
                        }
                    }
                }
            });
        Self {
            queue,
            dir,
            dropped,
            session: AtomicU64::new(0),
            network: AtomicU64::new(0),
        }
    }
    pub fn start(&self, mode: TakeoverMode, policy: RoutingPolicy, udp: bool) {
        self.session
            .store(Utc::now().timestamp_millis() as u64, Ordering::Relaxed);
        self.note(Event::Started(mode, policy, udp));
    }
    pub fn note(&self, event: Event) {
        if matches!(event, Event::NetworkChange) {
            self.network.fetch_add(1, Ordering::Relaxed);
        }
        if self
            .queue
            .try_send(Entry {
                at: Utc::now(),
                session: self.session.load(Ordering::Relaxed),
                network: self.network.load(Ordering::Relaxed),
                event,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub async fn preview(&self) -> serde_json::Value {
        let root = self.dir.clone();
        let entries = tokio::task::spawn_blocking(move || {
            let mut all = Vec::new();
            for i in 0..3 {
                let mut rows = read(&file(&root, i)).unwrap_or_default();
                rows.reverse();
                all.extend(rows.into_iter().take(200 - all.len()));
                if all.len() == 200 {
                    break;
                }
            }
            all
        })
        .await
        .unwrap_or_default();
        serde_json::json!({"events":entries,"dropped":self.dropped.load(Ordering::Relaxed)})
    }
}
fn file(root: &Path, i: u8) -> PathBuf {
    root.join(format!("health-{i}.jsonl"))
}
fn size(path: &Path) -> io::Result<u64> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => Ok(m.len()),
        Ok(_) => Err(io::Error::other("unexpected journal file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}
fn read(path: &Path) -> io::Result<Vec<Entry>> {
    let len = size(path)?;
    if len == 0 || len > LIMIT {
        return Ok(vec![]);
    }
    let now = Utc::now();
    Ok(fs::read_to_string(path)?
        .lines()
        .filter_map(|l| serde_json::from_str::<Entry>(l).ok())
        .filter(|e| e.at > now - chrono::Duration::hours(72) && e.at <= now)
        .collect())
}
fn prune(root: &Path) -> io::Result<()> {
    for i in 0..3 {
        let path = file(root, i);
        if size(&path)? == 0 {
            continue;
        }
        let rows = read(&path)?;
        if rows.is_empty() {
            fs::remove_file(path)?;
            continue;
        }
        let mut tmp = tempfile::NamedTempFile::new_in(root)?;
        for row in rows {
            serde_json::to_writer(&mut tmp, &row)?;
            writeln!(tmp)?;
        }
        tmp.persist(path)?;
    }
    Ok(())
}
fn append(root: &Path, entry: &Entry) -> io::Result<()> {
    let path = file(root, 0);
    let mut line = serde_json::to_vec(entry)?;
    line.push(b'\n');
    if size(&path)?.saturating_add(line.len() as u64) > LIMIT {
        for i in (0..2).rev() {
            let previous = file(root, i);
            if size(&previous)? > 0 {
                fs::rename(previous, file(root, i + 1))?;
            }
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(&line)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retention_and_preview_are_bounded_and_typed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let mut row = Entry {
            at: Utc::now() - chrono::Duration::hours(73),
            session: 1,
            network: 1,
            event: Event::Stopped,
        };
        append(root, &row).unwrap();
        row.at = Utc::now();
        append(root, &row).unwrap();
        let path = file(root, 0);
        writeln!(
            fs::OpenOptions::new().append(true).open(&path).unwrap(),
            "private-test-secret"
        )
        .unwrap();
        prune(root).unwrap();
        assert_eq!(read(&path).unwrap().len(), 1);
        assert!(
            !fs::read_to_string(&path)
                .unwrap()
                .contains("private-test-secret")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        for _ in 0..4 {
            fs::File::create(&path).unwrap().set_len(LIMIT).unwrap();
            append(root, &row).unwrap();
        }
        assert_eq!(fs::read_dir(root).unwrap().count(), 3);
    }
}
