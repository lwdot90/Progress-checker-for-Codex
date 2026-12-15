//! Process-local package inventory (RPM or dpkg) caching. Source fingerprints are never cached.
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    name: String,
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}
fn stamp(path: &Path) -> Result<Stamp, String> {
    let metadata = fs::metadata(path).map_err(|e| e.to_string())?;
    Ok(Stamp {
        name: path.to_string_lossy().into_owned(),
        dev: metadata.dev(),
        ino: metadata.ino(),
        len: metadata.len(),
        mtime: (metadata.mtime(), metadata.mtime_nsec()),
        ctime: (metadata.ctime(), metadata.ctime_nsec()),
    })
}
/// Installed-package inventory providers. Selection uses fixed trusted system
/// paths only; repository configuration, PATH and callers cannot choose one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Provider {
    /// Fedora RPM database at `/usr/lib/sysimage/rpm`.
    Rpm,
    /// Debian/Ubuntu dpkg database at `/var/lib/dpkg`.
    Dpkg,
}
const RPM_EXECUTABLE: &str = "/usr/bin/rpm";
const RPM_DATABASE: &str = "/usr/lib/sysimage/rpm";
const DPKG_QUERY_EXECUTABLE: &str = "/usr/bin/dpkg-query";
const DPKG_DATABASE: &str = "/var/lib/dpkg";
/// Identifies the dpkg inventory format inside the environment signature, so
/// evidence recorded under one provider can never match another provider.
const DPKG_INVENTORY_HEADER: &[u8] = b"#inventory-provider dpkg-query v1\n";
const INVENTORY_LIMIT: u64 = 8 * 1024 * 1024;

impl Provider {
    /// RPM is preferred whenever its Fedora database exists, preserving the
    /// existing Fedora environment signatures unchanged.
    pub(crate) fn detect() -> Result<(Provider, &'static Path), String> {
        if Path::new(RPM_DATABASE).is_dir() && Path::new(RPM_EXECUTABLE).is_file() {
            return Ok((Provider::Rpm, Path::new(RPM_DATABASE)));
        }
        if Path::new(DPKG_DATABASE).join("status").is_file()
            && Path::new(DPKG_QUERY_EXECUTABLE).is_file()
        {
            return Ok((Provider::Dpkg, Path::new(DPKG_DATABASE)));
        }
        Err(format!(
            "verification environment unavailable: no supported package inventory \
             (need {RPM_EXECUTABLE} with {RPM_DATABASE}, or {DPKG_QUERY_EXECUTABLE} \
             with {DPKG_DATABASE}/status)"
        ))
    }
    fn key(self, directory: &Path) -> Result<Vec<Stamp>, String> {
        match self {
            Provider::Rpm => rpm_database_key(directory),
            Provider::Dpkg => dpkg_database_key(directory),
        }
    }
    fn collect(self, directory: &Path) -> Result<Vec<u8>, String> {
        match self {
            Provider::Rpm => collect_rpm_inventory(directory),
            Provider::Dpkg => collect_dpkg_inventory(directory),
        }
    }
}

fn rpm_database_key(directory: &Path) -> Result<Vec<Stamp>, String> {
    let directory = directory.canonicalize().map_err(|e| e.to_string())?;
    let mut paths = fs::read_dir(&directory)
        .map_err(|e| e.to_string())?
        .map(|entry| entry.map(|e| e.path()).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    // SQLite shared-memory bookkeeping and the lock file do not contain package
    // data. Queries themselves modify shared memory. Main DB and WAL are watched.
    paths.retain(|path| {
        !matches!(
            path.file_name().and_then(|n| n.to_str()),
            Some("rpmdb.sqlite-shm" | ".rpm.lock")
        )
    });
    paths.sort();
    if paths.is_empty() || paths.len() > 128 {
        return Err("unsupported RPM database layout".into());
    }
    let mut key = vec![stamp(&directory)?, stamp(Path::new(RPM_EXECUTABLE))?];
    for path in paths {
        key.push(stamp(&path)?);
    }
    Ok(key)
}

/// dpkg rewrites `status` atomically (new inode) and journals in-progress
/// changes as fragments under `updates/`. Any fragment means the database is
/// mid-transition, so inventory is refused rather than guessed.
fn dpkg_database_key(directory: &Path) -> Result<Vec<Stamp>, String> {
    let directory = directory.canonicalize().map_err(|e| e.to_string())?;
    let updates = directory.join("updates");
    let mut key = vec![
        stamp(&directory.join("status"))?,
        stamp(Path::new(DPKG_QUERY_EXECUTABLE))?,
    ];
    match fs::read_dir(&updates) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err("package environment is mid-update (pending dpkg journal); \
                     retry after package operations finish"
                    .into());
            }
            key.push(stamp(&updates)?);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    Ok(key)
}

#[derive(Default)]
struct Cache {
    value: Option<(Provider, Vec<Stamp>, Vec<u8>)>,
}
impl Cache {
    fn inventory(
        &mut self,
        provider: Provider,
        directory: &Path,
        collect: impl FnOnce(&Path) -> Result<Vec<u8>, String>,
    ) -> Result<Vec<u8>, String> {
        let before = match provider.key(directory) {
            Ok(key) => key,
            Err(error) => {
                self.value = None;
                return Err(error);
            }
        };
        if let Some((cached_provider, key, bytes)) = &self.value
            && *cached_provider == provider
            && *key == before
            && provider.key(directory).is_ok_and(|key| key == before)
        {
            return Ok(bytes.clone());
        }
        self.value = None;
        let bytes = collect(directory)?;
        if provider.key(directory)? != before {
            return Err("package environment changed while inspecting inventory".into());
        }
        self.value = Some((provider, before, bytes.clone()));
        Ok(bytes)
    }
}
static CACHE: OnceLock<Mutex<Cache>> = OnceLock::new();

pub fn package_inventory() -> Result<Vec<u8>, String> {
    #[cfg(test)]
    if let Some(result) = TEST_INVENTORY.with(|provider| {
        provider.borrow_mut().as_mut().map(|fixture| {
            let kind = fixture.provider;
            fixture
                .cache
                .inventory(kind, &fixture.directory, |d| kind.collect(d))
        })
    }) {
        return result;
    }
    let (provider, directory) = Provider::detect()?;
    let mut cache = CACHE
        .get_or_init(|| Mutex::new(Cache::default()))
        .lock()
        .map_err(|_| "environment cache unavailable")?;
    cache.inventory(provider, directory, |d| provider.collect(d))
}

fn collect_rpm_inventory(directory: &Path) -> Result<Vec<u8>, String> {
    let mut command = std::process::Command::new(RPM_EXECUTABLE);
    command.arg("--dbpath").arg(directory).args([
        "-qa",
        "--qf",
        "%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n",
    ]);
    run_bounded(command)
}

fn collect_dpkg_inventory(directory: &Path) -> Result<Vec<u8>, String> {
    let mut command = std::process::Command::new(DPKG_QUERY_EXECUTABLE);
    command.arg("--admindir").arg(directory).args([
        "--show",
        "--showformat",
        "${Package}\\t${Architecture}\\t${Version}\\t${db:Status-Abbrev}\\n",
    ]);
    normalize_dpkg_inventory(&run_bounded(command)?)
}

/// Every line must carry exactly package, architecture, version and status.
/// Transitional and error states stay in the inventory; malformed or empty
/// output fails closed instead of silently dropping packages.
fn normalize_dpkg_inventory(raw: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(raw).map_err(|_| "malformed dpkg inventory")?;
    let mut bytes = DPKG_INVENTORY_HEADER.to_vec();
    let mut packages = 0usize;
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let fields = line.split('\t').collect::<Vec<_>>();
        let [name, _arch, _version, status] = fields.as_slice() else {
            return Err("malformed dpkg inventory".into());
        };
        if name.is_empty() || status.trim().len() < 2 || !status.is_ascii() {
            return Err("malformed dpkg inventory".into());
        }
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        packages += 1;
    }
    if packages == 0 {
        return Err("verification environment unavailable: empty dpkg inventory".into());
    }
    Ok(bytes)
}

fn run_bounded(mut command: std::process::Command) -> Result<Vec<u8>, String> {
    let output = tempfile::tempfile().map_err(|e| e.to_string())?;
    let mut child = command
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .stdout(output.try_clone().map_err(|e| e.to_string())?)
        .spawn()
        .map_err(|e| e.to_string())?;
    let started = Instant::now();
    loop {
        if output.metadata().map_err(|e| e.to_string())?.len() > INVENTORY_LIMIT
            || started.elapsed() > Duration::from_secs(30)
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err("verification environment inventory exceeds time or size limit".into());
        }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            if !status.success() {
                return Err("verification environment unavailable".into());
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut output = output;
    output.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    output
        .take(INVENTORY_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > INVENTORY_LIMIT {
        return Err("environment inventory exceeds limit".into());
    }
    Ok(bytes)
}

#[cfg(test)]
struct TestInventory {
    provider: Provider,
    directory: std::path::PathBuf,
    cache: Cache,
}
#[cfg(test)]
thread_local! {
    static TEST_INVENTORY: std::cell::RefCell<Option<TestInventory>> = const {
        std::cell::RefCell::new(None)
    };
}

/// A scoped, thread-local fixture exists only in unit-test builds. Production
/// has no environment variable, config field, or API for changing host paths.
#[cfg(test)]
pub(crate) fn with_test_inventory<T>(directory: &Path, task: impl FnOnce() -> T) -> T {
    with_test_provider_inventory(Provider::Rpm, directory, task)
}

#[cfg(test)]
pub(crate) fn with_test_provider_inventory<T>(
    kind: Provider,
    directory: &Path,
    task: impl FnOnce() -> T,
) -> T {
    struct Restore(Option<TestInventory>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_INVENTORY.with(|provider| {
                provider.replace(self.0.take());
            });
        }
    }
    let previous = TEST_INVENTORY.with(|provider| {
        provider.replace(Some(TestInventory {
            provider: kind,
            directory: directory.to_owned(),
            cache: Cache::default(),
        }))
    });
    let _restore = Restore(previous);
    task()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stamp_detects_same_length_rewrite_and_atomic_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("database");
        fs::write(&path, "before").unwrap();
        let before = stamp(&path).unwrap();
        std::thread::sleep(Duration::from_millis(2));
        fs::write(&path, "after!").unwrap();
        assert_ne!(before, stamp(&path).unwrap());
        let rewritten = stamp(&path).unwrap();
        let replacement = directory.path().join("replacement");
        fs::write(&replacement, "after!").unwrap();
        fs::rename(replacement, &path).unwrap();
        assert_ne!(rewritten, stamp(&path).unwrap());
    }

    /// Cache behaviour is checked for every provider whose fixed executable is
    /// installed. At least one must exist, so the tests can never pass vacuously.
    fn host_providers() -> Vec<(Provider, &'static str)> {
        let mut providers = Vec::new();
        if Path::new(RPM_EXECUTABLE).is_file() {
            providers.push((Provider::Rpm, "rpmdb.sqlite"));
        }
        if Path::new(DPKG_QUERY_EXECUTABLE).is_file() {
            providers.push((Provider::Dpkg, "status"));
        }
        assert!(
            !providers.is_empty(),
            "host has neither {RPM_EXECUTABLE} nor {DPKG_QUERY_EXECUTABLE}"
        );
        providers
    }

    #[test]
    fn inventory_cache_hits_recollects_after_change_and_drops_failed_values() {
        for (provider, file) in host_providers() {
            cache_lifecycle(provider, file);
        }
    }

    fn cache_lifecycle(provider: Provider, file: &str) {
        use std::cell::Cell;
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join(file);
        fs::write(&database, "before").unwrap();
        let collections = Cell::new(0);
        let collect = |directory: &Path| {
            collections.set(collections.get() + 1);
            fs::read(directory.join(file)).map_err(|e| e.to_string())
        };
        let mut cache = Cache::default();
        assert_eq!(
            cache
                .inventory(provider, directory.path(), collect)
                .unwrap(),
            b"before"
        );
        assert_eq!(
            cache
                .inventory(provider, directory.path(), collect)
                .unwrap(),
            b"before"
        );
        assert_eq!(collections.get(), 1, "warm read must not recollect");
        std::thread::sleep(Duration::from_millis(2));
        fs::write(&database, "after!").unwrap();
        assert_eq!(
            cache
                .inventory(provider, directory.path(), collect)
                .unwrap(),
            b"after!"
        );
        assert_eq!(collections.get(), 2, "changed metadata must recollect");
        fs::write(&database, "third!").unwrap();
        assert_eq!(
            cache.inventory(provider, directory.path(), |_| Err(
                "collector unavailable".into()
            )),
            Err("collector unavailable".into())
        );
        assert!(
            cache.value.is_none(),
            "collection failure must drop old cached bytes"
        );
        assert_eq!(
            cache
                .inventory(provider, directory.path(), collect)
                .unwrap(),
            b"third!"
        );
        assert_eq!(collections.get(), 3);
        fs::remove_file(&database).unwrap();
        assert!(
            cache
                .inventory(provider, directory.path(), collect)
                .is_err()
        );
        assert!(
            cache.value.is_none(),
            "key failure must drop old cached bytes"
        );
    }

    #[test]
    fn mutation_during_collection_cannot_publish_cached_inventory() {
        for (provider, file) in host_providers() {
            let directory = tempfile::tempdir().unwrap();
            fs::write(directory.path().join(file), "before").unwrap();
            let mut cache = Cache::default();
            let result = cache.inventory(provider, directory.path(), |directory| {
                // Atomic replacement: a new inode for the watched database.
                let replacement = directory.join("replacement");
                fs::write(&replacement, "changed while collecting").unwrap();
                fs::rename(&replacement, directory.join(file)).unwrap();
                Ok(b"inventory".to_vec())
            });
            assert_eq!(
                result,
                Err("package environment changed while inspecting inventory".into()),
                "{provider:?}"
            );
            assert!(cache.value.is_none());
        }
    }

    #[test]
    fn cached_inventory_is_never_reused_across_providers() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("status"), "x").unwrap();
        let mut cache = Cache {
            value: Some((Provider::Rpm, Vec::new(), b"rpm".to_vec())),
        };
        if Path::new(DPKG_QUERY_EXECUTABLE).is_file() {
            let bytes = cache
                .inventory(Provider::Dpkg, directory.path(), |_| Ok(b"dpkg".to_vec()))
                .unwrap();
            assert_eq!(bytes, b"dpkg");
            assert_eq!(cache.value.as_ref().unwrap().0, Provider::Dpkg);
        } else {
            assert!(
                cache
                    .inventory(Provider::Dpkg, directory.path(), |_| Ok(b"dpkg".to_vec()))
                    .is_err()
            );
            assert!(cache.value.is_none());
        }
    }

    #[test]
    fn pending_dpkg_journal_is_refused_and_never_cached() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("status"), "x").unwrap();
        fs::create_dir(directory.path().join("updates")).unwrap();
        fs::write(directory.path().join("updates/0001"), "pending").unwrap();
        let error = dpkg_database_key(directory.path()).unwrap_err();
        assert!(error.contains("mid-update"), "{error}");
        let mut cache = Cache::default();
        assert!(
            cache
                .inventory(Provider::Dpkg, directory.path(), |_| Ok(b"x".to_vec()))
                .is_err()
        );
        assert!(cache.value.is_none());
    }

    #[test]
    fn dpkg_inventory_rejects_malformed_or_empty_output_and_marks_provider() {
        let good = b"bash\tamd64\t5.2.21-2ubuntu4\tii \nfoo\tall\t\tun \n";
        let normalized = normalize_dpkg_inventory(good).unwrap();
        assert!(normalized.starts_with(DPKG_INVENTORY_HEADER));
        assert!(normalized.ends_with(b"foo\tall\t\tun \n"));
        for bad in [
            &b""[..],
            b"\n\n",
            b"bash\tamd64\t5.2\n",
            b"bash\tamd64\t5.2\tii \textra\n",
            b"\tamd64\t5.2\tii \n",
            b"bash\tamd64\t5.2\t\n",
            b"bash\tamd64\t5.2\t\xff\xfe\n",
        ] {
            assert!(normalize_dpkg_inventory(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn real_dpkg_query_reports_changed_private_database() {
        if !Path::new(DPKG_QUERY_EXECUTABLE).is_file() {
            assert!(Path::new(RPM_EXECUTABLE).is_file());
            return; // RPM host: covered by the RPM engine test instead.
        }
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("updates")).unwrap();
        let status = "Package: alpha\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\nMaintainer: x\nDescription: x\n\n";
        fs::write(directory.path().join("status"), status).unwrap();
        let before = collect_dpkg_inventory(directory.path()).unwrap();
        assert_eq!(
            before,
            [DPKG_INVENTORY_HEADER, b"alpha\tamd64\t1.0-1\tii \n"].concat()
        );
        fs::write(
            directory.path().join("status"),
            status.replace("1.0-1", "1.0-2"),
        )
        .unwrap();
        assert_ne!(before, collect_dpkg_inventory(directory.path()).unwrap());
    }
}
