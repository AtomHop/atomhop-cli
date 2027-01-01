//! File ownership, crash-safe commits and instance locks.
use anyhow::{Context, Result, ensure};
use serde::{Serialize, de::DeserializeOwned};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub struct State(PathBuf);

pub fn default_path() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("ATOMHOP_STATE_DIR") {
        return Ok(dir.into());
    }
    #[cfg(windows)]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .context("specify --state-dir")?;
    #[cfg(unix)]
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/state")))
        .context("specify --state-dir")?;
    Ok(base.join("atomhop"))
}

fn private_file(path: &Path, create: bool) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    if create {
        opts.write(true).create(true);
    }
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let f = opts.open(path)?;
    let m = f.metadata()?;
    ensure!(m.is_file(), "unexpected state file type");
    #[cfg(unix)]
    ensure!(
        m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0 && m.nlink() == 1,
        "insecure private file"
    );
    Ok(f)
}

impl State {
    pub fn open(path: PathBuf, create: bool) -> Result<Self> {
        #[cfg(windows)]
        crate::windows::state_directory(&path, create)?;
        #[cfg(unix)]
        if create {
            let mut b = fs::DirBuilder::new();
            #[cfg(unix)]
            b.mode(0o700);
            b.recursive(true).create(&path)?;
        }
        let m = fs::symlink_metadata(&path)?;
        ensure!(m.is_dir(), "invalid state directory");
        #[cfg(unix)]
        ensure!(
            m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
            "state directory must be private (0700)"
        );
        Ok(Self(path))
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn lock(&self, name: &str) -> Result<File> {
        let f = private_file(&self.path(name), true)?;
        fs2::FileExt::try_lock_exclusive(&f).context("another instance holds this lock")?;
        Ok(f)
    }

    pub fn read_profile(&self) -> Result<Vec<u8>> {
        let input = private_file(&self.path(crate::config::import::PROFILE), false)
            .context("no private import available")?;
        let mut bytes = Vec::new();
        input.take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 4 * 1024 * 1024, "profile exceeds 4 MiB");
        Ok(bytes)
    }

    pub fn load<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let path = self.path(name);
        if let Err(e) = fs::symlink_metadata(&path) {
            if e.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(e.into());
        }
        let f = private_file(&path, false)?;
        ensure!(
            f.metadata()?.len() <= 256 * 1024,
            "invalid private state length"
        );
        let v = serde_json::from_reader(f.take(256 * 1024))
            .map_err(|_| anyhow::anyhow!("corrupt private state; kept unchanged"))?;
        Ok(Some(v))
    }

    pub fn save(&self, name: &str, value: &impl Serialize) -> Result<()> {
        let temp = self.path(&format!(".{name}.{:016x}.tmp", rand::random::<u64>()));
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&temp)?;
        let commit = || -> Result<()> {
            serde_json::to_writer(&mut f, value)?;
            f.flush()?;
            f.sync_all()?;
            drop(f);
            fs::rename(&temp, self.path(name))?;
            #[cfg(unix)]
            File::open(&self.0)?.sync_all()?;
            Ok(())
        };
        let result = commit();
        if result.is_err() {
            let _ = fs::remove_file(temp);
        }
        result
    }
}

pub fn epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    pub struct Scratch(pub State);
    impl Scratch {
        pub fn new() -> Self {
            let p = std::env::temp_dir().join(format!("ah-test-{:016x}", rand::random::<u64>()));
            Self(State::open(p, true).unwrap())
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0.0);
        }
    }

    #[test]
    fn durable_and_exclusive() {
        let Scratch(ref s) = Scratch::new();
        let guard = s.lock("lock").unwrap();
        assert!(s.lock("lock").is_err());
        drop(guard);
        assert!(s.lock("lock").is_ok());
        s.save("id", &42u64).unwrap();
        s.save("id", &43u64).unwrap();
        assert_eq!(s.load::<u64>("id").unwrap(), Some(43));
        #[cfg(unix)]
        {
            assert_eq!(fs::metadata(s.path("id")).unwrap().mode() & 0o777, 0o600);
            std::os::unix::fs::symlink("id", s.path("alias")).unwrap();
            assert!(s.load::<u64>("alias").is_err());
        }
    }
}
