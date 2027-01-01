//! Windows CLI 4.4 uses a private file, numeric proxy IDs, a string port
//! and a dedicated console process group. No installed service is stopped.
use super::supervisor::Session;
use crate::error;
use anyhow::{Context, Result, bail, ensure};
use std::{
    ffi::OsString,
    io::Write,
    os::windows::{ffi::OsStringExt, io::AsRawHandle, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, Stdio},
    ptr::null_mut,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    System::{
        Com::CoTaskMemFree,
        Console::{CTRL_BREAK_EVENT, GenerateConsoleCtrlEvent, GetConsoleProcessList},
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        Threading::CREATE_NEW_PROCESS_GROUP,
    },
    UI::Shell::{FOLDERID_ProgramFilesX64, IsUserAnAdmin, SHGetKnownFolderPath},
};
fn install() -> Result<PathBuf> {
    let mut path = null_mut();
    // Resolve the system folder rather than trusting an elevated PATH.
    unsafe {
        ensure!(
            SHGetKnownFolderPath(&FOLDERID_ProgramFilesX64, 0, null_mut(), &mut path) >= 0
                && !path.is_null(),
            "Program Files unavailable"
        );
        let mut len = 0;
        while *path.add(len) != 0 {
            len += 1;
        }
        let base = OsString::from_wide(std::slice::from_raw_parts(path, len));
        CoTaskMemFree(path.cast());
        Ok(PathBuf::from(base).join("ProxyBridge"))
    }
}

pub(super) fn preflight() -> Result<()> {
    let dir = install()?;
    if !["ProxyBridge_CLI.exe", "ProxyBridgeCore.dll"]
        .iter()
        .all(|name| dir.join(name).is_file())
    {
        return Err(error::message(
            error::UNSUPPORTED,
            "install official ProxyBridge under Program Files",
        ));
    }
    let mut process = 0;
    if unsafe { IsUserAnAdmin() } == 0 || unsafe { GetConsoleProcessList(&mut process, 1) } == 0 {
        return Err(error::message(
            error::PERMISSION,
            "use an elevated Windows console for transparent capture",
        ));
    }
    Ok(())
}
pub(super) struct Temporary {
    path: PathBuf,
    job: HANDLE,
}
impl Drop for Temporary {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.job);
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

pub(super) fn launch(bytes: &[u8]) -> Result<Session> {
    let dir = install()?;
    let base = std::env::temp_dir().join("AtomHop");
    crate::windows::state_directory(&base, true)?;
    let path = base.join(format!("session-{:032x}.pbprofile", rand::random::<u128>()));
    let mut data = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)?;
    let temp = Temporary {
        path,
        job: unsafe { CreateJobObjectW(null_mut(), null_mut()) },
    };
    ensure!(!temp.job.is_null(), "cannot allocate provider job");
    // Closing the job is a last resort if the supervisor itself is lost.
    unsafe {
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        ensure!(
            SetInformationJobObject(
                temp.job,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of_val(&info) as u32
            ) != 0,
            "cannot protect provider job"
        );
    }
    data.write_all(bytes)?;
    data.sync_all()?;
    drop(data);
    // Level 1 flushes the CLI's activity queue when stdout is piped. Never
    // request per-connection logging or forward the child transcript.
    let mut child = Command::new(dir.join("ProxyBridge_CLI.exe"))
        .current_dir(&dir)
        .arg("--profile")
        .arg(&temp.path)
        .args(["--verbose", "1"])
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("cannot launch ProxyBridge CLI")?;
    if unsafe { AssignProcessToJobObject(temp.job, child.as_raw_handle()) } == 0 {
        let _ = child.kill();
        let _ = child.wait();
        bail!("cannot supervise this provider child")
    }
    Ok(Session { child, _file: temp })
}

pub(super) fn request_stop(child: &mut Child) -> Result<()> {
    let id = child.id();
    ensure!(
        id != 0 && unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, id) } != 0,
        "provider did not receive console break"
    );
    Ok(())
}
pub(super) fn interrupted() -> bool {
    false
}

#[derive(Default)]
pub(super) struct Progress {
    applied: bool,
    ready: bool,
    cleared: bool,
}
impl Progress {
    pub(super) fn accept(&mut self, line: &str, count: usize) -> Result<()> {
        if line.contains(" added, ") && line.ends_with(" failed") {
            self.applied = true;
            ensure!(
                line == format!("{count} added, 0 failed"),
                "provider rejected a rule"
            );
        } else if line == "ProxyBridge is running. Press Ctrl+C to stop." {
            ensure!(self.applied, "missing provider rule receipt");
            self.ready = true;
        } else if line == "ProxyBridge stopped." {
            self.cleared = true;
        }
        Ok(())
    }
    pub(super) fn ready(&self) -> bool {
        self.ready
    }
    pub(super) fn applied(&self) -> bool {
        self.applied
    }
    pub(super) fn cleared(&self) -> bool {
        self.cleared
    }
}
