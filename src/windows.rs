//! Windows uses a local, single-user named pipe. No HTTP controller or
//! bearer credential is exposed. Server and state ACLs belong to one SID.
use crate::state::State;
use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    ffi::{OsStr, c_void},
    io,
    mem::size_of,
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    path::Path,
    ptr::null_mut,
};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, LocalFree},
    Security::{
        Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        },
        DACL_SECURITY_INFORMATION, GetFileSecurityW, GetTokenInformation, SECURITY_ATTRIBUTES,
        TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::CreateDirectoryW,
    System::{
        Pipes::GetNamedPipeServerProcessId,
        Threading::{
            GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

fn check(value: i32) -> io::Result<()> {
    if value == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn wide(s: &OsStr) -> Result<Vec<u16>> {
    let mut out: Vec<_> = s.encode_wide().collect();
    ensure!(!out.contains(&0), "invalid Windows path");
    out.push(0);
    Ok(out)
}
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
impl Local {
    fn string(&self) -> String {
        // A successful SDDL conversion returns a LocalAlloc-allocated
        // null-terminated UTF-16 string owned by this guard.
        unsafe {
            let data = self.0.cast::<u16>();
            let mut len = 0;
            while *data.add(len) != 0 {
                len += 1
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(data, len))
        }
    }
}
struct Handle(HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn sid(process: HANDLE) -> Result<String> {
    // TokenUser returns a TOKEN_USER followed by a variable-size SID.
    unsafe {
        let mut token = null_mut();
        check(OpenProcessToken(process, TOKEN_QUERY, &mut token))?;
        let token = Handle(token);
        let mut size = 0;
        GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut size);
        ensure!(
            size as usize >= size_of::<TOKEN_USER>() && size <= 65536,
            "invalid user token"
        );
        let mut data = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        check(GetTokenInformation(
            token.0,
            TokenUser,
            data.as_mut_ptr().cast(),
            size,
            &mut size,
        ))?;
        let user = &*data.as_ptr().cast::<TOKEN_USER>();
        let mut text = null_mut();
        check(ConvertSidToStringSidW(user.User.Sid, &mut text))?;
        Ok(Local(text.cast()).string())
    }
}
fn current() -> Result<String> {
    sid(unsafe { GetCurrentProcess() })
}

fn with_acl<T>(sddl: &str, f: impl FnOnce(&mut SECURITY_ATTRIBUTES) -> Result<T>) -> Result<T> {
    let spec = wide(OsStr::new(sddl))?;
    let mut ptr = null_mut();
    unsafe {
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            spec.as_ptr(),
            SDDL_REVISION_1,
            &mut ptr,
            null_mut(),
        ))?;
    }
    let descriptor = Local(ptr);
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    f(&mut attrs)
}

pub(crate) fn state_directory(path: &Path, create: bool) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    let spec = format!("D:P(A;OICI;FA;;;{})", current()?);
    let name = wide(path.as_os_str())?;
    if create && !path.try_exists()? {
        if let Some(base) = path.parent() {
            std::fs::create_dir_all(base)?;
        }
        with_acl(&spec, |a| {
            unsafe {
                check(CreateDirectoryW(name.as_ptr(), a))?;
            }
            Ok(())
        })?;
    }
    let m = std::fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir()
            && m.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                == 0,
        "unsafe state directory"
    );
    // Reject an existing shared directory instead of tightening permissions on
    // a path the user might have supplied by mistake.
    unsafe {
        let mut size = 0;
        GetFileSecurityW(
            name.as_ptr(),
            DACL_SECURITY_INFORMATION,
            null_mut(),
            0,
            &mut size,
        );
        ensure!(
            size > 0 && size <= 131072,
            "cannot inspect state directory ACL"
        );
        let mut bytes = vec![0usize; (size as usize).div_ceil(size_of::<usize>())];
        check(GetFileSecurityW(
            name.as_ptr(),
            DACL_SECURITY_INFORMATION,
            bytes.as_mut_ptr().cast(),
            size,
            &mut size,
        ))?;
        let mut text = null_mut();
        check(ConvertSecurityDescriptorToStringSecurityDescriptorW(
            bytes.as_mut_ptr().cast(),
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            null_mut(),
        ))?;
        ensure!(
            Local(text.cast()).string() == spec,
            "use a private state directory created by AtomHop"
        );
    }
    Ok(())
}
fn pipe_name(state: &State) -> Result<String> {
    let path = state.path("").canonicalize()?;
    let mut hash = Sha256::new();
    hash.update(current()?);
    for u in path.as_os_str().encode_wide() {
        hash.update(u.to_le_bytes());
    }
    Ok(format!(r"\\.\pipe\AtomHop-{:x}", hash.finalize()))
}

pub struct Listener {
    name: String,
    pipe: NamedPipeServer,
}
impl Listener {
    fn create(name: &str, first: bool) -> Result<NamedPipeServer> {
        with_acl(&format!("D:P(A;;GA;;;{})", current()?), |a| {
            // The descriptor is valid until CreateNamedPipe returns and
            // bInheritHandle is always false.
            Ok(unsafe {
                ServerOptions::new()
                    .reject_remote_clients(true)
                    .first_pipe_instance(first)
                    .create_with_security_attributes_raw(name, std::ptr::from_mut(a).cast())?
            })
        })
    }
    pub fn bind(state: &State) -> Result<Self> {
        let name = pipe_name(state)?;
        let pipe = Self::create(&name, true)?;
        Ok(Self { name, pipe })
    }
    pub async fn accept(&mut self) -> Result<(NamedPipeServer, ())> {
        self.pipe.connect().await?;
        let next = Self::create(&self.name, false)?;
        Ok((std::mem::replace(&mut self.pipe, next), ()))
    }
}
pub async fn connect(state: &State) -> Result<NamedPipeClient> {
    let name = pipe_name(state)?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
    let pipe = loop {
        match ClientOptions::new().open(&name) {
            Ok(c) => break c,
            Err(e) if e.raw_os_error() == Some(231) && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            }
            Err(e) => return Err(e).context("AtomHop is not running"),
        }
    };
    unsafe {
        let mut id = 0;
        check(GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut id))?;
        let process = Handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, id));
        ensure!(
            !process.0.is_null() && sid(process.0)? == current()?,
            "wrong daemon user"
        );
    }
    Ok(pipe)
}
