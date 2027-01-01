//! C boundary for the native macOS host. See include/AtomHop.h for ownership.
//! No borrowed memory escapes a call, including on a failed import or start.
use crate::{
    capture,
    config::{Config, import},
    error,
    service::embedded::Session,
    state::State,
};
use anyhow::{Result, ensure};
use std::{
    ffi::{CStr, CString, c_char},
    panic::{AssertUnwindSafe, catch_unwind},
    ptr,
    time::Duration,
};
use tokio::runtime::Builder;

#[repr(C)]
pub struct Reply {
    code: i32,
    text: *mut c_char,
}

fn respond(action: impl FnOnce() -> Result<Option<String>>) -> Reply {
    let (code, text) = match catch_unwind(AssertUnwindSafe(action)) {
        Ok(Ok(text)) => (0, text),
        Ok(Err(e)) => (i32::from(error::classify(&e)), Some(e.to_string())),
        Err(_) => (i32::from(error::GENERAL), None),
    };
    Reply {
        code,
        text: text
            .and_then(|s| CString::new(s).ok())
            .map_or(ptr::null_mut(), CString::into_raw),
    }
}

unsafe fn string<'a>(value: *const c_char) -> Result<&'a str> {
    ensure!(!value.is_null(), "missing string");
    // SAFETY: the caller holds each input string for the duration of the call.
    Ok(unsafe { CStr::from_ptr(value) }.to_str()?)
}
unsafe fn directory(path: *const c_char, create: bool) -> Result<State> {
    State::open(unsafe { string(path)? }.into(), create).map_err(error::or(error::INSTANCE))
}

#[unsafe(no_mangle)]
pub extern "C" fn ah_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_provider_supported(version: *const c_char) -> bool {
    // SAFETY: the host holds the version string until this call returns.
    unsafe { string(version) }.is_ok_and(crate::capture::supported_provider)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_release(reply: Reply) {
    if !reply.text.is_null() {
        // SAFETY: text is exactly the allocation returned by respond, consumed once.
        drop(unsafe { CString::from_raw(reply.text) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_profile(path: *const c_char) -> Reply {
    respond(|| {
        let state = unsafe { directory(path, false)? };
        let config = Config::parse(&state.read_profile()?)?;
        Ok(Some(import::summary(&config).to_string()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_import(
    path: *const c_char,
    options: *const c_char,
    data: *const u8,
    len: usize,
) -> Reply {
    respond(|| {
        ensure!(len <= 4 * 1024 * 1024, "input exceeds 4 MiB");
        let options = serde_json::from_str(unsafe { string(options)? })
            .map_err(|_| error::message(error::INVALID, "invalid import options"))?;
        let input = if len == 0 {
            &[]
        } else {
            ensure!(!data.is_null(), "missing data");
            // SAFETY: the host keeps the input buffer alive until this import returns.
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        let state = unsafe { directory(path, true)? };
        let runtime = Builder::new_current_thread().enable_all().build()?;
        let profile = runtime.block_on(import::import(&state, options, input))?;
        Ok(Some(profile.to_string()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_start(
    path: *const c_char,
    consent: bool,
    out: *mut *mut Session,
) -> Reply {
    respond(|| {
        ensure!(!out.is_null(), "missing session output");
        unsafe {
            *out = ptr::null_mut();
        }
        let session = Session::start(unsafe { directory(path, false)? }, consent)?;
        unsafe {
            *out = Box::into_raw(Box::new(session));
        }
        Ok(None)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_next(session: *const Session) -> Reply {
    respond(|| {
        ensure!(!session.is_null(), "missing session");
        let value = unsafe { &*session }.next_event()?;
        Ok(value.map(|v| v.to_string()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_select(
    session: *const Session,
    name: *const c_char,
    warp: bool,
) -> Reply {
    respond(|| {
        ensure!(!session.is_null(), "missing session");
        let node = unsafe { string(name)? }.to_owned();
        let session = unsafe { &*session };
        Builder::new_current_thread()
            .enable_time()
            .build()?
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(70), session.select(node, warp)).await
            })
            .map_err(|_| error::message(error::UNAVAILABLE, "selection timed out"))??;
        Ok(None)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_stop(session: *const Session) {
    if let Some(session) = unsafe { session.as_ref() } {
        session.stop();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_destroy(session: *mut Session) {
    if !session.is_null() {
        // SAFETY: after all readers have returned, Swift releases its single ownership.
        drop(unsafe { Box::from_raw(session) });
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ah_supervise() -> i32 {
    match catch_unwind(capture::supervise) {
        Ok(result) if result == std::process::ExitCode::SUCCESS => 0,
        _ => 1,
    }
}

/// The native host serializes calls on its workspace actor. Network work
/// runs on the owned runtime and never borrows caller memory beyond a call.
pub struct Workspace {
    runtime: tokio::runtime::Runtime,
    desktop: crate::service::desktop::Desktop,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_workspace_open(
    path: *const c_char,
    coverage: *const c_char,
    updates: bool,
    out: *mut *mut Workspace,
) -> Reply {
    respond(|| {
        ensure!(!out.is_null(), "Missing workspace output");
        unsafe { *out = ptr::null_mut() };
        let state = unsafe { directory(path, true)? };
        let folder = std::path::Path::new(unsafe { string(coverage)? });
        let runtime = Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .thread_name("atomhop-routes")
            .build()?;
        let desktop = runtime
            .block_on(async { crate::service::desktop::Desktop::open(state, folder, updates) })?;
        unsafe { *out = Box::into_raw(Box::new(Workspace { runtime, desktop })) };
        Ok(None)
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_workspace_call(
    handle: *mut Workspace,
    json: *const c_char,
    data: *const u8,
    len: usize,
) -> Reply {
    respond(|| {
        let Some(ws) = (unsafe { handle.as_mut() }) else {
            anyhow::bail!("Workspace is closed")
        };
        let cmd = serde_json::from_str(unsafe { string(json)? })
            .map_err(|_| anyhow::anyhow!("Invalid action"))?;
        ensure!(len <= 4 * 1024 * 1024, "YAML exceeds 4 MiB");
        let bytes = if len == 0 {
            &[]
        } else {
            ensure!(!data.is_null(), "Missing input");
            unsafe { std::slice::from_raw_parts(data, len) }
        };
        let response = ws.runtime.block_on(ws.desktop.command(cmd, bytes))?;
        Ok(Some(response.to_string()))
    })
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ah_workspace_close(handle: *mut Workspace) -> Reply {
    respond(|| {
        if !handle.is_null() {
            let mut ws = unsafe { Box::from_raw(handle) };
            let result = ws.runtime.block_on(ws.desktop.stop());
            ws.runtime.shutdown_timeout(Duration::from_secs(2));
            result?;
        }
        Ok(None)
    })
}
