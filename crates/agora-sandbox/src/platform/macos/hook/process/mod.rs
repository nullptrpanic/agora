#![cfg(target_os = "macos")]

use super::config::{self, HookConfig};
use super::dyld::{dyld_interpose, function_from_interpose};
use super::set_errno;
use crate::audit::{AuditClient, AuditEventRequest, PENDING_PROCESS_EVENT_ENVIRONMENT};
use crate::callback::{CommandContext, ProcessContext, ProcessOperation};
use crate::environment::{
    CHILD_RUNTIME_ENVIRONMENT, INHERITED_LOCAL_DESCRIPTORS, REMOTE_CURRENT_DIRECTORY,
};
use crate::execution::{
    DEFAULT_EXECUTABLE_PATH, PrepareResponse, encode_prepare_request, resolve_shebang,
};
use crate::ipc::InheritedControlStream;
use crate::network::client_trust::{
    JAVA_TOOL_OPTIONS_ENVIRONMENT, merged_java_tool_options, strip_managed_java_tool_options,
};
use crate::trace::TraceContext;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::io;
use std::net::TcpStream;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub(super) mod file_actions;
use file_actions::SpawnFileActions;

const MAX_RECORDED_ARGUMENTS: usize = 256;
const MAX_RECORDED_ARGUMENT_BYTES: usize = 32 * 1024;
const MAX_PENDING_PROCESS_EVENT_BYTES: usize = 48 * 1024;
const PENDING_PROCESS_EVENT_VERSION: u16 = 1;
const TRUNCATED_ARGUMENTS: &str = "[truncated]";

type PosixSpawnFn = unsafe extern "C" fn(
    *mut libc::pid_t,
    *const libc::c_char,
    *const libc::posix_spawn_file_actions_t,
    *const libc::posix_spawnattr_t,
    *const *mut libc::c_char,
    *const *mut libc::c_char,
) -> libc::c_int;

type ExecveFn = unsafe extern "C" fn(
    *const libc::c_char,
    *const *const libc::c_char,
    *const *const libc::c_char,
) -> libc::c_int;

unsafe extern "C" {
    fn posix_spawn_file_actions_addinherit_np(
        actions: *mut libc::posix_spawn_file_actions_t,
        descriptor: libc::c_int,
    ) -> libc::c_int;
}

thread_local! {
    static INSIDE_PROCESS_HOOK: Cell<bool> = const { Cell::new(false) };
    #[cfg(test)]
    static TEST_PROCESS_RUNTIME: Cell<*const ProcessHookRuntime> = const { Cell::new(std::ptr::null()) };
}

struct ProcessHookGuard {
    _signals: super::SignalMaskGuard,
}

impl ProcessHookGuard {
    fn enter() -> Option<Self> {
        Self::enter_when_ready(super::initialized() || test_process_runtime_is_set())
    }

    fn enter_when_ready(ready: bool) -> Option<Self> {
        if !ready {
            return None;
        }
        Self::enter_initialized()
    }

    // Keep Darwin TLV access out of the pre-initialization fast path. This
    // mirrors the filesystem guard because x86_64 may call process symbols
    // while libSystem is still bootstrapping thread-local storage.
    #[inline(never)]
    fn enter_initialized() -> Option<Self> {
        let signals = super::SignalMaskGuard::block_or_abort();
        INSIDE_PROCESS_HOOK.with(|inside| {
            if inside.replace(true) {
                None
            } else {
                Some(Self { _signals: signals })
            }
        })
    }
}

#[cfg(test)]
fn test_process_runtime_is_set() -> bool {
    TEST_PROCESS_RUNTIME.with(|runtime| !runtime.get().is_null())
}

#[cfg(not(test))]
const fn test_process_runtime_is_set() -> bool {
    false
}

impl Drop for ProcessHookGuard {
    fn drop(&mut self) {
        INSIDE_PROCESS_HOOK.with(|inside| inside.set(false));
    }
}

struct ProcessHookRuntime {
    config: HookConfig,
    audit: Option<AuditClient>,
    execution: Option<Arc<InheritedControlStream<TcpStream>>>,
    prefer_shared: AtomicBool,
    observed_pid: AtomicU32,
}

#[derive(Debug)]
struct PreparedExecutable {
    program: CString,
    arguments: Vec<CString>,
    passthrough: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PendingProcessEvent {
    version: u16,
    trace_id: String,
    command: CommandContext,
}

impl PendingProcessEvent {
    fn environment_entry(&self) -> Result<CString, PrepareError> {
        let value = serde_json::to_string(self).map_err(|error| {
            PrepareError::new(
                libc::EINVAL,
                format!("failed to encode pending process event: {error}"),
            )
        })?;
        if value.len() > MAX_PENDING_PROCESS_EVENT_BYTES {
            return Err(PrepareError::new(
                libc::E2BIG,
                "pending process event exceeds the environment limit",
            ));
        }
        CString::new(format!("{PENDING_PROCESS_EVENT_ENVIRONMENT}={value}"))
            .map_err(|_| PrepareError::new(libc::EINVAL, "pending process event contains NUL"))
    }

    #[cfg(any(agora_sandbox_hook_build, test, coverage))]
    fn decode(value: &str) -> Result<Self, PrepareError> {
        if value.len() > MAX_PENDING_PROCESS_EVENT_BYTES {
            return Err(PrepareError::new(
                libc::E2BIG,
                "pending process event exceeds the environment limit",
            ));
        }
        let pending = serde_json::from_str::<Self>(value).map_err(|error| {
            PrepareError::new(
                libc::EINVAL,
                format!("invalid pending process event: {error}"),
            )
        })?;
        if pending.version != PENDING_PROCESS_EVENT_VERSION {
            return Err(PrepareError::new(
                libc::EINVAL,
                "unsupported pending process event version",
            ));
        }
        TraceContext::parse(&pending.trace_id).map_err(|error| {
            PrepareError::new(
                libc::EINVAL,
                format!("invalid pending process trace: {error}"),
            )
        })?;
        if !Path::new(&pending.command.executable).is_absolute()
            || !Path::new(&pending.command.current_dir).is_absolute()
        {
            return Err(PrepareError::new(
                libc::EINVAL,
                "pending process paths must be absolute",
            ));
        }
        if pending.command.arguments.len() > MAX_RECORDED_ARGUMENTS + 1 {
            return Err(PrepareError::new(
                libc::EINVAL,
                "pending process event contains too many arguments",
            ));
        }
        Ok(pending)
    }
}

#[derive(Debug)]
struct PrepareError {
    errno: libc::c_int,
    message: String,
    transport: bool,
}

impl PrepareError {
    fn new(errno: libc::c_int, message: impl Into<String>) -> Self {
        Self {
            errno,
            message: message.into(),
            transport: false,
        }
    }

    fn from_anyhow(error: anyhow::Error, fallback_errno: libc::c_int) -> Self {
        let errno = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .map(io_errno)
            .unwrap_or(fallback_errno);
        Self::new(errno, format!("{error:#}"))
    }
}

impl From<io::Error> for PrepareError {
    fn from(error: io::Error) -> Self {
        Self {
            errno: io_errno(&error),
            message: error.to_string(),
            transport: true,
        }
    }
}

impl std::fmt::Display for PrepareError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for PrepareError {}

fn io_errno(error: &io::Error) -> libc::c_int {
    error.raw_os_error().unwrap_or(match error.kind() {
        io::ErrorKind::NotFound => libc::ENOENT,
        io::ErrorKind::PermissionDenied => libc::EACCES,
        io::ErrorKind::InvalidInput => libc::EINVAL,
        io::ErrorKind::InvalidData => libc::EPROTO,
        io::ErrorKind::TimedOut => libc::ETIMEDOUT,
        io::ErrorKind::Unsupported => libc::ENOTSUP,
        _ => libc::EIO,
    })
}

struct ChildArguments {
    values: Vec<CString>,
    pointers: Vec<*mut libc::c_char>,
}

impl ChildArguments {
    unsafe fn new(
        arguments: *const *const libc::c_char,
        prepared: &PreparedExecutable,
    ) -> Option<Self> {
        let mut values = Vec::new();
        let mut current = arguments;
        if !prepared.arguments.is_empty() {
            values.push(prepared.program.clone());
            values.extend(prepared.arguments.iter().cloned());
            if !current.is_null() && !(unsafe { *current }).is_null() {
                current = unsafe { current.add(1) };
            }
        }
        if !current.is_null() {
            while !(unsafe { *current }).is_null() {
                values.push(CString::new(unsafe { CStr::from_ptr(*current) }.to_bytes()).ok()?);
                current = unsafe { current.add(1) };
            }
        }
        let mut pointers = values
            .iter()
            .map(|value| value.as_ptr().cast_mut())
            .collect::<Vec<_>>();
        pointers.push(std::ptr::null_mut());
        Some(Self { values, pointers })
    }

    unsafe fn shell_fallback(arguments: *const *const libc::c_char, script: &CStr) -> Option<Self> {
        let mut values = vec![
            CString::new("sh").ok()?,
            CString::new(script.to_bytes()).ok()?,
        ];
        let mut current = arguments;
        if !current.is_null() && !(unsafe { *current }).is_null() {
            current = unsafe { current.add(1) };
        }
        if !current.is_null() {
            while !(unsafe { *current }).is_null() {
                values.push(CString::new(unsafe { CStr::from_ptr(*current) }.to_bytes()).ok()?);
                current = unsafe { current.add(1) };
            }
        }
        let mut pointers = values
            .iter()
            .map(|value| value.as_ptr().cast_mut())
            .collect::<Vec<_>>();
        pointers.push(std::ptr::null_mut());
        Some(Self { values, pointers })
    }

    fn as_posix_ptr(&self) -> *const *mut libc::c_char {
        debug_assert_eq!(self.values.len() + 1, self.pointers.len());
        self.pointers.as_ptr()
    }

    fn as_exec_ptr(&self) -> *const *const libc::c_char {
        self.as_posix_ptr().cast()
    }
}

struct ChildEnvironment {
    values: Vec<CString>,
    pointers: Vec<*mut libc::c_char>,
}

impl ChildEnvironment {
    unsafe fn new(
        environment: *const *const libc::c_char,
        config: &HookConfig,
        trace: &TraceContext,
        pending_process_event: &CStr,
        remote_current_directory: Option<&Path>,
    ) -> Option<Self> {
        unsafe {
            Self::with_inheritance(
                environment,
                config,
                trace,
                pending_process_event,
                remote_current_directory,
                super::filesystem::inherited_local_descriptors().as_ref(),
            )
        }
    }

    unsafe fn with_inheritance(
        environment: *const *const libc::c_char,
        config: &HookConfig,
        trace: &TraceContext,
        pending_process_event: &CStr,
        remote_current_directory: Option<&Path>,
        inherited: Option<&super::filesystem::InheritedLocalEnvironment>,
    ) -> Option<Self> {
        let mut values = Vec::new();
        let mut java_tool_options = None;
        if !environment.is_null() {
            let mut current = environment;
            while !(unsafe { *current }).is_null() {
                let value = unsafe { CStr::from_ptr(*current) }.to_bytes();
                if config.java_trust_store().is_some()
                    && Self::has_key(value, JAVA_TOOL_OPTIONS_ENVIRONMENT)
                {
                    java_tool_options = value
                        .strip_prefix(JAVA_TOOL_OPTIONS_ENVIRONMENT.as_bytes())
                        .and_then(|value| value.strip_prefix(b"="))
                        .map(<[u8]>::to_vec);
                    current = unsafe { current.add(1) };
                    continue;
                }
                if !CHILD_RUNTIME_ENVIRONMENT
                    .iter()
                    .any(|key| Self::has_key(value, key))
                    && !Self::has_key(value, "DYLD_INSERT_LIBRARIES")
                {
                    values.push(CString::new(value).ok()?);
                }
                current = unsafe { current.add(1) };
            }
        }
        for (key, value) in config.child_environment_for(trace) {
            let mut entry = Vec::with_capacity(key.len() + 1 + value.len());
            entry.extend_from_slice(key.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(value.as_bytes());
            values.push(CString::new(entry).ok()?);
        }
        if let Some(java_store) = config.java_trust_store() {
            let options = merged_java_tool_options(
                java_tool_options.as_deref(),
                Some(java_store.as_bytes()),
                java_store.as_bytes(),
            );
            let mut entry =
                Vec::with_capacity(JAVA_TOOL_OPTIONS_ENVIRONMENT.len() + 1 + options.len());
            entry.extend_from_slice(JAVA_TOOL_OPTIONS_ENVIRONMENT.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(&options);
            values.push(CString::new(entry).ok()?);
        }
        for (key, value) in super::control::child_environment() {
            values.push(CString::new(format!("{key}={value}")).ok()?);
        }
        if let Some(inherited) = inherited {
            values.push(
                CString::new(format!(
                    "{INHERITED_LOCAL_DESCRIPTORS}={}",
                    inherited.encoded
                ))
                .ok()?,
            );
        }
        if let Some(directory) = remote_current_directory {
            let mut entry = Vec::with_capacity(
                REMOTE_CURRENT_DIRECTORY.len() + 1 + directory.as_os_str().as_bytes().len(),
            );
            entry.extend_from_slice(REMOTE_CURRENT_DIRECTORY.as_bytes());
            entry.push(b'=');
            entry.extend_from_slice(directory.as_os_str().as_bytes());
            values.push(CString::new(entry).ok()?);
        }
        values.push(pending_process_event.to_owned());
        values
            .push(CString::new(format!("DYLD_INSERT_LIBRARIES={}", config.hook_libraries())).ok()?);
        let mut pointers = values
            .iter()
            .map(|value| value.as_ptr().cast_mut())
            .collect::<Vec<_>>();
        pointers.push(std::ptr::null_mut());
        Some(Self { values, pointers })
    }

    unsafe fn passthrough(
        environment: *const *const libc::c_char,
        config: &HookConfig,
    ) -> Option<Self> {
        let mut values = Vec::new();
        if !environment.is_null() {
            let mut current = environment;
            while !(unsafe { *current }).is_null() {
                let value = unsafe { CStr::from_ptr(*current) }.to_bytes();
                if let Some(java_store) = config.java_trust_store()
                    && Self::has_key(value, JAVA_TOOL_OPTIONS_ENVIRONMENT)
                {
                    if let Some(options) = value
                        .strip_prefix(JAVA_TOOL_OPTIONS_ENVIRONMENT.as_bytes())
                        .and_then(|value| value.strip_prefix(b"="))
                        .and_then(|value| {
                            strip_managed_java_tool_options(value, java_store.as_bytes())
                        })
                    {
                        let mut entry = Vec::with_capacity(
                            JAVA_TOOL_OPTIONS_ENVIRONMENT.len() + 1 + options.len(),
                        );
                        entry.extend_from_slice(JAVA_TOOL_OPTIONS_ENVIRONMENT.as_bytes());
                        entry.push(b'=');
                        entry.extend_from_slice(&options);
                        values.push(CString::new(entry).ok()?);
                    }
                    current = unsafe { current.add(1) };
                    continue;
                }
                if !CHILD_RUNTIME_ENVIRONMENT
                    .iter()
                    .any(|key| Self::has_key(value, key))
                    && !Self::has_key(value, "DYLD_INSERT_LIBRARIES")
                {
                    values.push(CString::new(value).ok()?);
                }
                current = unsafe { current.add(1) };
            }
        }
        let mut pointers = values
            .iter()
            .map(|value| value.as_ptr().cast_mut())
            .collect::<Vec<_>>();
        pointers.push(std::ptr::null_mut());
        Some(Self { values, pointers })
    }

    fn as_posix_ptr(&self) -> *const *mut libc::c_char {
        debug_assert_eq!(self.values.len() + 1, self.pointers.len());
        self.pointers.as_ptr()
    }

    fn as_exec_ptr(&self) -> *const *const libc::c_char {
        self.as_posix_ptr().cast()
    }

    fn has_key(value: &[u8], key: &str) -> bool {
        value
            .strip_prefix(key.as_bytes())
            .is_some_and(|suffix| suffix.starts_with(b"="))
    }
}

impl ProcessHookRuntime {
    fn global() -> Option<&'static Self> {
        #[cfg(test)]
        {
            let runtime = TEST_PROCESS_RUNTIME.with(Cell::get);
            if !runtime.is_null() {
                return Some(unsafe { &*runtime });
            }
        }
        static RUNTIME: OnceLock<Option<ProcessHookRuntime>> = OnceLock::new();
        RUNTIME
            .get_or_init(|| {
                config::global().cloned().map(|config| {
                    let execution = super::control::execution();
                    Self {
                        audit: Some(super::control::audit().map_or_else(
                            || AuditClient::new(config.audit_control(), config.audit_token()),
                            |shared| {
                                AuditClient::with_shared(
                                    config.audit_control(),
                                    config.audit_token(),
                                    shared,
                                )
                            },
                        )),
                        prefer_shared: AtomicBool::new(execution.is_some()),
                        observed_pid: AtomicU32::new(std::process::id()),
                        execution,
                        config,
                    }
                })
            })
            .as_ref()
    }

    fn prepare(&self, executable: &Path) -> Result<(CString, bool), PrepareError> {
        let request = encode_prepare_request(self.config.execution_token(), executable)
            .map_err(|error| PrepareError::new(io_errno(&error), error.to_string()))?;
        let current_pid = std::process::id();
        if self.observed_pid.swap(current_pid, Ordering::AcqRel) != current_pid
            && self.execution.is_some()
        {
            self.prefer_shared.store(true, Ordering::Release);
        }
        let response = if self.prefer_shared.load(Ordering::Acquire) {
            match self.prepare_shared(&request) {
                Some(Ok(response)) => response,
                Some(Err(error)) if error.transport => {
                    self.prefer_shared.store(false, Ordering::Release);
                    self.prepare_fresh(&request)?
                }
                Some(Err(error)) => return Err(error),
                None => {
                    self.prefer_shared.store(false, Ordering::Release);
                    self.prepare_fresh(&request)?
                }
            }
        } else {
            match self.prepare_fresh(&request) {
                Err(error) if error.transport => {
                    let Some(response) = self.prepare_shared(&request) else {
                        return Err(error);
                    };
                    let response = response?;
                    self.prefer_shared.store(true, Ordering::Release);
                    response
                }
                result => result?,
            }
        };
        match response {
            PrepareResponse::Accepted => Err(PrepareError::new(
                libc::EPROTO,
                "execution preparation returned a handshake response",
            )),
            PrepareResponse::Ready(path) => CString::new(path.as_os_str().as_bytes())
                .map(|program| (program, false))
                .map_err(|_| {
                    PrepareError::new(libc::EINVAL, "prepared executable path contains NUL")
                }),
            PrepareResponse::Passthrough(path) => CString::new(path.as_os_str().as_bytes())
                .map(|program| (program, true))
                .map_err(|_| {
                    PrepareError::new(libc::EINVAL, "prepared executable path contains NUL")
                }),
            PrepareResponse::Error { errno, message } => Err(PrepareError::new(errno, message)),
        }
    }

    fn prepare_fresh(&self, request: &[u8]) -> Result<PrepareResponse, PrepareError> {
        let mut stream = TcpStream::connect(self.config.execution_control())?;
        let timeout = Some(Duration::from_secs(30));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        super::control::execution_request(&mut stream, request).map_err(PrepareError::from)
    }

    fn prepare_shared(&self, request: &[u8]) -> Option<Result<PrepareResponse, PrepareError>> {
        let shared = self.execution.as_ref()?;
        Some(
            shared
                .transact(|stream| super::control::execution_request(stream, request))
                .map_err(PrepareError::from)
                .and_then(|response| response.map_err(PrepareError::from)),
        )
    }

    fn prepare_executable(&self, executable: &Path) -> Result<PreparedExecutable, PrepareError> {
        let (program, passthrough) = self.prepare(executable)?;
        if passthrough {
            return Ok(PreparedExecutable {
                program,
                arguments: Vec::new(),
                passthrough: true,
            });
        }
        let script = Path::new(OsStr::from_bytes(program.to_bytes()));
        let Some(shebang) = resolve_shebang(script)
            .map_err(|error| PrepareError::from_anyhow(error, libc::ENOEXEC))?
        else {
            return Ok(PreparedExecutable {
                program,
                arguments: Vec::new(),
                passthrough: false,
            });
        };
        let (interpreter, passthrough) = self.prepare(&shebang.interpreter)?;
        let mut arguments = Vec::with_capacity(2);
        if let Some(argument) = shebang.argument {
            arguments.push(
                CString::new(argument.as_bytes()).map_err(|_| {
                    PrepareError::new(libc::EINVAL, "shebang argument contains NUL")
                })?,
            );
        }
        arguments.push(
            CString::new(program.to_bytes())
                .map_err(|_| PrepareError::new(libc::EINVAL, "script path contains NUL"))?,
        );
        Ok(PreparedExecutable {
            program: interpreter,
            arguments,
            passthrough,
        })
    }

    fn publish(&self, event: AuditEventRequest) -> Result<(), PrepareError> {
        let Some(audit) = &self.audit else {
            return Ok(());
        };
        audit
            .publish(event)
            .map_err(|error| PrepareError::new(error.errno(), error.to_string()))
    }
}

#[cfg(test)]
fn with_test_runtime<T>(runtime: &ProcessHookRuntime, operation: impl FnOnce() -> T) -> T {
    struct Reset(*const ProcessHookRuntime);

    impl Drop for Reset {
        fn drop(&mut self) {
            TEST_PROCESS_RUNTIME.with(|current| current.set(self.0));
        }
    }

    let previous = TEST_PROCESS_RUNTIME.with(|current| current.replace(runtime));
    let _reset = Reset(previous);
    operation()
}

unsafe fn requested_executable(
    path: *const libc::c_char,
    search_path: bool,
) -> Result<PathBuf, PrepareError> {
    if path.is_null() {
        return Err(PrepareError::new(
            libc::EFAULT,
            "requested executable could not be resolved",
        ));
    }
    let path = OsStr::from_bytes(unsafe { CStr::from_ptr(path) }.to_bytes());
    if !search_path || path.as_bytes().contains(&b'/') {
        let path = Path::new(path);
        return Ok(if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(PrepareError::from)?
                .join(path)
        });
    }
    let search = std::env::var_os("PATH").unwrap_or_else(|| DEFAULT_EXECUTABLE_PATH.into());
    let current = std::env::current_dir()
        .or_else(|error| std::env::var_os("PWD").map(PathBuf::from).ok_or(error))
        .map_err(PrepareError::from)?;
    search_path_executable(path, &search, &current)
}

fn search_path_executable(
    path: &OsStr,
    search: &OsStr,
    current: &Path,
) -> Result<PathBuf, PrepareError> {
    let mut denied = false;
    for directory in std::env::split_paths(search) {
        let directory = if directory.as_os_str().is_empty() {
            current.to_path_buf()
        } else if directory.is_absolute() {
            directory
        } else {
            current.join(directory)
        };
        let candidate = directory.join(path);
        let metadata = match candidate.metadata() {
            Ok(metadata) if metadata.is_file() => metadata,
            Ok(_) => {
                denied = true;
                continue;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                denied = true;
                continue;
            }
            Err(_) => continue,
        };
        if metadata.permissions().mode() & 0o111 == 0 {
            denied = true;
            continue;
        }
        let candidate_c = match CString::new(candidate.as_os_str().as_bytes()) {
            Ok(candidate) => candidate,
            Err(_) => continue,
        };
        if unsafe { libc::access(candidate_c.as_ptr(), libc::X_OK) } == 0 {
            return Ok(candidate);
        }
        if unsafe { *libc::__error() } == libc::EACCES {
            denied = true;
        }
    }
    Err(PrepareError::new(
        if denied { libc::EACCES } else { libc::ENOENT },
        "requested executable could not be resolved through PATH",
    ))
}

unsafe fn prepared_executable(
    path: *const libc::c_char,
    search_path: bool,
    arguments: *const *const libc::c_char,
    operation: ProcessOperation,
) -> Result<(PreparedExecutable, TraceContext, PendingProcessEvent), PrepareError> {
    let runtime = ProcessHookRuntime::global()
        .ok_or_else(|| PrepareError::new(libc::EACCES, "sandbox process runtime is unavailable"))?;
    let executable = unsafe { requested_executable(path, search_path) }?;
    let trace = runtime.config.trace().child();
    let pending = unsafe { pending_process_event(&executable, arguments, operation, &trace) }?;
    let prepared = match runtime.prepare_executable(&executable) {
        Ok(prepared) => prepared,
        Err(error) => {
            runtime.publish(process_event_request(&pending)?)?;
            return Err(error);
        }
    };
    Ok((prepared, trace, pending))
}

unsafe fn pending_process_event(
    executable: &Path,
    arguments: *const *const libc::c_char,
    operation: ProcessOperation,
    trace: &TraceContext,
) -> Result<PendingProcessEvent, PrepareError> {
    let mut values = Vec::new();
    let mut recorded_bytes = 0_usize;
    if !arguments.is_null() {
        let mut current = arguments;
        while values.len() < MAX_RECORDED_ARGUMENTS && !(unsafe { *current }).is_null() {
            let value = unsafe { CStr::from_ptr(*current) }.to_string_lossy();
            if recorded_bytes.saturating_add(value.len()) > MAX_RECORDED_ARGUMENT_BYTES {
                values.push(TRUNCATED_ARGUMENTS.to_string());
                break;
            }
            recorded_bytes += value.len();
            values.push(value.into_owned());
            current = unsafe { current.add(1) };
        }
        if values.len() == MAX_RECORDED_ARGUMENTS && !(unsafe { *current }).is_null() {
            values.push(TRUNCATED_ARGUMENTS.to_string());
        }
    }
    let current_dir = resolve_current_directory(
        super::filesystem::tracked_current_directory(),
        std::env::current_dir,
        std::env::var_os("PWD"),
    );
    let current_dir = current_dir.map_err(|error| {
        PrepareError::new(
            io_errno(&error),
            format!("failed to resolve current directory: {error}"),
        )
    })?;
    Ok(PendingProcessEvent {
        version: PENDING_PROCESS_EVENT_VERSION,
        trace_id: trace.encode(),
        command: CommandContext {
            executable: executable.to_string_lossy().into_owned(),
            arguments: values,
            current_dir: current_dir.to_string_lossy().into_owned(),
            operation,
        },
    })
}

fn process_event_request(pending: &PendingProcessEvent) -> Result<AuditEventRequest, PrepareError> {
    let process_executable = super::try_current_process_executable().map_err(|error| {
        PrepareError::new(
            io_errno(&error),
            format!("failed to resolve current executable: {error}"),
        )
    })?;
    Ok(AuditEventRequest::Process {
        trace_id: pending.trace_id.clone(),
        process: ProcessContext {
            pid: std::process::id(),
            ppid: unsafe { libc::getppid() as u32 },
            executable: process_executable,
        },
        command: pending.command.clone(),
    })
}

fn publish_process_attempt(
    runtime: &ProcessHookRuntime,
    pending: &PendingProcessEvent,
) -> Result<(), PrepareError> {
    runtime.publish(process_event_request(pending)?)
}

fn report_process_attempt_error(
    runtime: &ProcessHookRuntime,
    pending: &PendingProcessEvent,
    errno: libc::c_int,
) -> libc::c_int {
    publish_process_attempt(runtime, pending).map_or_else(|error| error.errno, |()| errno)
}

unsafe fn report_exec_failure(
    runtime: &ProcessHookRuntime,
    pending: &PendingProcessEvent,
    errno: libc::c_int,
) -> libc::c_int {
    let errno = report_process_attempt_error(runtime, pending, errno);
    unsafe { set_errno(errno) };
    -1
}

#[cfg(any(agora_sandbox_hook_build, test, coverage))]
pub(super) fn publish_pending_event() -> Result<(), String> {
    let Some(value) = std::env::var_os(PENDING_PROCESS_EVENT_ENVIRONMENT) else {
        return Ok(());
    };
    unsafe { config::clear_startup_variable(PENDING_PROCESS_EVENT_ENVIRONMENT) };
    let value = value
        .into_string()
        .map_err(|_| "pending process event is not valid UTF-8".to_string())?;
    let pending = PendingProcessEvent::decode(&value).map_err(|error| error.to_string())?;
    let runtime = ProcessHookRuntime::global()
        .ok_or_else(|| "sandbox process runtime is unavailable".to_string())?;
    publish_process_attempt(runtime, &pending).map_err(|error| error.to_string())
}

fn resolve_current_directory(
    tracked: Option<PathBuf>,
    native: impl FnOnce() -> io::Result<PathBuf>,
    pwd: Option<OsString>,
) -> io::Result<PathBuf> {
    tracked
        .map(Ok)
        .unwrap_or_else(native)
        .or_else(|error| pwd.map(PathBuf::from).ok_or(error))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agora_sandbox_posix_spawn(
    pid: *mut libc::pid_t,
    path: *const libc::c_char,
    file_actions: *const libc::posix_spawn_file_actions_t,
    attributes: *const libc::posix_spawnattr_t,
    arguments: *const *mut libc::c_char,
    environment: *const *mut libc::c_char,
) -> libc::c_int {
    unsafe {
        spawn(
            pid,
            path,
            file_actions,
            attributes,
            arguments,
            environment,
            false,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agora_sandbox_posix_spawnp(
    pid: *mut libc::pid_t,
    file: *const libc::c_char,
    file_actions: *const libc::posix_spawn_file_actions_t,
    attributes: *const libc::posix_spawnattr_t,
    arguments: *const *mut libc::c_char,
    environment: *const *mut libc::c_char,
) -> libc::c_int {
    unsafe {
        spawn(
            pid,
            file,
            file_actions,
            attributes,
            arguments,
            environment,
            true,
        )
    }
}

struct PassthroughCloexecGuard {
    restored: Vec<(libc::c_int, libc::c_int)>,
}

impl PassthroughCloexecGuard {
    fn apply(descriptors: impl IntoIterator<Item = libc::c_int>) -> Result<Self, PrepareError> {
        let mut guard = Self {
            restored: Vec::new(),
        };
        let mut seen = std::collections::HashSet::new();
        for fd in descriptors {
            if fd < 0 || !seen.insert(fd) {
                continue;
            }
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags < 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EBADF) {
                    continue;
                }
                return Err(PrepareError::from(error));
            }
            if flags & libc::FD_CLOEXEC == 0 {
                if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
                    return Err(PrepareError::from(io::Error::last_os_error()));
                }
                guard.restored.push((fd, flags));
            }
        }
        Ok(guard)
    }
}

impl Drop for PassthroughCloexecGuard {
    fn drop(&mut self) {
        for (fd, flags) in self.restored.drain(..) {
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, flags);
            }
        }
    }
}

unsafe fn spawn(
    pid: *mut libc::pid_t,
    path: *const libc::c_char,
    file_actions: *const libc::posix_spawn_file_actions_t,
    attributes: *const libc::posix_spawnattr_t,
    arguments: *const *mut libc::c_char,
    environment: *const *mut libc::c_char,
    search_path: bool,
) -> libc::c_int {
    let Some(original) = original_posix_spawn() else {
        return libc::ENOSYS;
    };
    let Some(guard) = ProcessHookGuard::enter() else {
        return libc::EACCES;
    };
    let remote_current_directory = match super::filesystem::prepare_child_current_directory() {
        Ok(directory) => directory,
        Err(error) => return PrepareError::from_anyhow(error, libc::EIO).errno,
    };
    let (prepared, trace, pending) = match unsafe {
        prepared_executable(
            path,
            search_path,
            arguments.cast::<*const libc::c_char>(),
            if search_path {
                ProcessOperation::PosixSpawnp
            } else {
                ProcessOperation::PosixSpawn
            },
        )
    } {
        Ok(prepared) => prepared,
        Err(error) => return error.errno,
    };
    let Some(runtime) = ProcessHookRuntime::global() else {
        return libc::EACCES;
    };
    if prepared.passthrough {
        let file_actions =
            match unsafe { SpawnFileActions::prepare_passthrough(file_actions, attributes) } {
                Ok(file_actions) => file_actions,
                Err(error) => return report_process_attempt_error(runtime, &pending, error),
            };
        let Some(environment) = (unsafe {
            ChildEnvironment::passthrough(
                environment.cast::<*const libc::c_char>(),
                &runtime.config,
            )
        }) else {
            return report_process_attempt_error(runtime, &pending, libc::EACCES);
        };
        let Some(arguments) =
            (unsafe { ChildArguments::new(arguments.cast::<*const libc::c_char>(), &prepared) })
        else {
            return report_process_attempt_error(runtime, &pending, libc::EACCES);
        };
        if file_actions.replaces_process
            && let Err(error) = super::filesystem::flush_before_exec()
        {
            return report_process_attempt_error(
                runtime,
                &pending,
                PrepareError::from_anyhow(error, libc::EIO).errno,
            );
        }
        if let Err(error) = publish_process_attempt(runtime, &pending) {
            return error.errno;
        }
        drop(guard);
        return unsafe {
            original(
                pid,
                prepared.program.as_ptr(),
                file_actions.as_ptr(),
                attributes,
                arguments.as_posix_ptr(),
                environment.as_posix_ptr(),
            )
        };
    }
    let pending_environment = match pending.environment_entry() {
        Ok(environment) => environment,
        Err(error) => return report_process_attempt_error(runtime, &pending, error.errno),
    };
    let mut file_actions = match unsafe { SpawnFileActions::prepare(file_actions, attributes) } {
        Ok(file_actions) => file_actions,
        Err(error) => return report_process_attempt_error(runtime, &pending, error),
    };
    let Some(environment) = (unsafe {
        ChildEnvironment::with_inheritance(
            environment.cast::<*const libc::c_char>(),
            &runtime.config,
            &trace,
            pending_environment.as_c_str(),
            remote_current_directory.as_deref(),
            file_actions.local.environment.as_ref(),
        )
    }) else {
        return report_process_attempt_error(runtime, &pending, libc::EACCES);
    };
    let Some(arguments) =
        (unsafe { ChildArguments::new(arguments.cast::<*const libc::c_char>(), &prepared) })
    else {
        return report_process_attempt_error(runtime, &pending, libc::EACCES);
    };
    if file_actions.replaces_process
        && let Err(error) = super::filesystem::flush_before_exec()
    {
        return report_process_attempt_error(
            runtime,
            &pending,
            PrepareError::from_anyhow(error, libc::EIO).errno,
        );
    }
    drop(guard);
    let result = unsafe {
        original(
            pid,
            prepared.program.as_ptr(),
            file_actions.as_ptr(),
            attributes,
            arguments.as_posix_ptr(),
            environment.as_posix_ptr(),
        )
    };
    if result == 0 {
        if let Some(retained) = file_actions.local.retained.take() {
            retained.commit();
        }
        return 0;
    }
    let rollback = file_actions
        .local
        .retained
        .take()
        .map_or(Ok(()), super::filesystem::SpawnLocalRetain::rollback)
        .map_err(|error| PrepareError::from_anyhow(error, libc::EIO));
    let publication = publish_process_attempt(runtime, &pending);
    match (rollback, publication) {
        (Err(error), _) | (Ok(()), Err(error)) => error.errno,
        (Ok(()), Ok(())) => result,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agora_sandbox_execve(
    path: *const libc::c_char,
    arguments: *const *const libc::c_char,
    environment: *const *const libc::c_char,
) -> libc::c_int {
    unsafe {
        execute(
            path,
            false,
            arguments,
            environment,
            ProcessOperation::Execve,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agora_sandbox_execv(
    path: *const libc::c_char,
    arguments: *const *const libc::c_char,
) -> libc::c_int {
    unsafe {
        execute(
            path,
            false,
            arguments,
            current_environment(),
            ProcessOperation::Execv,
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn agora_sandbox_execvp(
    file: *const libc::c_char,
    arguments: *const *const libc::c_char,
) -> libc::c_int {
    unsafe {
        execute(
            file,
            true,
            arguments,
            current_environment(),
            ProcessOperation::Execvp,
        )
    }
}

unsafe fn execute(
    path: *const libc::c_char,
    search_path: bool,
    arguments: *const *const libc::c_char,
    environment: *const *const libc::c_char,
    operation: ProcessOperation,
) -> libc::c_int {
    let Some(original) = original_execve() else {
        unsafe { set_errno(libc::ENOSYS) };
        return -1;
    };
    let Some(guard) = ProcessHookGuard::enter() else {
        unsafe { set_errno(libc::EACCES) };
        return -1;
    };
    let remote_current_directory = match super::filesystem::prepare_child_current_directory() {
        Ok(directory) => directory,
        Err(error) => {
            let error = PrepareError::from_anyhow(error, libc::EIO);
            unsafe { set_errno(error.errno) };
            return -1;
        }
    };
    let (prepared, trace, pending) =
        match unsafe { prepared_executable(path, search_path, arguments, operation) } {
            Ok(prepared) => prepared,
            Err(error) => {
                unsafe { set_errno(error.errno) };
                return -1;
            }
        };
    let Some(runtime) = ProcessHookRuntime::global() else {
        unsafe { set_errno(libc::EACCES) };
        return -1;
    };
    if prepared.passthrough {
        let extra_cloexec = match super::filesystem::prepare_passthrough_exec() {
            Ok(descriptors) => descriptors,
            Err(error) => {
                let error = PrepareError::from_anyhow(error, libc::EIO);
                return unsafe { report_exec_failure(runtime, &pending, error.errno) };
            }
        };
        let Some(environment) =
            (unsafe { ChildEnvironment::passthrough(environment, &runtime.config) })
        else {
            return unsafe { report_exec_failure(runtime, &pending, libc::EACCES) };
        };
        let Some(child_arguments) = (unsafe { ChildArguments::new(arguments, &prepared) }) else {
            return unsafe { report_exec_failure(runtime, &pending, libc::EACCES) };
        };
        if let Err(error) = super::filesystem::flush_before_exec() {
            let error = PrepareError::from_anyhow(error, libc::EIO);
            return unsafe { report_exec_failure(runtime, &pending, error.errno) };
        }
        let cloexec_guard = match PassthroughCloexecGuard::apply(
            super::control::inheritable_descriptors()
                .into_iter()
                .chain(extra_cloexec),
        ) {
            Ok(cloexec_guard) => cloexec_guard,
            Err(error) => return unsafe { report_exec_failure(runtime, &pending, error.errno) },
        };
        if let Err(error) = publish_process_attempt(runtime, &pending) {
            drop(cloexec_guard);
            unsafe { set_errno(error.errno) };
            return -1;
        }
        drop(guard);
        let result = unsafe {
            original(
                prepared.program.as_ptr(),
                child_arguments.as_exec_ptr(),
                environment.as_exec_ptr(),
            )
        };
        if result == -1 {
            let native_errno = unsafe { *libc::__error() };
            drop(cloexec_guard);
            unsafe { set_errno(native_errno) };
            return -1;
        }
        return result;
    }
    let pending_environment = match pending.environment_entry() {
        Ok(environment) => environment,
        Err(error) => {
            return unsafe { report_exec_failure(runtime, &pending, error.errno) };
        }
    };
    let Some(environment) = (unsafe {
        ChildEnvironment::new(
            environment,
            &runtime.config,
            &trace,
            pending_environment.as_c_str(),
            remote_current_directory.as_deref(),
        )
    }) else {
        return unsafe { report_exec_failure(runtime, &pending, libc::EACCES) };
    };
    let Some(child_arguments) = (unsafe { ChildArguments::new(arguments, &prepared) }) else {
        return unsafe { report_exec_failure(runtime, &pending, libc::EACCES) };
    };
    if let Err(error) = super::filesystem::flush_before_exec() {
        let error = PrepareError::from_anyhow(error, libc::EIO);
        return unsafe { report_exec_failure(runtime, &pending, error.errno) };
    }
    drop(guard);
    let result = unsafe {
        original(
            prepared.program.as_ptr(),
            child_arguments.as_exec_ptr(),
            environment.as_exec_ptr(),
        )
    };
    if result != -1 {
        return result;
    }
    let native_errno = unsafe { *libc::__error() };
    if !search_path || native_errno != libc::ENOEXEC {
        return unsafe { report_exec_failure(runtime, &pending, native_errno) };
    }
    let Some(fallback_guard) = ProcessHookGuard::enter() else {
        return unsafe { report_exec_failure(runtime, &pending, libc::EACCES) };
    };
    let shell = match runtime.prepare_executable(Path::new("/bin/sh")) {
        Ok(shell) => shell,
        Err(error) => return unsafe { report_exec_failure(runtime, &pending, error.errno) },
    };
    let Some(arguments) =
        (unsafe { ChildArguments::shell_fallback(arguments, prepared.program.as_c_str()) })
    else {
        return unsafe { report_exec_failure(runtime, &pending, libc::EACCES) };
    };
    drop(fallback_guard);
    let result = unsafe {
        original(
            shell.program.as_ptr(),
            arguments.as_exec_ptr(),
            environment.as_exec_ptr(),
        )
    };
    if result == -1 {
        return unsafe { report_exec_failure(runtime, &pending, *libc::__error()) };
    }
    result
}

unsafe fn current_environment() -> *const *const libc::c_char {
    let environment = unsafe { libc::_NSGetEnviron() };
    if environment.is_null() {
        std::ptr::null()
    } else {
        unsafe { *environment }.cast()
    }
}

fn original_posix_spawn() -> Option<PosixSpawnFn> {
    function_from_interpose(&INTERPOSE_POSIX_SPAWN)
}

fn original_execve() -> Option<ExecveFn> {
    function_from_interpose(&INTERPOSE_EXECVE)
}

dyld_interpose!(
    INTERPOSE_POSIX_SPAWN,
    agora_sandbox_posix_spawn,
    libc::posix_spawn
);
dyld_interpose!(
    INTERPOSE_POSIX_SPAWNP,
    agora_sandbox_posix_spawnp,
    libc::posix_spawnp
);
dyld_interpose!(INTERPOSE_EXECVE, agora_sandbox_execve, libc::execve);
dyld_interpose!(INTERPOSE_EXECV, agora_sandbox_execv, libc::execv);
dyld_interpose!(INTERPOSE_EXECVP, agora_sandbox_execvp, libc::execvp);

#[cfg(test)]
mod tests;
