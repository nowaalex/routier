use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use process_wrap::std::CommandWrap;

#[cfg(windows)]
use process_wrap::std::JobObject;
#[cfg(unix)]
use process_wrap::std::ProcessGroup;

const MAX_CAPTURED_BYTES: usize = 64 * 1024;

/// Output captured from a supervised subprocess.
#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Execute an executable directly (never via shell) in a neutral working
/// directory with `RUSTUP_AUTO_INSTALL=0`, bounded output, and full
/// process-tree termination on timeout (`ProcessGroup` on Unix, `JobObject` on Windows).
pub fn run_supervised(
    program: &Path,
    args: &[&str],
    timeout: Duration,
    capture_stderr: bool,
) -> Option<ExecOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(std::env::temp_dir())
        .env("RUSTUP_AUTO_INSTALL", "0")
        .env("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0")
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(if capture_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    let mut wrap = CommandWrap::from(cmd);
    #[cfg(unix)]
    wrap.wrap(ProcessGroup::leader());
    #[cfg(windows)]
    wrap.wrap(JobObject);

    let mut child = wrap.spawn().ok()?;
    let stdout_pipe = child.stdout().take();
    let stderr_pipe = child.stderr().take();

    // Drain pipes in tiny helper threads so children never block on full OS pipe buffers.
    let out_handle = std::thread::spawn(move || read_bounded(stdout_pipe, MAX_CAPTURED_BYTES));
    let err_handle = std::thread::spawn(move || read_bounded(stderr_pipe, MAX_CAPTURED_BYTES));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                break None;
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let st = status?;

    Some(ExecOutput {
        success: st.success(),
        stdout,
        stderr,
    })
}

fn read_bounded<R: Read>(reader: Option<R>, limit: usize) -> String {
    let Some(r) = reader else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = r.take(limit as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}
