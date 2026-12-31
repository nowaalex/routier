use std::io::{self, Read, Write};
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
/// directory with toolchain auto-installs disabled.
pub fn run_supervised(program: &Path, args: &[&str], timeout: Duration) -> Option<ExecOutput> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(std::env::temp_dir())
        .env("RUSTUP_AUTO_INSTALL", "0")
        .env("COREPACK_ENABLE_DOWNLOAD_PROMPT", "0")
        .env("NO_COLOR", "1");
    supervise(cmd, None, timeout, MAX_CAPTURED_BYTES).ok()
}

/// Run `cmd` with bounded captured output and full process-tree termination on
/// timeout (`ProcessGroup` on Unix, `JobObject` on Windows).
pub fn supervise(
    mut cmd: Command,
    input: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> io::Result<ExecOutput> {
    let input = input.filter(|b| !b.is_empty());
    let stdin = input.map_or_else(Stdio::null, |_| Stdio::piped());
    cmd.stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut wrap = CommandWrap::from(cmd);
    #[cfg(unix)]
    wrap.wrap(ProcessGroup::leader());
    #[cfg(windows)]
    wrap.wrap(JobObject);
    let mut child = wrap.spawn()?;

    // Service every pipe in its own thread so the child never blocks on a full OS pipe buffer.
    std::thread::scope(|s| {
        let writer = input.zip(child.stdin().take()).map(|(bytes, mut pipe)| {
            s.spawn(move || {
                pipe.write_all(bytes)?;
                pipe.flush()
            })
        });
        let (out, err) = (child.stdout().take(), child.stderr().take());
        let stdout = s.spawn(move || read_bounded(out, max_bytes));
        let stderr = s.spawn(move || read_bounded(err, max_bytes));

        let deadline = Instant::now() + timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(other
                        .err()
                        .unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
                }
            }
        };
        let status = status?;
        if let Some(handle) = writer {
            let write_res = handle
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("stdin writer thread panicked")));
            if status.success() {
                write_res?;
            }
        }
        Ok(ExecOutput {
            success: status.success(),
            stdout: stdout.join().unwrap_or_default(),
            stderr: stderr.join().unwrap_or_default(),
        })
    })
}

fn read_bounded(reader: Option<impl Read>, limit: usize) -> String {
    let mut buf = Vec::new();
    if let Some(mut r) = reader {
        let _ = (&mut r).take(limit as u64).read_to_end(&mut buf);
        // Keep draining excess bytes until EOF so noisy probes do not die from SIGPIPE.
        let _ = io::copy(&mut r, &mut io::sink());
    }
    String::from_utf8_lossy(&buf).into_owned()
}
