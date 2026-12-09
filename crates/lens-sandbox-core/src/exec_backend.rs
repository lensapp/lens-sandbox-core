//! Where an exec runs. `ExecManager` keeps the protocol state of each exec
//! (scrollback, reattach, exit retention, output credit); an `ExecBackend`
//! starts the command and carries its bytes. `LocalExecBackend` runs it as
//! a child process of this one; a sandbox that runs its workload elsewhere,
//! for example in a VM, gives the manager its own backend.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Child;
use tokio::sync::mpsc;

use crate::child_spawner::{self, ChildSpec, Launcher};
use crate::exec_protocol::TerminalSize;
use crate::lifecycle::PidGuard;
use crate::privilege::{Confinement, SandboxCredentials};
use crate::pty::OwnedRawFd;

/// Read buffer per chunk of stdout/stderr. Picks 4 KiB to amortize syscall
/// cost without inflating WS messages — base64 grows by 4/3, so a 4 KiB
/// read becomes a ~5.5 KiB JSON frame.
pub(crate) const READ_CHUNK: usize = 4096;

pub struct ExecRequest {
    pub argv: Vec<String>,
    pub env: HashMap<String, String>,
    pub cwd: Option<String>,
    /// `Some` runs the command on a terminal of this size, which merges
    /// stderr into stdout; `None` keeps the two apart.
    pub tty: Option<TerminalSize>,
}

pub enum ExecInput {
    Stdin(Vec<u8>),
    /// Queued behind the stdin before it, so the command reads all of it first.
    StdinEof,
    Resize {
        cols: u16,
        rows: u16,
    },
    /// Sent to the command and everything it started.
    Signal(i32),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ExecExit {
    pub code: Option<i32>,
    pub signal: Option<i32>,
}

pub type ExitFuture = Pin<Box<dyn Future<Output = Result<ExecExit, String>> + Send>>;

/// A command that runs. `exit` resolves after its output ends and the
/// command is done.
pub struct StartedExec {
    /// Shown to the client only; 0 when the backend has none to give.
    pub pid: u32,
    pub input: mpsc::UnboundedSender<ExecInput>,
    /// Pulled no faster than the client takes it, which slows the command.
    pub output: mpsc::Receiver<(OutputStream, Vec<u8>)>,
    pub exit: ExitFuture,
}

pub trait ExecBackend: Send + Sync {
    /// An `Err` is a command that never started.
    fn start(&self, request: ExecRequest) -> Result<StartedExec, String>;
}

/// Runs each exec as a child process, in a process group of its own.
pub struct LocalExecBackend {
    creds: Option<SandboxCredentials>,
    confinement: Confinement,
    /// Shields exec child PIDs from the PID-1 orphan reaper until this
    /// backend's own `Child::wait()` has them. Without it the reaper would
    /// `waitpid` them first and the wait would see `ECHILD`, which loses
    /// the exit code. An unwired guard is a no-op, for hosts with no reaper.
    pid_guard: PidGuard,
    launcher: Arc<dyn Launcher>,
}

impl LocalExecBackend {
    pub fn new(
        creds: Option<SandboxCredentials>,
        confinement: Confinement,
        pid_guard: PidGuard,
        launcher: Arc<dyn Launcher>,
    ) -> Self {
        Self {
            creds,
            confinement,
            pid_guard,
            launcher,
        }
    }

    fn spec(&self, request: ExecRequest) -> ChildSpec {
        ChildSpec {
            argv: request.argv,
            cwd: request.cwd,
            env: request.env,
            creds: self.creds.clone(),
            confinement: self.confinement,
        }
    }

    fn start_piped(&self, spec: ChildSpec) -> Result<StartedExec, String> {
        let mut cmd = child_spawner::build_command(&spec);
        cmd.stdin(std::process::Stdio::piped());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        let mut child = self
            .launcher
            .spawn(cmd)
            .map_err(|e| format!("spawn failed: {e}"))?;
        let stdout = child.stdout.take().ok_or("stdout was not piped")?;
        let stderr = child.stderr.take().ok_or("stderr was not piped")?;
        let stdin = child.stdin.take().ok_or("stdin was not piped")?;
        let pid = child.id().unwrap_or(0);
        // The reaper runs on another worker, so nothing here fences it; it
        // is the latency of SIGCHLD → reaper wakeup → /proc scan → waitpid
        // that makes protecting the pid right after the spawn safe. `id()`
        // is `None` only after a reap, so 0 never gets in the set.
        if pid != 0 {
            self.pid_guard.protect(pid);
        }
        Ok(self.started(
            child,
            pid,
            vec![
                (OutputStream::Stdout, Box::new(stdout)),
                (OutputStream::Stderr, Box::new(stderr)),
            ],
            stdin,
            None,
        ))
    }

    fn start_tty(&self, spec: ChildSpec, size: TerminalSize) -> Result<StartedExec, String> {
        let pty = child_spawner::spawn_pty_with(&spec, (size.cols, size.rows), &*self.launcher)
            .map_err(|e| format!("pty spawn failed: {e}"))?;
        self.pid_guard.protect(pty.pid);
        // The terminal merges stderr into stdout, so a tty exec never
        // gives stderr.
        Ok(self.started(
            pty.child,
            pty.pid,
            vec![(OutputStream::Stdout, Box::new(pty.reader))],
            pty.writer,
            Some(pty.master_fd),
        ))
    }

    fn started<W>(
        &self,
        mut child: Child,
        pid: u32,
        outputs: Vec<(OutputStream, Box<dyn AsyncRead + Unpin + Send>)>,
        stdin: W,
        tty: Option<OwnedRawFd>,
    ) -> StartedExec
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        // One chunk in flight, so a client out of credit stops the readers
        // and the command blocks in `write`.
        let (output_tx, output) = mpsc::channel(1);
        let readers: Vec<_> = outputs
            .into_iter()
            .map(|(stream, reader)| spawn_reader(reader, stream, output_tx.clone()))
            .collect();
        drop(output_tx);
        let reaped = Arc::new(AtomicBool::new(false));
        let input = spawn_input(pid, stdin, tty, reaped.clone());
        let pid_guard = self.pid_guard.clone();
        // Reaped at once, as the reaper would otherwise wait for the guard.
        let waited = tokio::spawn(async move {
            let status = child.wait().await;
            if pid != 0 {
                pid_guard.release(pid);
            }
            status
        });
        let exit = Box::pin(async move {
            let status = waited.await.map_err(|e| format!("wait failed: {e}"))?;
            // Until the output closes, descendants in the process group
            // keep its pgid alive, and a signal must still reach them.
            for reader in readers {
                let _ = reader.await;
            }
            reaped.store(true, Ordering::SeqCst);
            status
                .map(|st| ExecExit {
                    code: st.code(),
                    signal: signal_from_status(&st),
                })
                .map_err(|e| format!("wait failed: {e}"))
        });
        StartedExec {
            pid,
            input,
            output,
            exit,
        }
    }
}

impl ExecBackend for LocalExecBackend {
    fn start(&self, request: ExecRequest) -> Result<StartedExec, String> {
        let tty = request.tty;
        let spec = self.spec(request);
        match tty {
            Some(size) => self.start_tty(spec, size),
            None => self.start_piped(spec),
        }
    }
}

fn spawn_reader<R>(
    mut reader: R,
    stream: OutputStream,
    output: mpsc::Sender<(OutputStream, Vec<u8>)>,
) -> tokio::task::JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut buf = vec![0u8; READ_CHUNK];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if output.send((stream, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
    })
}

enum StdinFrame {
    Bytes(Vec<u8>),
    Eof,
}

/// A signal or a resize does not wait behind stdin that the command has
/// not read, so stdin has a writer task of its own.
fn spawn_input<W>(
    pid: u32,
    stdin: W,
    tty: Option<OwnedRawFd>,
    reaped: Arc<AtomicBool>,
) -> mpsc::UnboundedSender<ExecInput>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (input, mut rx) = mpsc::unbounded_channel();
    let (stdin_tx, stdin_rx) = mpsc::unbounded_channel();
    spawn_stdin_writer(stdin, stdin_rx);
    tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            match frame {
                ExecInput::Stdin(bytes) => {
                    let _ = stdin_tx.send(StdinFrame::Bytes(bytes));
                }
                ExecInput::StdinEof => {
                    let _ = stdin_tx.send(StdinFrame::Eof);
                }
                ExecInput::Resize { cols, rows } => {
                    if let Some(fd) = &tty
                        && let Err(e) = crate::pty::resize(fd.raw(), cols, rows)
                    {
                        tracing::debug!(?e, "pty resize failed");
                    }
                }
                // killpg, not kill: the exec leads its own process group, so
                // descendants like `sleep` under `sh -c "sleep 60"` get it
                // too. Once the group is reaped its pid can be another
                // process's. ESRCH is harmless: the group is gone.
                ExecInput::Signal(signal) => {
                    if pid > 0 && !reaped.load(Ordering::SeqCst) {
                        unsafe { libc::killpg(pid as i32, signal) };
                    }
                }
            }
        }
    });
    input
}

fn spawn_stdin_writer<W>(mut sink: W, mut frames: mpsc::UnboundedReceiver<StdinFrame>)
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        while let Some(frame) = frames.recv().await {
            match frame {
                StdinFrame::Bytes(bytes) => {
                    if sink.write_all(&bytes).await.is_err() {
                        return;
                    }
                    let _ = sink.flush().await;
                }
                StdinFrame::Eof => return,
            }
        }
    });
}

#[cfg(unix)]
fn signal_from_status(st: &std::process::ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    st.signal()
}

#[cfg(not(unix))]
fn signal_from_status(_: &std::process::ExitStatus) -> Option<i32> {
    None
}
