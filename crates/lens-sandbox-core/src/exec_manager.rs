//! Registry of running execs, shared across WS sessions. An
//! `ExecBackend` runs each one (see `exec_backend`).
//!
//! Lifetime is the dispatcher / sandbox process — a WS reconnect doesn't
//! recreate the manager, so execs survive WS disruption. The forwarder
//! task per exec also persists past dest loss (see "Output path"
//! below), and `exec_reattach` rebinds them to a fresh WS dest.
//!
//! Two attach modes: piped (separate stdout/stderr) and tty (one
//! `exec_stdout` stream, resizable).
//!
//! Output path: each exec gets a forwarder task that owns the WS dest
//! and a scrollback ring buffer. The output pump (and run_controller for
//! exec_exit / exec_error) emit `ForwarderEvent`s; the forwarder
//! serializes them and writes to its current dest. On dest loss
//! (WS close) the dest goes to `None` and the forwarder keeps
//! consuming chunks into scrollback — the exec persists past a
//! disconnect. `exec_reattach` sends a `SwapDest` event with a oneshot
//! reply so the manager can surface "busy — pass force=true" before
//! committing to the swap; on Swapped the forwarder emits
//! `exec_detached` to the old dest and replays the scrollback to the
//! new one. Owner-only steal: reattach refuses unless the calling
//! actor's `user_id` matches the original attacher's.
//!
//! Exit retention: an exited exec stays registered, with its scrollback
//! and its `exec_exit` / `exec_error` frame, until Lens Sandbox sends
//! `exec_ack` or `FINISHED_EXEC_RETENTION` expires. A client that was
//! disconnected when the exec exited reattaches and gets the output and
//! the result. Without this, an exit during a disconnect is lost, and the
//! caller cannot tell a command that finished from one that never will.
//!
//! Output credit: a client that attaches with an `outputWindow` gets at
//! most that many output bytes ahead of its `exec_output_credit`, so a
//! slow client slows the child and not the memory (see `output_credit`).
//! Only stdout and stderr use credit, and only while a client is attached.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::sync::mpsc;
use tokio::sync::oneshot;

use crate::child_spawner::{DirectLauncher, Launcher};
use crate::exec_backend::{
    ExecBackend, ExecInput, ExecRequest, ExitFuture, LocalExecBackend, OutputStream,
};
use crate::exec_protocol::{
    ActorIdentity, DetachReason, IncomingMessage, OutgoingMessage, TerminalSize,
};
use crate::lifecycle::PidGuard;
use crate::output_credit::OutputCredit;
use crate::privilege::{Confinement, SandboxCredentials};

/// Default signal for `exec_cancel { signal: None }`.
const DEFAULT_KILL_SIGNAL: i32 = libc::SIGTERM;

/// The terminal a tty attach gets when it names no size.
const DEFAULT_TERMINAL: TerminalSize = TerminalSize { cols: 80, rows: 24 };

/// Scrollback retained per exec so a reattach can replay the recent
/// output. 64 KiB caps memory per exec while still preserving "the last
/// screen or two" — long sessions can emit MBs of output that we don't
/// try to retain. Old chunks are evicted from the front.
const SCROLLBACK_CAPACITY_BYTES: usize = 64 * 1024;

/// How long an exited exec waits for `exec_ack` before it is dropped. It
/// bounds the memory a client that never acknowledges can make us hold,
/// and it is long enough for a client to come back through the
/// supervisor's WebSocket reconnect backoff. A reattach does not restart
/// it; the replay is queued in full when the reattach is accepted.
const FINISHED_EXEC_RETENTION: Duration = Duration::from_secs(5 * 60);

/// Per-WS-session registry of running execs.
///
/// Cloned freely; the inner state is shared via `Arc<Mutex<...>>`.
#[derive(Clone)]
pub struct ExecManager {
    inner: std::sync::Arc<Inner>,
}

struct Inner {
    sessions: Mutex<HashMap<String, SessionHandle>>,
    backend: Arc<dyn ExecBackend>,
    finished_exec_retention: Duration,
    /// Tells an exec apart from a later one that reuses its id after it
    /// was acknowledged.
    next_generation: AtomicU64,
}

struct SessionHandle {
    /// Unbounded so stdin is neither dropped nor able to stall the control
    /// loop: `handle` runs on the WS read loop shared by every exec, policy
    /// and credential frame, so waiting here for a command that reads stdin
    /// slowly (or never) would stop all of them. Memory is the cost — stdin
    /// the command has not read yet waits in the backend.
    input: mpsc::UnboundedSender<ExecInput>,
    /// A second cancel for the same exec is a no-op.
    cancelled: bool,
    /// Set once the exec exits. A cancel must not signal past it.
    exited: bool,
    tty: bool,
    /// Channel into the forwarder task. `exec_reattach` sends `SwapDest`
    /// through here to redirect output to a new WS dest.
    fwd_tx: mpsc::UnboundedSender<ForwarderEvent>,
    output_credit: Arc<OutputCredit>,
    /// Cached for replay in `exec_attached` on reattach so the new client
    /// can mirror the original attach response.
    pid: u32,
    /// Identity that originally attached this exec. `Some` is reattachable
    /// by the same `user_id`; `None` is unscoped (legacy / no-actor
    /// attach) and explicitly NOT reattachable.
    owner: Option<ActorIdentity>,
    generation: u64,
}

impl ExecManager {
    pub fn new(
        creds: Option<SandboxCredentials>,
        confinement: Confinement,
        pid_guard: PidGuard,
    ) -> Self {
        Self::with_launcher(creds, confinement, pid_guard, Arc::new(DirectLauncher))
    }

    pub fn with_launcher(
        creds: Option<SandboxCredentials>,
        confinement: Confinement,
        pid_guard: PidGuard,
        launcher: Arc<dyn Launcher>,
    ) -> Self {
        Self::with_backend(Arc::new(LocalExecBackend::new(
            creds,
            confinement,
            pid_guard,
            launcher,
        )))
    }

    pub fn with_backend(backend: Arc<dyn ExecBackend>) -> Self {
        Self {
            inner: std::sync::Arc::new(Inner {
                sessions: Mutex::new(HashMap::new()),
                backend,
                finished_exec_retention: FINISHED_EXEC_RETENTION,
                next_generation: AtomicU64::new(0),
            }),
        }
    }

    /// Route one decoded incoming frame. The manager owns the
    /// stdin / cancel / reattach bookkeeping; all responses go back via `ws_tx`.
    pub async fn handle(&self, msg: IncomingMessage, ws_tx: &mpsc::UnboundedSender<String>) {
        match msg {
            IncomingMessage::ExecAttach {
                exec_id,
                argv,
                env,
                cwd,
                tty,
                stdin: _,
                stdout: _,
                stderr: _,
                initial_size,
                actor,
                output_window,
            } => {
                let request = ExecRequest {
                    argv,
                    env,
                    cwd,
                    tty: tty.then(|| initial_size.unwrap_or(DEFAULT_TERMINAL)),
                };
                self.attach(exec_id, request, actor, output_window, ws_tx);
            }
            IncomingMessage::ExecStdin { exec_id, data } => {
                self.forward_stdin(&exec_id, &data, ws_tx);
            }
            IncomingMessage::ExecStdinEof { exec_id } => {
                self.send_input(&exec_id, ExecInput::StdinEof);
            }
            IncomingMessage::ExecCancel { exec_id, signal } => {
                self.cancel(&exec_id, signal.unwrap_or(DEFAULT_KILL_SIGNAL));
            }
            IncomingMessage::ExecResize {
                exec_id,
                cols,
                rows,
            } => {
                self.resize(&exec_id, cols, rows);
            }
            IncomingMessage::ExecReattach {
                exec_id,
                force,
                initial_size,
                actor,
                output_window,
            } => {
                self.reattach(exec_id, actor, force, initial_size, output_window, ws_tx)
                    .await;
            }
            IncomingMessage::ExecAck { exec_id } => {
                self.ack(&exec_id);
            }
            IncomingMessage::ExecOutputCredit { exec_id, bytes } => {
                if let Some(session) = self.inner.sessions.lock().unwrap().get(&exec_id) {
                    session.output_credit.grant(bytes);
                }
            }
            IncomingMessage::ExecRelease { exec_id } => {
                if let Some(session) = self.inner.sessions.lock().unwrap().get(&exec_id) {
                    let _ = session.fwd_tx.send(ForwarderEvent::Release);
                }
            }
        }
    }

    fn attach(
        &self,
        exec_id: String,
        request: ExecRequest,
        actor: Option<ActorIdentity>,
        output_window: Option<u32>,
        ws_tx: &mpsc::UnboundedSender<String>,
    ) {
        if self.inner.sessions.lock().unwrap().contains_key(&exec_id) {
            emit(
                ws_tx,
                OutgoingMessage::ExecError {
                    exec_id,
                    message: "exec_id already in use".into(),
                },
            );
            return;
        }
        let tty = request.tty.is_some();
        let started = match self.inner.backend.start(request) {
            Ok(started) => started,
            Err(message) => {
                emit(ws_tx, OutgoingMessage::ExecError { exec_id, message });
                return;
            }
        };
        let output_credit = Arc::new(OutputCredit::new(output_window));
        let fwd_tx = spawn_forwarder(exec_id.clone(), ws_tx.clone(), output_credit.clone());
        let generation = self.inner.next_generation.fetch_add(1, Ordering::SeqCst);
        // Register the handle BEFORE announcing the attach so a client that
        // sends stdin / cancel the instant it sees `exec_attached` cannot
        // race the registry insert and have its frame silently no-op.
        self.inner.sessions.lock().unwrap().insert(
            exec_id.clone(),
            SessionHandle {
                input: started.input,
                cancelled: false,
                exited: false,
                tty,
                fwd_tx: fwd_tx.clone(),
                output_credit: output_credit.clone(),
                pid: started.pid,
                owner: actor.clone(),
                generation,
            },
        );
        // Emitted before the output pump starts, so it is the first frame
        // the client sees.
        emit(
            ws_tx,
            OutgoingMessage::ExecAttached {
                exec_id: exec_id.clone(),
                pid: started.pid,
                owner: actor,
            },
        );
        let registry = self.inner.clone();
        tokio::spawn(run_controller(
            started.output,
            started.exit,
            output_credit,
            exec_id,
            generation,
            fwd_tx,
            registry,
        ));
    }

    fn resize(&self, exec_id: &str, cols: u16, rows: u16) {
        let sessions = self.inner.sessions.lock().unwrap();
        if let Some(session) = sessions.get(exec_id).filter(|s| s.tty) {
            let _ = session.input.send(ExecInput::Resize { cols, rows });
        }
    }

    fn forward_stdin(&self, exec_id: &str, b64_data: &str, ws_tx: &mpsc::UnboundedSender<String>) {
        match B64.decode(b64_data) {
            Ok(bytes) => self.send_input(exec_id, ExecInput::Stdin(bytes)),
            Err(e) => emit(
                ws_tx,
                OutgoingMessage::ExecError {
                    exec_id: exec_id.to_string(),
                    message: format!("invalid base64 on stdin: {e}"),
                },
            ),
        }
    }

    fn send_input(&self, exec_id: &str, input: ExecInput) {
        if let Some(session) = self.inner.sessions.lock().unwrap().get(exec_id) {
            let _ = session.input.send(input);
        }
    }

    fn cancel(&self, exec_id: &str, signal: i32) {
        let mut sessions = self.inner.sessions.lock().unwrap();
        let Some(session) = sessions.get_mut(exec_id) else {
            return;
        };
        if session.exited || session.cancelled {
            return;
        }
        session.cancelled = true;
        let _ = session.input.send(ExecInput::Signal(signal));
    }

    /// Tell each client attached to a running exec that the supervisor is
    /// stopping, so it records the exec as interrupted and not as exited.
    /// Call it before the supervisor exits: the kernel then kills the execs
    /// with no `exec_exit`, and a signal exit caused by the stop must not
    /// look like the command's result. A client that is disconnected gets
    /// nothing; for it, a supervisor that is gone without an exit is the
    /// same signal. The frames are only queued, so the caller must let the
    /// WebSocket writer send them before it exits.
    pub fn detach_for_shutdown(&self) {
        for session in self.inner.sessions.lock().unwrap().values() {
            let _ = session
                .fwd_tx
                .send(ForwarderEvent::Detach(DetachReason::SupervisorShutdown));
        }
    }

    /// Drop an exited exec whose result Lens Sandbox has stored. Removing
    /// the handle drops the last sender of its forwarder, which then ends.
    fn ack(&self, exec_id: &str) {
        let mut sessions = self.inner.sessions.lock().unwrap();
        if sessions.get(exec_id).is_some_and(|s| s.exited) {
            sessions.remove(exec_id);
        }
    }

    /// Reattach the calling WS connection to an existing exec, enforcing
    /// owner-only takeover.
    ///
    /// Decision table:
    /// - exec not registered → `exec_error "no such exec"`.
    /// - owner is `None` (unscoped attach) → `exec_error "exec has no owner"`.
    /// - `actor.user_id` is missing or doesn't match `owner.user_id` →
    ///   `exec_error "owner mismatch"`. Admins included — admins kill
    ///   execs via `exec_cancel`, they don't silently take them over.
    /// - `force=false` and the forwarder still has a live dest →
    ///   `exec_error "exec already attached"`. The same-user reattacher
    ///   must explicitly request the steal.
    /// - else → forwarder emits `exec_detached` to the prior dest (if any),
    ///   then sends `ws_tx` the `exec_attached` carrying the original owner
    ///   and pid, the scrollback, and — for an exec that already exited —
    ///   its terminal frame. PTY size is applied if the reattach payload
    ///   supplied one.
    async fn reattach(
        &self,
        exec_id: String,
        actor: Option<ActorIdentity>,
        force: bool,
        initial_size: Option<TerminalSize>,
        output_window: Option<u32>,
        ws_tx: &mpsc::UnboundedSender<String>,
    ) {
        let (fwd_tx, owner, pid, is_tty) = {
            let sessions = self.inner.sessions.lock().unwrap();
            match sessions.get(&exec_id) {
                None => {
                    emit(
                        ws_tx,
                        OutgoingMessage::ExecError {
                            exec_id,
                            message: "no such exec".into(),
                        },
                    );
                    return;
                }
                Some(s) => (s.fwd_tx.clone(), s.owner.clone(), s.pid, s.tty),
            }
        };

        if let Err(message) = check_reattach_owner(&owner, actor.as_ref()) {
            emit(
                ws_tx,
                OutgoingMessage::ExecError {
                    exec_id,
                    message: message.into(),
                },
            );
            return;
        }

        let (reply_tx, reply_rx) = oneshot::channel::<SwapOutcome>();
        if fwd_tx
            .send(ForwarderEvent::SwapDest {
                new_dest: ws_tx.clone(),
                attached: OutgoingMessage::ExecAttached {
                    exec_id: exec_id.clone(),
                    pid,
                    owner,
                },
                reason: DetachReason::Stolen,
                force,
                output_window,
                reply: reply_tx,
            })
            .is_err()
        {
            // Only if the forwarder task died: this handler holds a sender.
            emit(
                ws_tx,
                OutgoingMessage::ExecError {
                    exec_id,
                    message: "exec ended before reattach could complete".into(),
                },
            );
            return;
        }

        match reply_rx.await {
            Ok(SwapOutcome::Swapped) => {
                if is_tty && let Some(sz) = initial_size {
                    self.resize(&exec_id, sz.cols, sz.rows);
                }
            }
            Ok(SwapOutcome::DestBusyNeedsForce) => {
                emit(
                    ws_tx,
                    OutgoingMessage::ExecError {
                        exec_id,
                        message: "exec already attached; pass force=true to steal".into(),
                    },
                );
            }
            Err(_) => {
                emit(
                    ws_tx,
                    OutgoingMessage::ExecError {
                        exec_id,
                        message: "exec ended before reattach could complete".into(),
                    },
                );
            }
        }
    }
}

/// Owner-only reattach gate. Returns `Ok(())` when the caller is allowed,
/// otherwise the precise error message to surface as `exec_error.message`.
/// Matching requires both sides to carry a non-empty `user_id` and for them
/// to be equal — email is display-only and never participates in the auth
/// decision.
fn check_reattach_owner(
    owner: &Option<ActorIdentity>,
    actor: Option<&ActorIdentity>,
) -> Result<(), &'static str> {
    match (owner, actor) {
        (None, _) => Err("exec has no owner — cannot reattach"),
        (_, None) => Err("owner mismatch — cannot reattach to another user's exec"),
        (Some(o), Some(a)) => match (&o.user_id, &a.user_id) {
            (Some(ou), Some(au)) if ou == au => Ok(()),
            _ => Err("owner mismatch — cannot reattach to another user's exec"),
        },
    }
}

/// Events the forwarder consumes. Three producers:
/// - the output pump sends `Chunk` for every chunk the backend gives.
/// - `run_controller` sends `Final` once when the child exits.
/// - the `exec_reattach` handler sends `SwapDest` to redirect output to
///   a new WS client and emit `exec_detached` to the old one.
enum ForwarderEvent {
    Chunk {
        stream: OutputStream,
        bytes: Vec<u8>,
    },
    /// Disconnect the current dest (if any) and attach a new one. The
    /// new dest receives `attached`, a base64'd replay of the scrollback
    /// in order, and the terminal frame if the exec already exited;
    /// otherwise it resumes live chunks. The forwarder sends `attached`
    /// itself so no chunk or terminal frame can overtake it. The old dest
    /// receives `exec_detached` best-effort — failure is not surfaced.
    ///
    /// `force=false` declines the swap when there is already a live dest
    /// — the forwarder replies `DestBusyNeedsForce` and leaves state
    /// unchanged so the manager can surface a "use force=true" error to
    /// the would-be reattacher. The reply oneshot makes the decision
    /// observable to the caller without sharing atomic state.
    SwapDest {
        new_dest: mpsc::UnboundedSender<String>,
        attached: OutgoingMessage,
        reason: DetachReason,
        force: bool,
        output_window: Option<u32>,
        reply: oneshot::Sender<SwapOutcome>,
    },
    /// Exec terminated. Carries the exec_exit / exec_error frame the
    /// forwarder emits last. The forwarder keeps it for a reattach until
    /// every sender is dropped (see "Exit retention" in the module docs).
    Final(OutgoingMessage),
    /// Send the current dest `exec_detached` and drop it. Nothing is sent
    /// after the terminal frame, which must stay the last frame.
    Detach(DetachReason),
    /// Drop the current dest with no `exec_detached`: the client asked
    /// for it with `exec_release`.
    Release,
}

/// Result of a `SwapDest` event, returned to the requester via a oneshot
/// reply. The manager translates this into a wire response.
#[derive(Debug, PartialEq, Eq)]
enum SwapOutcome {
    /// Old dest detached (if any), new dest now attached + scrollback
    /// replayed.
    Swapped,
    /// `force=false` and a live dest is still present. Manager should
    /// reject with a "exec already attached; pass force=true" error.
    DestBusyNeedsForce,
}

/// Ring buffer of (stream, bytes) chunks. New chunks append at the back;
/// when total bytes exceed `SCROLLBACK_CAPACITY_BYTES`, oldest chunks
/// are evicted from the front. Raw decoded bytes are stored — base64
/// encoding happens at replay time so memory accounting is straightforward
/// and we don't pay the 4/3 overhead in steady state.
struct Scrollback {
    chunks: std::collections::VecDeque<(OutputStream, Vec<u8>)>,
    bytes: usize,
}

impl Scrollback {
    fn new() -> Self {
        Self {
            chunks: std::collections::VecDeque::new(),
            bytes: 0,
        }
    }

    fn push(&mut self, stream: OutputStream, data: &[u8]) {
        self.bytes += data.len();
        self.chunks.push_back((stream, data.to_vec()));
        while self.bytes > SCROLLBACK_CAPACITY_BYTES {
            match self.chunks.pop_front() {
                Some((_, popped)) => self.bytes -= popped.len(),
                None => break,
            }
        }
    }
}

fn encode_chunk(exec_id: &str, stream: OutputStream, bytes: &[u8]) -> String {
    let data = B64.encode(bytes);
    let msg = match stream {
        OutputStream::Stdout => OutgoingMessage::ExecStdout {
            exec_id: exec_id.to_string(),
            data,
        },
        OutputStream::Stderr => OutgoingMessage::ExecStderr {
            exec_id: exec_id.to_string(),
            data,
        },
    };
    serde_json::to_string(&msg).unwrap()
}

/// Spawn the per-exec forwarder task and return its inbound channel.
///
/// The forwarder is the only writer of stdout/stderr/exit/error frames
/// for an exec. It owns the current WS dest (an `Option` — `None`
/// between disconnect and reattach) and a scrollback ring buffer so a
/// reattaching client gets the recent output replayed.
///
/// Persistence: when the current dest's send fails (WS closed) we set
/// `dest = None` instead of returning. Pipe readers keep producing,
/// scrollback keeps rotating, the child keeps running. After `Final`
/// the forwarder keeps the terminal frame for a reattach, and exits only
/// when every sender is gone: the manager dropped the session on
/// `exec_ack` or when `FINISHED_EXEC_RETENTION` expired.
fn spawn_forwarder(
    exec_id: String,
    initial_dest: mpsc::UnboundedSender<String>,
    output_credit: Arc<OutputCredit>,
) -> mpsc::UnboundedSender<ForwarderEvent> {
    let (tx, mut rx) = mpsc::unbounded_channel::<ForwarderEvent>();
    tokio::spawn(async move {
        let mut dest: Option<mpsc::UnboundedSender<String>> = Some(initial_dest);
        let mut scrollback = Scrollback::new();
        let mut terminal_frame: Option<String> = None;
        loop {
            let ev = tokio::select! {
                ev = rx.recv() => match ev {
                    Some(ev) => ev,
                    None => break,
                },
                () = closed(&dest) => {
                    // A reader that waits for credit sends no chunk that
                    // would find this out by a failed send.
                    dest = None;
                    output_credit.reset(None);
                    continue;
                }
            };
            match ev {
                ForwarderEvent::Chunk { stream, bytes } => {
                    scrollback.push(stream, &bytes);
                    if let Some(d) = &dest {
                        let msg = encode_chunk(&exec_id, stream, &bytes);
                        if d.send(msg).is_err() {
                            // Dest gone (WS closed). Drop the dest and keep
                            // buffering — the exec persists; a future
                            // SwapDest replays everything we held onto.
                            dest = None;
                            output_credit.reset(None);
                        }
                    }
                }
                ForwarderEvent::SwapDest {
                    new_dest,
                    attached,
                    reason,
                    force,
                    output_window,
                    reply,
                } => {
                    // Reject the swap if a live dest is already attached and
                    // the caller didn't pass force=true. The reattacher must
                    // explicitly opt in to displacing whoever is there. A
                    // closed dest is nobody: after the exit no later frame
                    // probes it, so its `Some` alone is stale.
                    if !force && dest.as_ref().is_some_and(|d| !d.is_closed()) {
                        let _ = reply.send(SwapOutcome::DestBusyNeedsForce);
                        continue;
                    }
                    if let Some(old) = dest.take() {
                        let detached = OutgoingMessage::ExecDetached {
                            exec_id: exec_id.clone(),
                            reason,
                        };
                        let _ = old.send(serde_json::to_string(&detached).unwrap());
                    }
                    let replay = std::iter::once(serde_json::to_string(&attached).unwrap())
                        .chain(
                            scrollback
                                .chunks
                                .iter()
                                .map(|(stream, bytes)| encode_chunk(&exec_id, *stream, bytes)),
                        )
                        .chain(terminal_frame.clone());
                    let mut new_dest_live = true;
                    for msg in replay {
                        if new_dest.send(msg).is_err() {
                            new_dest_live = false;
                            break;
                        }
                    }
                    dest = if new_dest_live { Some(new_dest) } else { None };
                    output_credit.reset(output_window.filter(|_| new_dest_live));
                    if new_dest_live {
                        // The client cannot tell the replay from live
                        // output, so it credits both.
                        output_credit.spend(scrollback.bytes);
                    }
                    let _ = reply.send(SwapOutcome::Swapped);
                }
                ForwarderEvent::Final(msg) => {
                    let frame = serde_json::to_string(&msg).unwrap();
                    if let Some(d) = &dest
                        && d.send(frame.clone()).is_err()
                    {
                        dest = None;
                        output_credit.reset(None);
                    }
                    terminal_frame = Some(frame);
                }
                ForwarderEvent::Detach(reason) => {
                    if terminal_frame.is_none()
                        && let Some(old) = dest.take()
                    {
                        let detached = OutgoingMessage::ExecDetached {
                            exec_id: exec_id.clone(),
                            reason,
                        };
                        let _ = old.send(serde_json::to_string(&detached).unwrap());
                    }
                    output_credit.reset(None);
                }
                ForwarderEvent::Release => {
                    dest = None;
                    output_credit.reset(None);
                }
            }
        }
    });
    tx
}

async fn closed(dest: &Option<mpsc::UnboundedSender<String>>) {
    match dest {
        Some(d) => d.closed().await,
        None => std::future::pending().await,
    }
}

async fn run_controller(
    mut output: mpsc::Receiver<(OutputStream, Vec<u8>)>,
    exit: ExitFuture,
    output_credit: Arc<OutputCredit>,
    exec_id: String,
    generation: u64,
    fwd_tx: mpsc::UnboundedSender<ForwarderEvent>,
    registry: std::sync::Arc<Inner>,
) {
    // exec_exit is the last frame for the exec_id, and clients trust it as
    // the stdout/stderr drain marker, so all output goes to the forwarder
    // before the `Final` that sits behind it in the queue.
    loop {
        output_credit.ready().await;
        let Some((stream, bytes)) = output.recv().await else {
            break;
        };
        output_credit.spend(bytes.len());
        let _ = fwd_tx.send(ForwarderEvent::Chunk { stream, bytes });
    }

    let last = match exit.await {
        Ok(exit) => OutgoingMessage::ExecExit {
            exec_id: exec_id.clone(),
            code: exit.code,
            signal: exit.signal,
        },
        Err(message) => OutgoingMessage::ExecError {
            exec_id: exec_id.clone(),
            message,
        },
    };
    // A command can close its output and run on, and a cancel must still reach it.
    mark_exited(&registry, &exec_id, generation);
    let _ = fwd_tx.send(ForwarderEvent::Final(last));
    // The session handle holds the forwarder's last sender now, so an
    // `exec_ack` that removes it ends the forwarder at once.
    drop(fwd_tx);

    tokio::time::sleep(registry.finished_exec_retention).await;
    let mut sessions = registry.sessions.lock().unwrap();
    if sessions
        .get(&exec_id)
        .is_some_and(|s| is_exited(s, generation))
    {
        sessions.remove(&exec_id);
    }
}

fn mark_exited(registry: &Inner, exec_id: &str, generation: u64) {
    if let Some(session) = registry.sessions.lock().unwrap().get_mut(exec_id)
        && session.generation == generation
    {
        session.exited = true;
    }
}

fn is_exited(session: &SessionHandle, generation: u64) -> bool {
    session.generation == generation && session.exited
}

fn emit(ws_tx: &mpsc::UnboundedSender<String>, msg: OutgoingMessage) {
    let _ = ws_tx.send(serde_json::to_string(&msg).unwrap());
}

#[cfg(test)]
mod tests {
    // Every test in this module spawns at least one child process and
    // awaits its exit via `tokio::process::Child::wait()`, which is
    // driven by a process-global SIGCHLD pipe. Under `cargo test`'s
    // default parallelism each test would otherwise run in its own
    // `current_thread` runtime: the SIGCHLD driver shares the only
    // worker with the test's compute, so a busy host can starve the
    // signal-pipe read long after the child has actually exited and
    // we time out in `drain_until_terminal` waiting for `exec_exit`.
    // `multi_thread` with 2 workers gives the signal driver its own
    // poll slot. Worker overhead is negligible per-test.
    use super::*;
    use crate::exec_backend::READ_CHUNK;
    use std::time::Duration;
    use tokio::process::Child;
    use tokio::sync::mpsc;
    use tokio::time::timeout;

    fn manager() -> ExecManager {
        // No reaper in the unit tests — an unwired guard is a no-op.
        ExecManager::new(None, Confinement::Unprivileged, PidGuard::default())
    }

    fn channel() -> (
        mpsc::UnboundedSender<String>,
        mpsc::UnboundedReceiver<String>,
    ) {
        mpsc::unbounded_channel()
    }

    /// Drain frames for `exec_id` until exec_exit or exec_error arrives.
    /// Returns the terminal frame value plus every prior frame for that id.
    async fn drain_until_terminal(
        rx: &mut mpsc::UnboundedReceiver<String>,
        exec_id: &str,
    ) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        loop {
            let text = timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("manager produced a terminal frame within 10s")
                .expect("ws channel still open");
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            if v["execId"] != exec_id {
                continue;
            }
            let ty = v["type"].as_str().unwrap_or("").to_string();
            out.push(v);
            if ty == "exec_exit" || ty == "exec_error" {
                return out;
            }
        }
    }

    fn b64_of(s: &str) -> String {
        B64.encode(s.as_bytes())
    }

    fn decode_data(v: &serde_json::Value) -> Vec<u8> {
        B64.decode(v["data"].as_str().unwrap()).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn attach_emits_attached_then_stdout_then_exit() {
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "e1".into(),
                argv: vec!["sh".into(), "-c".into(), "printf hello".into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;

        let frames = drain_until_terminal(&mut rx, "e1").await;
        let types: Vec<_> = frames.iter().map(|f| f["type"].as_str().unwrap()).collect();
        assert_eq!(types.first(), Some(&"exec_attached"));
        assert_eq!(types.last(), Some(&"exec_exit"));

        let stdout_chunks: Vec<u8> = frames
            .iter()
            .filter(|f| f["type"] == "exec_stdout")
            .flat_map(decode_data)
            .collect();
        assert_eq!(String::from_utf8(stdout_chunks).unwrap(), "hello");

        let exit = frames.last().unwrap();
        assert_eq!(exit["code"], 0);
    }

    /// A backend with no process: the test plays the command.
    struct ScriptedBackend {
        played: Mutex<Option<ScriptedExec>>,
    }

    struct ScriptedExec {
        input: mpsc::UnboundedReceiver<ExecInput>,
        output: mpsc::Sender<(OutputStream, Vec<u8>)>,
        exit: oneshot::Sender<Result<crate::exec_backend::ExecExit, String>>,
    }

    impl ExecBackend for ScriptedBackend {
        fn start(&self, _request: ExecRequest) -> Result<crate::exec_backend::StartedExec, String> {
            let (input, input_rx) = mpsc::unbounded_channel();
            let (output_tx, output) = mpsc::channel(1);
            let (exit_tx, exit_rx) = oneshot::channel();
            *self.played.lock().unwrap() = Some(ScriptedExec {
                input: input_rx,
                output: output_tx,
                exit: exit_tx,
            });
            Ok(crate::exec_backend::StartedExec {
                pid: 0,
                input,
                output,
                exit: Box::pin(async move { exit_rx.await.map_err(|e| e.to_string())? }),
            })
        }
    }

    #[tokio::test]
    async fn an_exec_on_another_backend_replays_its_output_and_result_on_reattach() {
        let backend = Arc::new(ScriptedBackend {
            played: Mutex::new(None),
        });
        let mgr = ExecManager::with_backend(backend.clone());
        let (tx, rx) = channel();
        attach_sh(&mgr, "vm", "played by the test", &tx).await;
        let mut exec = backend.played.lock().unwrap().take().expect("started");

        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: "vm".into(),
                signal: None,
            },
            &tx,
        )
        .await;
        assert!(matches!(
            exec.input.recv().await,
            Some(ExecInput::Signal(libc::SIGTERM))
        ));
        drop(rx);
        exec.output
            .send((OutputStream::Stdout, b"from the guest".to_vec()))
            .await
            .unwrap();
        drop(exec.output);
        exec.exit
            .send(Ok(crate::exec_backend::ExecExit {
                code: None,
                signal: Some(libc::SIGTERM),
            }))
            .unwrap();

        let frames = reattach_frames(&mgr, "vm").await;
        let types: Vec<_> = frames.iter().map(|f| f["type"].as_str().unwrap()).collect();
        assert_eq!(types, ["exec_attached", "exec_stdout", "exec_exit"]);
        assert_eq!(decode_data(&frames[1]), b"from the guest");
        assert_eq!(frames[2]["signal"], libc::SIGTERM);
    }

    #[tokio::test]
    async fn a_cancel_reaches_a_command_that_closed_its_output_and_runs_on() {
        let backend = Arc::new(ScriptedBackend {
            played: Mutex::new(None),
        });
        let mgr = ExecManager::with_backend(backend.clone());
        let (tx, _rx) = channel();
        attach_sh(&mgr, "quiet", "played by the test", &tx).await;
        let mut exec = backend.played.lock().unwrap().take().expect("started");
        drop(exec.output);
        tokio::task::yield_now().await;

        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: "quiet".into(),
                signal: None,
            },
            &tx,
        )
        .await;

        assert!(matches!(
            exec.input.recv().await,
            Some(ExecInput::Signal(libc::SIGTERM))
        ));
    }

    struct MarkingLauncher;

    impl Launcher for MarkingLauncher {
        fn spawn(&self, mut cmd: tokio::process::Command) -> std::io::Result<Child> {
            cmd.env("LAUNCHED_BY", "marking");
            cmd.spawn()
        }
    }

    async fn stdout_through_marking_launcher(tty: bool) -> String {
        let mgr = ExecManager::with_launcher(
            None,
            Confinement::Unprivileged,
            PidGuard::default(),
            Arc::new(MarkingLauncher),
        );
        let (tx, mut rx) = channel();
        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "launched".into(),
                argv: vec!["sh".into(), "-c".into(), "printf \"$LAUNCHED_BY\"".into()],
                env: HashMap::new(),
                cwd: None,
                tty,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;
        let stdout: Vec<u8> = drain_until_terminal(&mut rx, "launched")
            .await
            .iter()
            .filter(|f| f["type"] == "exec_stdout")
            .flat_map(decode_data)
            .collect();
        String::from_utf8(stdout).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_piped_exec_spawns_through_the_launcher() {
        assert_eq!(stdout_through_marking_launcher(false).await, "marking");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_tty_exec_spawns_through_the_launcher() {
        assert_eq!(stdout_through_marking_launcher(true).await, "marking");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stdin_then_stdin_eof_routes_to_child() {
        // `cat` echoes stdin to stdout, then exits on EOF.
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "e2".into(),
                argv: vec!["cat".into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;

        // Wait for exec_attached so the spawn race is gone.
        let attached = timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let attached_v: serde_json::Value = serde_json::from_str(&attached).unwrap();
        assert_eq!(attached_v["type"], "exec_attached");

        mgr.handle(
            IncomingMessage::ExecStdin {
                exec_id: "e2".into(),
                data: b64_of("ping\n"),
            },
            &tx,
        )
        .await;
        mgr.handle(
            IncomingMessage::ExecStdinEof {
                exec_id: "e2".into(),
            },
            &tx,
        )
        .await;

        let frames = drain_until_terminal(&mut rx, "e2").await;
        let stdout_bytes: Vec<u8> = frames
            .iter()
            .filter(|f| f["type"] == "exec_stdout")
            .flat_map(decode_data)
            .collect();
        assert_eq!(String::from_utf8(stdout_bytes).unwrap(), "ping\n");
        assert_eq!(frames.last().unwrap()["code"], 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stdin_sent_faster_than_the_child_reads_arrives_whole() {
        const FRAMES: usize = 200;
        const FRAME_BYTES: usize = 4096;
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "bulk".into(),
                // The child starts reading only after every frame is sent.
                argv: vec!["sh".into(), "-c".into(), "sleep 1; wc -c".into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;
        let attached = timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let attached_v: serde_json::Value = serde_json::from_str(&attached).unwrap();
        assert_eq!(attached_v["type"], "exec_attached");

        let frame = B64.encode(vec![b'x'; FRAME_BYTES]);
        for _ in 0..FRAMES {
            mgr.handle(
                IncomingMessage::ExecStdin {
                    exec_id: "bulk".into(),
                    data: frame.clone(),
                },
                &tx,
            )
            .await;
        }
        mgr.handle(
            IncomingMessage::ExecStdinEof {
                exec_id: "bulk".into(),
            },
            &tx,
        )
        .await;

        let frames = drain_until_terminal(&mut rx, "bulk").await;
        let stdout: Vec<u8> = frames
            .iter()
            .filter(|f| f["type"] == "exec_stdout")
            .flat_map(decode_data)
            .collect();
        assert_eq!(
            String::from_utf8(stdout).unwrap().trim(),
            (FRAMES * FRAME_BYTES).to_string()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_kills_running_child() {
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "e3".into(),
                argv: vec!["sleep".into(), "30".into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;

        // Read past attached.
        let _ = timeout(Duration::from_secs(5), rx.recv()).await.unwrap();

        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: "e3".into(),
                signal: Some(libc::SIGTERM),
            },
            &tx,
        )
        .await;

        let frames = drain_until_terminal(&mut rx, "e3").await;
        let exit = frames.last().unwrap();
        assert_eq!(exit["type"], "exec_exit");
        // Killed by SIGTERM → code is absent (None), signal=15.
        assert_eq!(exit["signal"], libc::SIGTERM);
        assert!(
            exit.get("code").is_none(),
            "exit code must be absent when killed by signal"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_kills_entire_process_group_not_just_immediate_child() {
        // `sh -c "sleep 60 & echo $!; wait $!"` spawns a sleeping grandchild,
        // prints its pid, then waits on it. Without process-group kill,
        // SIGTERM to the shell pid would reap the shell but reparent `sleep`
        // to PID 1, leaving the grandchild running. We assert the grandchild
        // is gone after exec_cancel — proves the kill router targeted the
        // pgroup, not just the immediate child.
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "pg1".into(),
                argv: vec![
                    "sh".into(),
                    "-c".into(),
                    "sleep 60 & echo $!; wait $!".into(),
                ],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: false,
                stdout: true,
                stderr: false,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;

        // Read frames until stdout carries the grandchild's pid.
        let mut grandchild_pid: Option<i32> = None;
        for _ in 0..50 {
            let frame = timeout(Duration::from_secs(5), rx.recv())
                .await
                .expect("frame within 5s")
                .expect("ws still open");
            let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
            if v["type"] == "exec_stdout" {
                let bytes = decode_data(&v);
                let s = String::from_utf8_lossy(&bytes);
                if let Some(line) = s.trim().lines().next()
                    && let Ok(pid) = line.parse::<i32>()
                {
                    grandchild_pid = Some(pid);
                    break;
                }
            }
        }
        let grandchild_pid = grandchild_pid.expect("grandchild pid printed within 50 frames");

        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: "pg1".into(),
                signal: Some(libc::SIGTERM),
            },
            &tx,
        )
        .await;

        let _ = drain_until_terminal(&mut rx, "pg1").await;

        // After sh exits, `sleep` is reparented to PID 1 and remains a
        // zombie until reaped — kill(pid, 0) returns 0 on a zombie. Poll
        // briefly so the test isn't a race against PID 1's reap.
        let mut probe = 0;
        for _ in 0..40 {
            probe = unsafe { libc::kill(grandchild_pid, 0) };
            if probe == -1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(
            probe, -1,
            "grandchild pid={grandchild_pid} must be gone after group cancel"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancel_unknown_exec_id_is_noop() {
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: "never-attached".into(),
                signal: None,
            },
            &tx,
        )
        .await;

        // Manager should not emit anything.
        assert!(
            timeout(Duration::from_millis(50), rx.recv()).await.is_err(),
            "no frame must be emitted for unknown exec_id"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawn_failure_emits_exec_error_not_exit() {
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "e4".into(),
                argv: vec!["/no/such/binary".into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;

        let frame = timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(v["type"], "exec_error");
        assert_eq!(v["execId"], "e4");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tty_attach_streams_pty_output_and_exits() {
        // PTY mode merges stdout+stderr through the master fd. We assert
        // `exec_stdout` is the only output channel and that the bytes round-trip.
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "tty1".into(),
                argv: vec!["sh".into(), "-c".into(), "printf hello".into()],
                env: HashMap::new(),
                cwd: None,
                tty: true,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: Some(TerminalSize { cols: 80, rows: 24 }),
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;

        let frames = drain_until_terminal(&mut rx, "tty1").await;
        let types: Vec<_> = frames.iter().map(|f| f["type"].as_str().unwrap()).collect();
        assert_eq!(types.first(), Some(&"exec_attached"));
        assert_eq!(types.last(), Some(&"exec_exit"));
        assert!(
            !types.contains(&"exec_stderr"),
            "PTY mode must not emit exec_stderr — got {types:?}"
        );

        let stdout: Vec<u8> = frames
            .iter()
            .filter(|f| f["type"] == "exec_stdout")
            .flat_map(decode_data)
            .collect();
        let text = String::from_utf8(stdout).unwrap();
        // PTYs may inject CR or shell artifacts on some platforms; assert
        // containment rather than equality.
        assert!(
            text.contains("hello"),
            "expected PTY output to contain 'hello', got {text:?}"
        );
        assert_eq!(frames.last().unwrap()["code"], 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tty_resize_does_not_error() {
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "tty2".into(),
                argv: vec!["cat".into()],
                env: HashMap::new(),
                cwd: None,
                tty: true,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: Some(TerminalSize { cols: 80, rows: 24 }),
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;
        // Wait past exec_attached so the PTY is up.
        let _ = timeout(Duration::from_secs(5), rx.recv()).await.unwrap();

        mgr.handle(
            IncomingMessage::ExecResize {
                exec_id: "tty2".into(),
                cols: 200,
                rows: 60,
            },
            &tx,
        )
        .await;
        // Kill so the test exits.
        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: "tty2".into(),
                signal: Some(libc::SIGKILL),
            },
            &tx,
        )
        .await;

        let frames = drain_until_terminal(&mut rx, "tty2").await;
        assert!(
            !frames.iter().any(|f| f["type"] == "exec_error"),
            "resize must not produce exec_error — got {frames:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resize_on_piped_session_is_silent_noop() {
        // Resize on a non-PTY session should not emit anything; the child
        // continues to run unaffected.
        let mgr = manager();
        let (tx, mut rx) = channel();

        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "pip1".into(),
                argv: vec!["cat".into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;
        let _ = timeout(Duration::from_secs(5), rx.recv()).await.unwrap();

        mgr.handle(
            IncomingMessage::ExecResize {
                exec_id: "pip1".into(),
                cols: 200,
                rows: 60,
            },
            &tx,
        )
        .await;
        // Resize on piped must not produce a frame.
        let no_frame = timeout(Duration::from_millis(50), rx.recv()).await;
        assert!(no_frame.is_err(), "resize on piped session must not emit");

        // Cleanly exit cat.
        mgr.handle(
            IncomingMessage::ExecStdinEof {
                exec_id: "pip1".into(),
            },
            &tx,
        )
        .await;
        let frames = drain_until_terminal(&mut rx, "pip1").await;
        assert_eq!(frames.last().unwrap()["type"], "exec_exit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn duplicate_exec_id_returns_error() {
        let mgr = manager();
        let (tx, mut rx) = channel();

        // First attach: a long-running child so the registry slot stays held.
        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "dup".into(),
                argv: vec!["sleep".into(), "30".into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;
        // Drain exec_attached.
        let _ = timeout(Duration::from_secs(5), rx.recv()).await.unwrap();

        // Second attach with the same id.
        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: "dup".into(),
                argv: vec!["true".into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx,
        )
        .await;

        let frame = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(v["type"], "exec_error");
        let msg = v["message"].as_str().unwrap();
        assert!(msg.contains("already in use"));

        // Clean up the long-running child so test exits promptly.
        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: "dup".into(),
                signal: Some(libc::SIGKILL),
            },
            &tx,
        )
        .await;
        let _ = drain_until_terminal(&mut rx, "dup").await;
    }

    // --- Reattach handler --------------------------------------------------

    fn actor(user_id: &str) -> ActorIdentity {
        ActorIdentity {
            user_id: Some(user_id.into()),
            email: None,
        }
    }

    /// Attach a long-running exec with the given actor; returns (rx, exec_id)
    /// after exec_attached has been drained off rx.
    async fn attach_with_actor(
        mgr: &ExecManager,
        exec_id: &str,
        actor: Option<ActorIdentity>,
    ) -> (
        mpsc::UnboundedSender<String>,
        mpsc::UnboundedReceiver<String>,
    ) {
        let (tx, mut rx) = channel();
        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: exec_id.into(),
                argv: vec!["sleep".into(), "30".into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor,
                output_window: None,
            },
            &tx,
        )
        .await;
        let frame = timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("attached in 5s")
            .expect("rx open");
        let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(v["type"], "exec_attached");
        (tx, rx)
    }

    async fn cleanup(mgr: &ExecManager, exec_id: &str, tx: &mpsc::UnboundedSender<String>) {
        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: exec_id.into(),
                signal: Some(libc::SIGKILL),
            },
            tx,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reattach_to_unknown_exec_returns_error() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        mgr.handle(
            IncomingMessage::ExecReattach {
                exec_id: "ghost".into(),
                force: false,
                initial_size: None,
                actor: Some(actor("user-1")),
                output_window: None,
            },
            &tx,
        )
        .await;
        let frame = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(v["type"], "exec_error");
        let msg = v["message"].as_str().unwrap();
        assert!(msg.contains("no such exec"), "got: {msg}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reattach_with_matching_owner_swaps_dest_and_replays() {
        let mgr = manager();
        let (_tx1, mut rx1) = attach_with_actor(&mgr, "r1", Some(actor("user-1"))).await;
        // Reattach via a new ws_tx.
        let (tx2, mut rx2) = channel();
        mgr.handle(
            IncomingMessage::ExecReattach {
                exec_id: "r1".into(),
                force: true,
                initial_size: None,
                actor: Some(actor("user-1")),
                output_window: None,
            },
            &tx2,
        )
        .await;

        // Old dest sees exec_detached.
        let detached = timeout(Duration::from_secs(2), rx1.recv())
            .await
            .expect("detached in 2s")
            .expect("rx1 open");
        let v: serde_json::Value = serde_json::from_str(&detached).unwrap();
        assert_eq!(v["type"], "exec_detached");
        assert_eq!(v["reason"], "stolen");

        // New dest sees exec_attached carrying the original owner.
        let attached = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .expect("attached in 2s")
            .expect("rx2 open");
        let v: serde_json::Value = serde_json::from_str(&attached).unwrap();
        assert_eq!(v["type"], "exec_attached");
        assert_eq!(v["execId"], "r1");
        assert_eq!(v["owner"]["userId"], "user-1");

        cleanup(&mgr, "r1", &tx2).await;
        let _ = drain_until_terminal(&mut rx2, "r1").await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reattach_with_mismatched_owner_rejects() {
        let mgr = manager();
        let (tx1, _rx1) = attach_with_actor(&mgr, "r2", Some(actor("user-1"))).await;

        let (tx2, mut rx2) = channel();
        mgr.handle(
            IncomingMessage::ExecReattach {
                exec_id: "r2".into(),
                force: true,
                initial_size: None,
                actor: Some(actor("user-2")),
                output_window: None,
            },
            &tx2,
        )
        .await;

        let frame = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(v["type"], "exec_error");
        let msg = v["message"].as_str().unwrap();
        assert!(
            msg.contains("owner mismatch"),
            "expected owner-mismatch error, got: {msg}"
        );

        cleanup(&mgr, "r2", &tx1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reattach_without_actor_rejects() {
        // Same-named owner with `None` actor is still rejected — owner-only
        // semantics need an authenticated caller.
        let mgr = manager();
        let (tx1, _rx1) = attach_with_actor(&mgr, "r3", Some(actor("user-1"))).await;

        let (tx2, mut rx2) = channel();
        mgr.handle(
            IncomingMessage::ExecReattach {
                exec_id: "r3".into(),
                force: true,
                initial_size: None,
                actor: None,
                output_window: None,
            },
            &tx2,
        )
        .await;

        let frame = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(v["type"], "exec_error");

        cleanup(&mgr, "r3", &tx1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reattach_to_unscoped_exec_rejects() {
        // attach with actor=None → owner=None → not reattachable even with
        // a valid actor on the reattach side.
        let mgr = manager();
        let (tx1, _rx1) = attach_with_actor(&mgr, "r4", None).await;

        let (tx2, mut rx2) = channel();
        mgr.handle(
            IncomingMessage::ExecReattach {
                exec_id: "r4".into(),
                force: true,
                initial_size: None,
                actor: Some(actor("user-1")),
                output_window: None,
            },
            &tx2,
        )
        .await;

        let frame = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(v["type"], "exec_error");
        let msg = v["message"].as_str().unwrap();
        assert!(msg.contains("no owner"), "got: {msg}");

        cleanup(&mgr, "r4", &tx1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reattach_without_force_to_busy_session_rejects() {
        let mgr = manager();
        let (tx1, _rx1) = attach_with_actor(&mgr, "r5", Some(actor("user-1"))).await;

        let (tx2, mut rx2) = channel();
        mgr.handle(
            IncomingMessage::ExecReattach {
                exec_id: "r5".into(),
                force: false,
                initial_size: None,
                actor: Some(actor("user-1")),
                output_window: None,
            },
            &tx2,
        )
        .await;

        let frame = timeout(Duration::from_secs(2), rx2.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
        assert_eq!(v["type"], "exec_error");
        let msg = v["message"].as_str().unwrap();
        assert!(
            msg.contains("already attached") && msg.contains("force=true"),
            "got: {msg}"
        );

        cleanup(&mgr, "r5", &tx1).await;
    }

    // --- Exit retention ----------------------------------------------------

    fn manager_with_retention(retention: Duration) -> ExecManager {
        let mut mgr = manager();
        Arc::get_mut(&mut mgr.inner)
            .expect("a new manager is not shared yet")
            .finished_exec_retention = retention;
        mgr
    }

    async fn attach_sh(
        mgr: &ExecManager,
        exec_id: &str,
        script: &str,
        tx: &mpsc::UnboundedSender<String>,
    ) {
        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: exec_id.into(),
                argv: vec!["sh".into(), "-c".into(), script.into()],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: Some(actor("user-1")),
                output_window: None,
            },
            tx,
        )
        .await;
    }

    async fn reattach_frames(mgr: &ExecManager, exec_id: &str) -> Vec<serde_json::Value> {
        let (tx, mut rx) = channel();
        mgr.handle(
            IncomingMessage::ExecReattach {
                exec_id: exec_id.into(),
                force: false,
                initial_size: None,
                actor: Some(actor("user-1")),
                output_window: None,
            },
            &tx,
        )
        .await;
        drain_until_terminal(&mut rx, exec_id).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_exec_that_exits_while_disconnected_gives_its_result_on_reattach() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_sh(&mgr, "gone", "sleep 0.3; echo done; exit 3", &tx).await;
        let attached = timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(attached.contains("exec_attached"));
        drop(rx);

        tokio::time::sleep(Duration::from_secs(1)).await;
        let frames = reattach_frames(&mgr, "gone").await;

        let types: Vec<_> = frames.iter().map(|f| f["type"].clone()).collect();
        assert_eq!(
            types,
            ["exec_attached", "exec_stdout", "exec_exit"],
            "the exit stays the last frame after the replay"
        );
        assert_eq!(
            B64.decode(frames[1]["data"].as_str().unwrap()).unwrap(),
            b"done\n"
        );
        assert_eq!(frames[2]["code"], 3);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_client_that_saw_the_exit_and_disconnected_reattaches_without_force() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_sh(&mgr, "seen", "echo done; exit 4", &tx).await;
        let _ = drain_until_terminal(&mut rx, "seen").await;
        drop(rx);

        let frames = reattach_frames(&mgr, "seen").await;

        let types: Vec<_> = frames.iter().map(|f| f["type"].clone()).collect();
        assert_eq!(types, ["exec_attached", "exec_stdout", "exec_exit"]);
        assert_eq!(frames[2]["code"], 4);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_acknowledged_exec_is_dropped() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_sh(&mgr, "acked", "true", &tx).await;
        let _ = drain_until_terminal(&mut rx, "acked").await;

        mgr.handle(
            IncomingMessage::ExecAck {
                exec_id: "acked".into(),
            },
            &tx,
        )
        .await;

        let frames = reattach_frames(&mgr, "acked").await;
        assert_eq!(frames.last().unwrap()["message"], "no such exec");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ack_for_a_running_exec_keeps_it() {
        let mgr = manager();
        let (tx, _rx) = attach_with_actor(&mgr, "running", Some(actor("user-1"))).await;

        mgr.handle(
            IncomingMessage::ExecAck {
                exec_id: "running".into(),
            },
            &tx,
        )
        .await;

        assert!(mgr.inner.sessions.lock().unwrap().contains_key("running"));
        cleanup(&mgr, "running", &tx).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_exited_exec_nobody_acknowledges_expires() {
        let mgr = manager_with_retention(Duration::from_millis(100));
        let (tx, mut rx) = channel();
        attach_sh(&mgr, "expired", "true", &tx).await;
        let _ = drain_until_terminal(&mut rx, "expired").await;

        tokio::time::sleep(Duration::from_millis(500)).await;

        let frames = reattach_frames(&mgr, "expired").await;
        assert_eq!(frames.last().unwrap()["message"], "no such exec");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancel_still_reaches_a_background_child_that_holds_the_output() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_sh(&mgr, "bg", "sleep 30 & exit 0", &tx).await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: "bg".into(),
                signal: Some(libc::SIGKILL),
            },
            &tx,
        )
        .await;

        let frames = drain_until_terminal(&mut rx, "bg").await;
        assert_eq!(frames.last().unwrap()["type"], "exec_exit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancel_after_the_exit_signals_nothing() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_sh(&mgr, "done", "true", &tx).await;
        let _ = drain_until_terminal(&mut rx, "done").await;

        mgr.handle(
            IncomingMessage::ExecCancel {
                exec_id: "done".into(),
                signal: Some(libc::SIGKILL),
            },
            &tx,
        )
        .await;

        let sessions = mgr.inner.sessions.lock().unwrap();
        let session = sessions.get("done").expect("the exited exec is kept");
        assert!(
            !session.cancelled,
            "the pid of an exited exec can belong to another process"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_shutdown_detaches_running_execs_and_reports_no_exit() {
        let mgr = manager();
        let (tx, mut rx) = attach_with_actor(&mgr, "stopping", Some(actor("user-1"))).await;

        mgr.detach_for_shutdown();
        let detached = next_frame(&mut rx).await;
        assert_eq!(detached["type"], "exec_detached");
        assert_eq!(detached["reason"], "supervisor_shutdown");

        cleanup(&mgr, "stopping", &tx).await;
        let after = timeout(Duration::from_millis(500), rx.recv()).await;
        assert!(
            after.is_err(),
            "the kill that follows a shutdown is not the command's result: {after:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_shutdown_sends_nothing_after_an_exit() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_sh(&mgr, "finished", "true", &tx).await;
        let _ = drain_until_terminal(&mut rx, "finished").await;

        mgr.detach_for_shutdown();

        let after = timeout(Duration::from_millis(500), rx.recv()).await;
        assert!(after.is_err(), "exec_exit stays the last frame: {after:?}");
    }

    // --- Output credit ----------------------------------------------------

    const WINDOW: u32 = 64 * 1024;
    const OUTPUT: usize = 1024 * 1024;

    async fn attach_metered(mgr: &ExecManager, exec_id: &str, tx: &mpsc::UnboundedSender<String>) {
        mgr.handle(
            IncomingMessage::ExecAttach {
                exec_id: exec_id.into(),
                argv: vec![
                    "head".into(),
                    "-c".into(),
                    OUTPUT.to_string(),
                    "/dev/zero".into(),
                ],
                env: HashMap::new(),
                cwd: None,
                tty: false,
                stdin: true,
                stdout: true,
                stderr: true,
                initial_size: None,
                actor: Some(actor("user-1")),
                output_window: Some(WINDOW),
            },
            tx,
        )
        .await;
    }

    /// The stdout bytes that arrive before the output stops for 300 ms.
    async fn stdout_until_quiet(rx: &mut mpsc::UnboundedReceiver<String>) -> usize {
        let mut bytes = 0;
        while let Ok(Some(text)) = timeout(Duration::from_millis(300), rx.recv()).await {
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_ne!(v["type"], "exec_exit", "the exec waits for credit");
            if v["type"] == "exec_stdout" {
                bytes += decode_data(&v).len();
            }
        }
        bytes
    }

    /// A read past the credit is paid back by the next grant, so a window
    /// after the first can be one read short as well as one read long.
    fn assert_stopped_at(bytes: usize, window: u32) {
        assert!(
            bytes.abs_diff(window as usize) <= READ_CHUNK,
            "one window of {window}, give or take one read, got {bytes}"
        );
    }

    fn assert_stopped_at_the_window(bytes: usize) {
        assert_stopped_at(bytes, WINDOW);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_metered_exec_stops_after_its_window_until_credit_arrives() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_metered(&mgr, "c1", &tx).await;

        let before_credit = stdout_until_quiet(&mut rx).await;
        assert_stopped_at_the_window(before_credit);

        mgr.handle(
            IncomingMessage::ExecOutputCredit {
                exec_id: "c1".into(),
                bytes: OUTPUT as u32,
            },
            &tx,
        )
        .await;
        let frames = drain_until_terminal(&mut rx, "c1").await;
        let after_credit: usize = frames
            .iter()
            .filter(|f| f["type"] == "exec_stdout")
            .map(|f| decode_data(f).len())
            .sum();
        assert_eq!(before_credit + after_credit, OUTPUT);
        assert_eq!(frames.last().unwrap()["code"], 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_released_exec_runs_to_the_end_without_credit() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_metered(&mgr, "c2", &tx).await;
        assert_stopped_at_the_window(stdout_until_quiet(&mut rx).await);

        mgr.handle(
            IncomingMessage::ExecRelease {
                exec_id: "c2".into(),
            },
            &tx,
        )
        .await;

        let late = timeout(Duration::from_millis(500), rx.recv()).await;
        assert!(late.is_err(), "a released exec sends nothing: {late:?}");
        let frames = reattach_frames(&mgr, "c2").await;
        assert_eq!(frames.last().unwrap()["code"], 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_exec_that_loses_its_client_runs_to_the_end_without_credit() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_metered(&mgr, "c3", &tx).await;
        assert_stopped_at_the_window(stdout_until_quiet(&mut rx).await);

        drop(rx);

        let frames = reattach_frames(&mgr, "c3").await;
        assert_eq!(frames.last().unwrap()["code"], 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_reattach_gets_a_new_window_that_the_replay_counts_against() {
        let mgr = manager();
        let (tx, mut rx) = channel();
        attach_metered(&mgr, "c4", &tx).await;
        assert_stopped_at_the_window(stdout_until_quiet(&mut rx).await);

        let (tx2, mut rx2) = channel();
        mgr.handle(
            IncomingMessage::ExecReattach {
                exec_id: "c4".into(),
                force: true,
                initial_size: None,
                actor: Some(actor("user-1")),
                output_window: Some(2 * WINDOW),
            },
            &tx2,
        )
        .await;

        // A window unlike the first one, so a missing reset and a missing
        // spend of the replay each give another count.
        assert_stopped_at(stdout_until_quiet(&mut rx2).await, 2 * WINDOW);

        mgr.handle(
            IncomingMessage::ExecOutputCredit {
                exec_id: "c4".into(),
                bytes: WINDOW,
            },
            &tx2,
        )
        .await;
        assert_stopped_at_the_window(stdout_until_quiet(&mut rx2).await);
        cleanup(&mgr, "c4", &tx2).await;
    }

    // --- Forwarder unit tests ---------------------------------------------
    //
    // These exercise `spawn_forwarder` directly (bypassing the manager)
    // so we can drive `SwapDest` and dest loss in isolation.

    fn attached_frame(exec_id: &str) -> OutgoingMessage {
        OutgoingMessage::ExecAttached {
            exec_id: exec_id.into(),
            pid: 4242,
            owner: None,
        }
    }

    async fn next_frame(rx: &mut mpsc::UnboundedReceiver<String>) -> serde_json::Value {
        let frame = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        serde_json::from_str(&frame).unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarder_replays_the_terminal_frame_last() {
        let (dest1_tx, dest1_rx) = mpsc::unbounded_channel::<String>();
        let fwd = spawn_forwarder("e3".into(), dest1_tx, Arc::new(OutputCredit::new(None)));
        drop(dest1_rx);

        fwd.send(ForwarderEvent::Chunk {
            stream: OutputStream::Stdout,
            bytes: b"out".to_vec(),
        })
        .unwrap();
        fwd.send(ForwarderEvent::Final(OutgoingMessage::ExecExit {
            exec_id: "e3".into(),
            code: Some(0),
            signal: None,
        }))
        .unwrap();

        let (dest2_tx, mut dest2_rx) = mpsc::unbounded_channel::<String>();
        let (reply_tx, reply_rx) = oneshot::channel::<SwapOutcome>();
        fwd.send(ForwarderEvent::SwapDest {
            new_dest: dest2_tx,
            attached: attached_frame("e3"),
            reason: DetachReason::Stolen,
            force: false,
            reply: reply_tx,
            output_window: None,
        })
        .unwrap();
        assert_eq!(reply_rx.await.unwrap(), SwapOutcome::Swapped);

        assert_eq!(next_frame(&mut dest2_rx).await["type"], "exec_attached");
        assert_eq!(next_frame(&mut dest2_rx).await["type"], "exec_stdout");
        assert_eq!(next_frame(&mut dest2_rx).await["type"], "exec_exit");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarder_replays_scrollback_to_new_dest_and_detaches_old() {
        let (dest1_tx, mut dest1_rx) = mpsc::unbounded_channel::<String>();
        let fwd = spawn_forwarder("e1".into(), dest1_tx, Arc::new(OutputCredit::new(None)));

        fwd.send(ForwarderEvent::Chunk {
            stream: OutputStream::Stdout,
            bytes: b"first".to_vec(),
        })
        .unwrap();

        // Drain the live frame so we know the chunk landed in scrollback
        // (the forwarder pushed to scrollback before attempting the send).
        let live = timeout(Duration::from_secs(2), dest1_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&live).unwrap();
        assert_eq!(v["type"], "exec_stdout");

        let (dest2_tx, mut dest2_rx) = mpsc::unbounded_channel::<String>();
        let (reply_tx, reply_rx) = oneshot::channel::<SwapOutcome>();
        fwd.send(ForwarderEvent::SwapDest {
            new_dest: dest2_tx,
            attached: attached_frame("e1"),
            reason: DetachReason::Stolen,
            force: true,
            reply: reply_tx,
            output_window: None,
        })
        .unwrap();
        assert_eq!(reply_rx.await.unwrap(), SwapOutcome::Swapped);

        // Old dest sees exec_detached.
        let detached = timeout(Duration::from_secs(2), dest1_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&detached).unwrap();
        assert_eq!(v["type"], "exec_detached");
        assert_eq!(v["reason"], "stolen");
        assert_eq!(v["execId"], "e1");

        // New dest sees exec_attached, then the replayed chunk.
        assert_eq!(next_frame(&mut dest2_rx).await["type"], "exec_attached");
        let replay = timeout(Duration::from_secs(2), dest2_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&replay).unwrap();
        assert_eq!(v["type"], "exec_stdout");
        let bytes = B64.decode(v["data"].as_str().unwrap()).unwrap();
        assert_eq!(bytes, b"first");

        // Live chunks after swap route to the new dest.
        fwd.send(ForwarderEvent::Chunk {
            stream: OutputStream::Stdout,
            bytes: b"second".to_vec(),
        })
        .unwrap();
        let live2 = timeout(Duration::from_secs(2), dest2_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&live2).unwrap();
        let bytes = B64.decode(v["data"].as_str().unwrap()).unwrap();
        assert_eq!(bytes, b"second");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forwarder_persists_past_dest_loss_and_replays_on_reattach() {
        // Regression: today dest loss tore the forwarder down. With
        // persistent exec the forwarder must keep buffering so a later
        // SwapDest can replay everything to a reattaching client.
        let (dest1_tx, dest1_rx) = mpsc::unbounded_channel::<String>();
        let fwd = spawn_forwarder("e2".into(), dest1_tx, Arc::new(OutputCredit::new(None)));

        // Drop the rx before we send anything — every send to dest fails.
        drop(dest1_rx);

        for i in 0..5 {
            fwd.send(ForwarderEvent::Chunk {
                stream: OutputStream::Stdout,
                bytes: format!("chunk-{i}").into_bytes(),
            })
            .unwrap();
        }

        let (dest2_tx, mut dest2_rx) = mpsc::unbounded_channel::<String>();
        let (reply_tx, reply_rx) = oneshot::channel::<SwapOutcome>();
        fwd.send(ForwarderEvent::SwapDest {
            new_dest: dest2_tx,
            attached: attached_frame("e2"),
            reason: DetachReason::Stolen,
            force: true,
            reply: reply_tx,
            output_window: None,
        })
        .unwrap();
        assert_eq!(reply_rx.await.unwrap(), SwapOutcome::Swapped);
        assert_eq!(next_frame(&mut dest2_rx).await["type"], "exec_attached");

        let mut decoded = Vec::new();
        for _ in 0..5 {
            let frame = timeout(Duration::from_secs(2), dest2_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let v: serde_json::Value = serde_json::from_str(&frame).unwrap();
            let bytes = B64.decode(v["data"].as_str().unwrap()).unwrap();
            decoded.push(String::from_utf8(bytes).unwrap());
        }
        assert_eq!(
            decoded,
            vec!["chunk-0", "chunk-1", "chunk-2", "chunk-3", "chunk-4"]
        );
    }

    #[test]
    fn scrollback_evicts_oldest_chunks_when_over_capacity() {
        // Push 100 KiB in 1 KiB chunks. With a 64 KiB cap the buffer must
        // hold no more than the most recent ~64 KiB worth.
        let mut sb = Scrollback::new();
        let chunk = vec![0u8; 1024];
        for _ in 0..100 {
            sb.push(OutputStream::Stdout, &chunk);
        }
        assert!(
            sb.bytes <= SCROLLBACK_CAPACITY_BYTES,
            "scrollback bytes {} must not exceed cap {}",
            sb.bytes,
            SCROLLBACK_CAPACITY_BYTES
        );
        assert!(
            sb.chunks.len() <= SCROLLBACK_CAPACITY_BYTES / 1024,
            "chunk count {} exceeded chunks-fitting-in-cap",
            sb.chunks.len()
        );
    }
}
