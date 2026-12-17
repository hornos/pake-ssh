//! TeamViewer QuickSupport-style GUI (spec §2, milestone M3).
//!
//! Single compact window (`420 × 520`): a **Share This Computer** tab that
//! generates and displays the one-time PAKE code immediately (with
//! one-click clipboard copy), and a **Connect to Peer** tab that opens the
//! user's native terminal running `pake-ssh connect`. Explicit
//! Allow/Reject consent is on by default, and a live banner plus a
//! Disconnect kill switch are shown while a session is active.
//!
//! The GUI embeds the same headless session engine the CLI uses
//! (`session::serve`), consuming `SessionEvent`s and answering
//! `ConsentQuery`s over channels; nothing security-relevant is
//! re-implemented here.

use crate::error::{AppError, Result};
use crate::session::{self, ConsentQuery, SessionEvent};
use crate::signaling::nostr::NostrFactory;
use eframe::egui;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// GUI session defaults (spec §2.3).
const TTL: Duration = Duration::from_secs(180);

// ---------------------------------------------------------------------------
// shared state between the GUI thread and the session manager
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum ShareState {
    /// Starting up (resolving backend, connecting relays).
    Starting,
    /// The one-time code is live.
    Sharing {
        code: String,
        user: String,
        backend: String,
        expires_at: Instant,
    },
    /// A helper completed the handshake and is awaiting consent.
    AwaitingConsent {
        code: String,
        peer_user: String,
        peer_os: String,
    },
    /// The authenticated session is up.
    Connected { peer_user: String, since: Instant },
    /// No session: idle after a disconnect/rotation/error.
    Ended {
        code: Option<String>,
        reason: String,
    },
}

struct PendingConsent {
    peer_user: String,
    peer_os: String,
    reply: tokio::sync::oneshot::Sender<bool>,
}

#[derive(Clone)]
struct Shared {
    state: Arc<Mutex<ShareState>>,
    consent: Arc<Mutex<Option<PendingConsent>>>,
}

impl Shared {
    fn new() -> Self {
        Shared {
            state: Arc::new(Mutex::new(ShareState::Starting)),
            consent: Arc::new(Mutex::new(None)),
        }
    }

    fn set(&self, s: ShareState) {
        *self.state.lock().unwrap() = s;
    }

    fn get(&self) -> ShareState {
        self.state.lock().unwrap().clone()
    }
}

enum GuiCmd {
    /// (Re)start the share session with these settings.
    StartShare {
        backend: crate::backend::BackendMode,
        no_relay: bool,
        require_consent: bool,
        pqc_only: bool,
    },
    /// Panic kill switch: tear the session down and invalidate the code.
    StopShare,
}

// ---------------------------------------------------------------------------
// launch
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuiTab {
    Share,
    Connect,
}

/// Launch the QuickSupport GUI. Blocks until the window is closed.
pub fn launch(initial_code: Option<String>, tab: GuiTab) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([420.0, 520.0])
            .with_min_inner_size([380.0, 440.0])
            .with_title("pake-ssh"),
        ..Default::default()
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| AppError::Runtime(format!("background runtime: {e}")))?;

    let result = eframe::run_native(
        "pake-ssh",
        options,
        Box::new(move |cc| Ok(Box::new(PakeApp::new(cc, rt, initial_code, tab)))),
    );
    result.map_err(|e| AppError::Runtime(format!("gui: {e}")))
}

// ---------------------------------------------------------------------------
// session manager (background task)
// ---------------------------------------------------------------------------

fn spawn_share(
    handle: &tokio::runtime::Handle,
    shared: Shared,
    ctx: egui::Context,
    cmd_rx: tokio::sync::mpsc::UnboundedReceiver<GuiCmd>,
) {
    handle.spawn(async move {
        manager(shared, ctx, cmd_rx).await;
    });
}

async fn manager(
    shared: Shared,
    ctx: egui::Context,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<GuiCmd>,
) {
    let mut current: Option<tokio::task::JoinHandle<()>> = None;
    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            GuiCmd::StartShare {
                backend,
                no_relay,
                require_consent,
                pqc_only,
            } => {
                if let Some(h) = current.take() {
                    h.abort();
                }
                shared.set(ShareState::Starting);

                let (event_tx, event_rx) = tokio::sync::mpsc::unbounded_channel();
                let (consent_tx, consent_rx) = tokio::sync::mpsc::unbounded_channel();

                // Forward session events into GUI state + request repaints.
                let fwd_shared = shared.clone();
                let fwd_ctx = ctx.clone();
                tokio::spawn(async move {
                    forward_events(event_rx, consent_rx, fwd_shared, fwd_ctx).await;
                });

                // The share session itself.
                let opts = session::ServeOpts {
                    backend,
                    target: "127.0.0.1:22".parse().expect("valid socket addr"),
                    words: if pqc_only {
                        crate::code::PQC_MIN_WORDS
                    } else {
                        3
                    },
                    pqc_only,
                    ttl: TTL,
                    no_relay,
                    iroh_relay: None,
                    // Rotate to a fresh slot + code after every session —
                    // the QuickSupport window stays open.
                    keep_alive: true,
                    json: false,
                    require_consent,
                    // Key-gate the built-in backend when the user has an
                    // authorized_keys; the GUI banner shows the resolved mode.
                    auth_policy: crate::auth::AuthPolicy::Auto,
                    authorized_keys: None,
                    fixed_code: None,
                    event_tx: Some(event_tx),
                    consent_tx: Some(consent_tx),
                };
                let factory = NostrFactory::new(
                    crate::signaling::DEFAULT_RELAYS
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    pqc_only,
                );
                let run_shared = shared.clone();
                let run_ctx = ctx.clone();
                current = Some(tokio::spawn(async move {
                    let result = session::serve(&opts, &factory).await;
                    match result {
                        Ok(()) => {}
                        Err(e) => {
                            let keep_code = match run_shared.get() {
                                ShareState::Sharing { code, .. }
                                | ShareState::AwaitingConsent { code, .. } => Some(code),
                                _ => None,
                            };
                            run_shared.set(ShareState::Ended {
                                code: keep_code,
                                reason: e.to_string(),
                            });
                            run_ctx.request_repaint();
                        }
                    }
                }));
            }
            GuiCmd::StopShare => {
                if let Some(h) = current.take() {
                    h.abort();
                }
                let keep_code = match shared.get() {
                    ShareState::Sharing { code, .. } | ShareState::AwaitingConsent { code, .. } => {
                        Some(code)
                    }
                    _ => None,
                };
                shared.set(ShareState::Ended {
                    code: keep_code,
                    reason: "disconnected by you".into(),
                });
                ctx.request_repaint();
            }
        }
    }
}

async fn forward_events(
    mut event_rx: tokio::sync::mpsc::UnboundedReceiver<SessionEvent>,
    mut consent_rx: tokio::sync::mpsc::UnboundedReceiver<ConsentQuery>,
    shared: Shared,
    ctx: egui::Context,
) {
    loop {
        tokio::select! {
            event = event_rx.recv() => match event {
                Some(ev) => {
                    apply_event(&shared, ev);
                    ctx.request_repaint();
                }
                None => {
                    // session manager dropped the sender (share stopped)
                }
            },
            query = consent_rx.recv() => {
                if let Some(q) = query {
                    let mut consent = shared.consent.lock().unwrap();
                    // A second query while one is pending: auto-reject the
                    // older one (single-session UI).
                    if let Some(old) = consent.take() {
                        let _ = old.reply.send(false);
                    }
                    *consent = Some(PendingConsent {
                        peer_user: q.peer_user,
                        peer_os: q.peer_os,
                        reply: q.reply,
                    });
                    drop(consent);
                    ctx.request_repaint();
                }
            },
        }
    }
}

fn apply_event(shared: &Shared, ev: SessionEvent) {
    let mut state = shared.state.lock().unwrap();
    let keep_code = match &*state {
        ShareState::Sharing { code, .. } | ShareState::AwaitingConsent { code, .. } => {
            Some(code.clone())
        }
        _ => None,
    };
    *state = match ev {
        SessionEvent::Ready {
            code,
            user,
            backend,
            ..
        } => ShareState::Sharing {
            code,
            user,
            backend,
            expires_at: Instant::now() + TTL,
        },
        SessionEvent::Connecting {
            peer_user, peer_os, ..
        } => ShareState::AwaitingConsent {
            code: keep_code.unwrap_or_default(),
            peer_user,
            peer_os,
        },
        SessionEvent::Connected { peer_user, .. } => ShareState::Connected {
            peer_user,
            since: Instant::now(),
        },
        SessionEvent::Disconnected { .. } => ShareState::Ended {
            code: None,
            reason: "session ended".into(),
        },
        SessionEvent::Rotating => ShareState::Starting,
    };
}

// ---------------------------------------------------------------------------
// the app
// ---------------------------------------------------------------------------

struct PakeApp {
    /// Keeps the background session runtime alive for the app's lifetime.
    rt: Option<tokio::runtime::Runtime>,
    shared: Shared,
    cmd_tx: tokio::sync::mpsc::UnboundedSender<GuiCmd>,
    tab: GuiTab,
    connect_code: String,
    connect_status: String,
    settings: Settings,
    /// Connect-side protocol choice. Deliberately separate from
    /// `settings.pqc_only`: unticking it for an old host must never switch
    /// this machine's own sharing to the non-post-quantum protocol.
    connect_pqc: bool,
    clipboard_error: Option<String>,
}

#[derive(Clone)]
struct Settings {
    backend: crate::backend::BackendMode,
    no_relay: bool,
    require_consent: bool,
    /// Post-quantum sharing (protocol v2, 10-word code) — the default.
    pqc_only: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            backend: crate::backend::BackendMode::Auto,
            no_relay: false,
            // Spec §2.3: consent prompt ON by default in the GUI.
            require_consent: true,
            // Post-quantum sharing is the default; unchecking it in Settings
            // is the explicit opt-out to the classical 3-word protocol.
            pqc_only: true,
        }
    }
}

/// Shut down the GUI's background runtime without ever blocking inside
/// another runtime's async context. Plain `Runtime::drop` waits for worker
/// threads, which Tokio forbids from inside `block_on` (it panics).
fn shutdown_runtime(rt: tokio::runtime::Runtime) {
    if tokio::runtime::Handle::try_current().is_ok() {
        // Defensive: `launch()` normally runs before any runtime is built, but
        // a library caller might invoke it from an async task. Detach worker
        // shutdown in that case; outstanding GUI tasks finish on their own.
        rt.shutdown_background();
    } else {
        rt.shutdown_timeout(Duration::from_secs(2));
    }
}

impl Drop for PakeApp {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            shutdown_runtime(rt);
        }
    }
}

impl PakeApp {
    fn new(
        _cc: &eframe::CreationContext<'_>,
        rt: tokio::runtime::Runtime,
        initial_code: Option<String>,
        tab: GuiTab,
    ) -> Self {
        let shared = Shared::new();
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        // QuickSupport behavior: opening the app immediately starts sharing.
        let initial = Settings::default();
        let _ = cmd_tx.send(GuiCmd::StartShare {
            backend: initial.backend,
            no_relay: initial.no_relay,
            require_consent: initial.require_consent,
            pqc_only: initial.pqc_only,
        });
        spawn_share(
            rt.handle(),
            shared.clone(),
            egui::Context::default(),
            cmd_rx,
        );
        // NOTE: the egui context is provided later via `update`; the manager
        // repaints are driven by shared-state polling plus our repaint timer.
        PakeApp {
            rt: Some(rt),
            shared,
            cmd_tx,
            tab: match (&tab, initial_code.as_ref()) {
                // `pake-ssh --code X` opens pre-filled on the connect tab.
                (_, Some(_)) => GuiTab::Connect,
                (t, None) => *t,
            },
            connect_code: initial_code.unwrap_or_default(),
            connect_status: String::new(),
            settings: initial,
            connect_pqc: true,
            clipboard_error: None,
        }
    }

    fn restart_share(&self) {
        let _ = self.cmd_tx.send(GuiCmd::StartShare {
            backend: self.settings.backend,
            no_relay: self.settings.no_relay,
            require_consent: self.settings.require_consent,
            pqc_only: self.settings.pqc_only,
        });
    }

    fn stop_share(&self) {
        let _ = self.cmd_tx.send(GuiCmd::StopShare);
    }

    fn copy_to_clipboard(&mut self, text: &str) {
        match arboard::Clipboard::new().and_then(|mut c| c.set_text(text.to_string())) {
            Ok(()) => self.clipboard_error = None,
            Err(e) => self.clipboard_error = Some(e.to_string()),
        }
    }
}

impl eframe::App for PakeApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Keep the UI live (timers + background events arrive out-of-band).
        ui.ctx().request_repaint_after(Duration::from_millis(250));

        self.shared_tab(ui);

        match self.tab {
            GuiTab::Share => self.share_tab(ui),
            GuiTab::Connect => self.connect_tab(ui),
        }

        self.consent_modal(ui.ctx());
    }
}

impl PakeApp {
    fn shared_tab(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("header").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading("pake-ssh");
                let state = self.shared.get();
                let (color, label) = status_paint(&state);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.colored_label(color, format!("● {label}"));
                });
            });
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                let share = ui.selectable_label(self.tab == GuiTab::Share, "Share This Computer");
                if share.clicked() {
                    self.tab = GuiTab::Share;
                }
                let connect = ui.selectable_label(self.tab == GuiTab::Connect, "Connect to Peer");
                if connect.clicked() {
                    self.tab = GuiTab::Connect;
                }
            });
            ui.add_space(4.0);
        });
    }

    fn share_tab(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui, |ui| {
            let state = self.shared.get();
            match state {
                ShareState::Starting => {
                    ui.add_space(80.0);
                    ui.vertical_centered(|ui| {
                        ui.spinner();
                        ui.label("Connecting to signaling relays…");
                    });
                }
                ShareState::Sharing {
                    code,
                    user,
                    backend,
                    expires_at,
                } => {
                    ui.add_space(10.0);
                    ui.label("Give this one-time code to your helper:");
                    ui.add_space(8.0);
                    egui::Frame::default()
                        .fill(ui.visuals().faint_bg_color)
                        .inner_margin(egui::Margin::same(14))
                        .corner_radius(8)
                        .show(ui, |ui| {
                            ui.vertical_centered(|ui| {
                                let parts: Vec<&str> = code.split('-').collect();
                                ui.label(
                                    egui::RichText::new(parts.join(" - "))
                                        .size(24.0)
                                        .monospace()
                                        .strong(),
                                );
                                ui.add_space(8.0);
                                ui.horizontal(|ui| {
                                    if ui
                                        .button("📋 Copy Code")
                                        .on_hover_text("Copy the PAKE code")
                                        .clicked()
                                    {
                                        self.copy_to_clipboard(&code);
                                    }
                                    if ui.button("↻ New Code").clicked() {
                                        self.restart_share();
                                    }
                                });
                            });
                        });
                    ui.add_space(8.0);
                    if let Some(err) = &self.clipboard_error {
                        ui.colored_label(
                            egui::Color32::RED,
                            format!("clipboard unavailable: {err}\ncopy the code manually"),
                        );
                    }
                    ui.add_space(6.0);
                    ui.label(format!("User Account:  {user} (auto-detected)"));
                    ui.label(format!("SSH Backend:   {backend}"));
                    let remaining = expires_at.saturating_duration_since(Instant::now());
                    ui.label(format!(
                        "Expires in:    {:02}:{:02}",
                        remaining.as_secs() / 60,
                        remaining.as_secs() % 60
                    ));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.colored_label(egui::Color32::GREEN, "●");
                        ui.label("Waiting for incoming connection…");
                    });
                }
                ShareState::AwaitingConsent { peer_user, .. } => {
                    ui.add_space(30.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            egui::RichText::new("A helper authenticated with your code").size(16.0),
                        );
                        ui.label(format!("{peer_user} is waiting for your approval…"));
                        ui.add_space(10.0);
                        ui.label("Answer the consent prompt to continue.");
                    });
                }
                ShareState::Connected { peer_user, since } => {
                    // Live session banner (spec §2.3 item 4): amber header,
                    // live timer and a prominent disconnect kill switch.
                    let elapsed = since.elapsed();
                    egui::Frame::default()
                        .fill(egui::Color32::from_rgb(80, 60, 8))
                        .inner_margin(egui::Margin::same(12))
                        .corner_radius(8)
                        .show(ui, |ui| {
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Connected — {:02}:{:02}:{:02} • {peer_user}",
                                        elapsed.as_secs() / 3600,
                                        (elapsed.as_secs() / 60) % 60,
                                        elapsed.as_secs() % 60,
                                    ))
                                    .color(egui::Color32::LIGHT_YELLOW)
                                    .strong(),
                                );
                            });
                        });
                    ui.add_space(10.0);
                    ui.vertical_centered(|ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new("✕  Disconnect / Kill Session").strong(),
                                )
                                .fill(egui::Color32::DARK_RED),
                            )
                            .clicked()
                        {
                            self.stop_share();
                        }
                    });
                }
                ShareState::Ended { reason, .. } => {
                    ui.add_space(30.0);
                    ui.vertical_centered(|ui| {
                        ui.label(egui::RichText::new("Not sharing").size(16.0));
                        ui.label(reason);
                        ui.add_space(10.0);
                        if ui.button("↻ Share again (new code)").clicked() {
                            self.restart_share();
                        }
                    });
                }
            }

            ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                ui.separator();
                ui.collapsing("⚙ Settings", |ui| {
                    ui.checkbox(&mut self.settings.require_consent, "Require consent prompt");
                    ui.checkbox(
                        &mut self.settings.no_relay,
                        "Strict direct P2P (no relay fallback)",
                    );
                    ui.checkbox(
                        &mut self.settings.pqc_only,
                        "Post-quantum (recommended): 10-word code, ML-KEM",
                    )
                    .on_hover_text(
                        "Off = --no-pqc: 3-word code with classical cryptography, \
                         not resistant to a quantum computer",
                    );
                    egui::ComboBox::from_label("SSH Backend")
                        .selected_text(format!("{:?}", self.settings.backend))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut self.settings.backend,
                                crate::backend::BackendMode::Auto,
                                "Auto",
                            );
                            ui.selectable_value(
                                &mut self.settings.backend,
                                crate::backend::BackendMode::System,
                                "System sshd only",
                            );
                            ui.selectable_value(
                                &mut self.settings.backend,
                                crate::backend::BackendMode::Builtin,
                                "Built-in only",
                            );
                        });
                    if ui.button("Apply (restarts sharing)").clicked() {
                        self.restart_share();
                    }
                });
            });
        });
    }

    fn connect_tab(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_space(10.0);
            ui.label("Enter the one-time code from your helper:");
            ui.add_space(6.0);
            let hint = if self.connect_code.is_empty() {
                "e.g. 4321-amber-falcon-velvet"
            } else {
                ""
            };
            ui.add(
                egui::TextEdit::singleline(&mut self.connect_code)
                    .hint_text(hint)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(ui.available_width()),
            );
            ui.add_space(4.0);
            ui.checkbox(
                &mut self.connect_pqc,
                "Host is post-quantum (default): 10-word code",
            )
            .on_hover_text("Untick only if the host was shared with --no-pqc");
            ui.add_space(8.0);
            if ui
                .add(egui::Button::new(egui::RichText::new("Connect").strong()))
                .clicked()
            {
                match open_terminal_connect(&self.connect_code, self.connect_pqc) {
                    Ok(()) => {
                        self.connect_status =
                            "Terminal opened — the SSH session runs there.".into();
                    }
                    Err(e) => self.connect_status = format!("could not open a terminal: {e}"),
                }
            }
            if !self.connect_status.is_empty() {
                ui.add_space(6.0);
                ui.label(&self.connect_status);
            }
            ui.add_space(12.0);
            ui.separator();
            ui.weak(
                "Connecting spawns `pake-ssh connect <code>` in your terminal \n\
                 emulator; the SSH session is interactive there.",
            );
        });
    }

    fn consent_modal(&mut self, ctx: &egui::Context) {
        // Show the Allow/Reject modal for as long as the query is pending.
        if self.shared.consent.lock().unwrap().is_none() {
            return;
        }
        let shared = &self.shared;
        egui::Window::new("Incoming SSH Session Request")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(320.0);
                let (peer_user, peer_os) = {
                    let guard = shared.consent.lock().unwrap();
                    match guard.as_ref() {
                        Some(p) => (p.peer_user.clone(), p.peer_os.clone()),
                        None => return,
                    }
                };
                ui.label("A helper has authenticated with your one-time PAKE code.");
                ui.label("Connection type: Direct P2P (Encrypted QUIC)");
                ui.add_space(6.0);
                ui.label(format!("helper: {peer_user} ({peer_os})"));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new(
                            egui::RichText::new("Allow Shell Access").strong(),
                        ))
                        .clicked()
                    {
                        if let Some(p) = shared.consent.lock().unwrap().take() {
                            let _ = p.reply.send(true);
                        }
                    }
                    if ui.add(egui::Button::new("Reject")).clicked() {
                        if let Some(p) = shared.consent.lock().unwrap().take() {
                            let _ = p.reply.send(false);
                        }
                    }
                });
            });
    }
}

fn status_paint(state: &ShareState) -> (egui::Color32, &'static str) {
    match state {
        ShareState::Starting => (egui::Color32::GRAY, "Starting"),
        ShareState::Sharing { .. } => (egui::Color32::GREEN, "Ready"),
        ShareState::AwaitingConsent { .. } => (egui::Color32::YELLOW, "Consent pending"),
        ShareState::Connected { .. } => (egui::Color32::LIGHT_GREEN, "Connected"),
        ShareState::Ended { .. } => (egui::Color32::RED, "Stopped"),
    }
}

/// Open the user's native terminal emulator running
/// `pake-ssh connect <code>` (spec §2.3 item 5: the GUI may hand the session
/// to the user's preferred terminal instead of embedding one).
fn open_terminal_connect(code: &str, pqc_only: bool) -> Result<()> {
    let code = crate::code::PakeCode::parse(code).map_err(|e| AppError::Usage(e.to_string()))?;
    if pqc_only {
        code.require_pq()?;
    }
    let code = code.to_string();
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "pake-ssh".into());

    // Candidate terminals in preference order (spec: xdg-terminal-exec /
    // $TERMINAL first).
    let candidates: &[(&str, &[&str])] = &[
        ("$TERMINAL", &[]),
        ("xdg-terminal-exec", &[]),
        ("kitty", &["-e"]),
        ("alacritty", &["-e"]),
        ("wezterm", &["start"]),
        ("foot", &[]),
        ("gnome-terminal", &["--"]),
        ("konsole", &["-e"]),
        ("xfce4-terminal", &["-x"]),
        ("xterm", &["-e"]),
    ];
    for (prog, prefix) in candidates {
        let program = if let Some(stripped) = prog.strip_prefix('$') {
            match std::env::var(stripped) {
                Ok(v) if !v.is_empty() => v,
                _ => continue,
            }
        } else {
            prog.to_string()
        };
        let mut cmd = std::process::Command::new(&program);
        cmd.args(*prefix).arg(&exe).arg("connect");
        if !pqc_only {
            cmd.arg("--no-pqc");
        }
        cmd.arg(&code);
        match cmd.spawn() {
            Ok(_) => return Ok(()),
            Err(_) => continue,
        }
    }
    Err(AppError::Runtime(
        "no terminal emulator found — set $TERMINAL or install xdg-terminal-exec".into(),
    ))
}

#[cfg(test)]
mod runtime_shutdown_tests {
    use super::shutdown_runtime;

    fn small_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime")
    }

    #[test]
    fn shutdown_outside_async_context() {
        shutdown_runtime(small_runtime());
    }

    #[test]
    fn shutdown_inside_async_context_does_not_panic() {
        // This is the exact situation that used to panic when the egui app
        // (and its embedded runtime) was dropped from inside main's block_on.
        let outer = small_runtime();
        outer.block_on(async {
            shutdown_runtime(small_runtime());
        });
    }
}
