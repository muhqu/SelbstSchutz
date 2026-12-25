//! SelbstSchutz – sperrt für ausgewählte Windows-Konten das Starten von
//! heruntergeladenen Programmen (AppLocker über die MDM-WMI-Bridge, läuft
//! auch unter Windows 11 Home).
//!
//! Oberfläche: native Windows-Steuerelemente (Win32 über native-windows-gui).
//! Windows zeichnet sie selbst – keine Grafikkarte, kein OpenGL/DirectX nötig.
//! Läuft daher in jeder VM, per Remotedesktop und auf jedem PC.
//!
//! Das Programm verlangt Administratorrechte (Manifest). In einem Standardkonto
//! gestartet, fragt Windows nach deinem Admin-Passwort; danach läuft das Tool
//! als dein Konto, erkennt aber, wer am Bildschirm angemeldet ist.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(windows)]
fn main() {
    gui::run();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("SelbstSchutz läuft nur unter Windows.");
}

#[cfg(windows)]
mod banner;
#[cfg(windows)]
mod dpi;

#[cfg(windows)]
mod gui {
    use crate::{banner, dpi};
    use native_windows_gui as nwg;
    use selbstschutz::events::EventGroup;
    use selbstschutz::policy::{self, AllowRule, Collection, Config, ExceptionKind, Mode};
    use selbstschutz::system::{self, LocalUser};
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::mpsc::{channel, Receiver, Sender};

    // ------------------------------------------------------------------
    // Zustand
    // ------------------------------------------------------------------

    enum JobResult {
        Users(Result<Vec<LocalUser>, String>),
        Service(String),
        /// Ergebnis von Anwenden (Some(Modus)) oder Entfernen (None).
        Applied(Result<String, String>, Option<Mode>),
        Events(Result<Vec<EventGroup>, String>),
        LogsCleared(Result<(), String>),
    }

    struct State {
        cfg: Config,
        users: Vec<LocalUser>,
        groups: Vec<EventGroup>,
        /// Zeile in der Audit-Liste -> Index in `groups`.
        visible: Vec<usize>,
        service: String,
        busy: u32,
        dirty: bool,
        pending_apply: bool,
    }

    #[derive(Default)]
    struct Controls {
        window: nwg::Window,
        notice: nwg::Notice,
        status: nwg::StatusBar,
        banner: nwg::ImageFrame,
        /// false, falls der Banner nicht geladen werden konnte (dann ohne Banner weiter).
        has_banner: bool,
        header: nwg::Label,
        tabs: nwg::TabsContainer,
        tab_overview: nwg::Tab,
        tab_accounts: nwg::Tab,
        tab_exceptions: nwg::Tab,
        tab_audit: nwg::Tab,

        // Übersicht
        ov_steps: nwg::Label,
        btn_audit: nwg::Button,
        btn_enforce: nwg::Button,
        btn_remove: nwg::Button,
        chk_lolbins: nwg::CheckBox,
        chk_autoapply: nwg::CheckBox,
        ov_info: nwg::Label,

        // Konten
        lv_users: nwg::ListView,
        btn_restrict: nwg::Button,
        btn_unrestrict: nwg::Button,
        btn_reload_users: nwg::Button,

        // Ausnahmen
        lv_exc: nwg::ListView,
        btn_exc_remove: nwg::Button,
        btn_presets: nwg::Button,
        lbl_path: nwg::Label,
        txt_path_label: nwg::TextInput,
        txt_path: nwg::TextInput,
        rb_exe: nwg::RadioButton,
        rb_script: nwg::RadioButton,
        rb_msi: nwg::RadioButton,
        btn_path_add: nwg::Button,

        // Audit
        chk_only_session: nwg::CheckBox,
        chk_hide_covered: nwg::CheckBox,
        btn_refresh: nwg::Button,
        btn_clear: nwg::Button,
        lv_audit: nwg::ListView,
        btn_allow_pub: nwg::Button,
        btn_allow_pub_all: nwg::Button,
        btn_allow_hash: nwg::Button,
        lbl_audit_hint: nwg::Label,
    }

    /// Gewünschte Fenstergröße (Innenfläche) bei 100 % Zoom.
    const WINDOW_SIZE: (i32, i32) = (1060, 780);

    const USER_COLUMNS: &[(&str, i32)] = &[("Konto", 220), ("Eingeschränkt", 110), ("Typ", 120), ("Hinweis", 420)];
    const EXC_COLUMNS: &[(&str, i32)] = &[("Art", 100), ("Bezeichnung", 260), ("Regel", 560)];
    const AUDIT_COLUMNS: &[(&str, i32)] = &[
        ("Zuletzt", 135),
        ("Anz.", 45),
        ("Konto", 110),
        ("Status", 110),
        ("Datei", 170),
        ("Art", 75),
        ("Herausgeber", 210),
        ("Produkt / Version", 170),
        ("Pfad", 400),
    ];

    struct App {
        c: Controls,
        /// Normale und fette Schrift, passend zum aktuellen Zoomfaktor.
        fonts: RefCell<(nwg::Font, nwg::Font)>,
        state: RefCell<State>,
        tx: Sender<JobResult>,
        rx: Receiver<JobResult>,
    }

    // ------------------------------------------------------------------
    // Start
    // ------------------------------------------------------------------

    pub fn run() {
        std::panic::set_hook(Box::new(|info| report_fatal(&format!("Unerwarteter Programmfehler:\n\n{}", info))));

        if let Err(e) = nwg::init() {
            report_fatal(&format!("Windows-Steuerelemente konnten nicht initialisiert werden: {:?}", e));
            return;
        }

        let mut c = Controls::default();
        if let Err(e) = build_controls(&mut c) {
            report_fatal(&format!("Die Oberfläche konnte nicht erstellt werden: {:?}", e));
            return;
        }

        let (tx, rx) = channel();
        let fonts = match build_fonts() {
            Ok(f) => f,
            Err(e) => {
                report_fatal(&format!("Die Schrift konnte nicht geladen werden: {:?}", e));
                return;
            }
        };
        let app = Rc::new(App {
            c,
            fonts: RefCell::new(fonts),
            state: RefCell::new(State {
                cfg: system::load_config(),
                users: Vec::new(),
                groups: Vec::new(),
                visible: Vec::new(),
                service: "…".into(),
                busy: 0,
                dirty: false,
                pending_apply: false,
            }),
            tx,
            rx,
        });

        let weak = Rc::downgrade(&app);
        let handler = nwg::full_bind_event_handler(&app.c.window.handle, move |evt, _data, handle| {
            if let Some(app) = weak.upgrade() {
                app.on_event(evt, &handle);
            }
        });

        // Anderer Monitor oder geänderter Zoomfaktor
        let weak = Rc::downgrade(&app);
        let dpi_handler = nwg::bind_raw_event_handler(&app.c.window.handle, 0x10002, move |hwnd, msg, w, l| {
            if msg != dpi::WM_DPICHANGED {
                return None;
            }
            if let Some(app) = weak.upgrade() {
                app.on_dpi_changed((w & 0xFFFF) as i32, hwnd as _, l);
            }
            Some(0)
        });

        app.apply_fonts();
        app.layout();
        app.refresh_all_views();
        app.c.window.set_visible(true);
        app.refresh_users();
        app.refresh_service();
        app.refresh_events();

        nwg::dispatch_thread_events();
        nwg::unbind_event_handler(&handler);
        if let Ok(h) = dpi_handler {
            let _ = nwg::unbind_raw_event_handler(&h);
        }
    }

    fn build_controls(c: &mut Controls) -> Result<(), nwg::NwgError> {
        nwg::Window::builder()
            .flags(nwg::WindowFlags::MAIN_WINDOW)
            .size(WINDOW_SIZE)
            .title("SelbstSchutz")
            .build(&mut c.window)?;
        // Sichtbar wird das Fenster erst, wenn alles in der richtigen Größe angeordnet ist.
        if let Some(hwnd) = c.window.handle.hwnd() {
            nwg::set_dpi(dpi::for_window(hwnd as _));
            dpi::center_window(hwnd as _, WINDOW_SIZE);
        }
        nwg::Notice::builder().parent(&c.window).build(&mut c.notice)?;
        nwg::StatusBar::builder().parent(&c.window).text("Bereit").build(&mut c.status)?;

        nwg::ImageFrame::builder()
            .parent(&c.window)
            .position((0, 0))
            .size((1060, banner::height_for(1060)))
            .build(&mut c.banner)?;
        c.has_banner = banner::attach(&c.banner).is_ok();
        c.banner.set_visible(c.has_banner);

        nwg::Label::builder()
            .parent(&c.window)
            .text("SelbstSchutz")
            .position((12, 8))
            .size((1000, 26))
            .build(&mut c.header)?;

        nwg::TabsContainer::builder().parent(&c.window).position((10, 40)).size((1040, 620)).build(&mut c.tabs)?;
        nwg::Tab::builder().text("Übersicht").parent(&c.tabs).build(&mut c.tab_overview)?;
        nwg::Tab::builder().text("Konten").parent(&c.tabs).build(&mut c.tab_accounts)?;
        nwg::Tab::builder().text("Ausnahmen").parent(&c.tabs).build(&mut c.tab_exceptions)?;
        nwg::Tab::builder().text("Audit").parent(&c.tabs).build(&mut c.tab_audit)?;

        // --- Übersicht ---
        let steps = "So gehst du vor:\r\n\
            1. Reiter \"Konten\": das gewünschte Konto auswählen und \"Einschränken\" klicken (es muss ein Standardkonto sein).\r\n\
            2. \"Audit-Modus anwenden\": Es wird nur protokolliert, was blockiert würde. Ein paar Tage normal arbeiten lassen.\r\n\
            3. Reiter \"Audit\": blockierte Programme prüfen und Gewolltes erlauben.\r\n\
            4. \"Scharf schalten\": Ab jetzt starten nur noch installierte Programme und deine Ausnahmen.";
        nwg::Label::builder().parent(&c.tab_overview).text(steps).v_align(nwg::VTextAlign::Top).position((10, 10)).size((1000, 90)).build(&mut c.ov_steps)?;
        nwg::Button::builder().parent(&c.tab_overview).text("Audit-Modus anwenden").position((10, 110)).size((190, 32)).build(&mut c.btn_audit)?;
        nwg::Button::builder().parent(&c.tab_overview).text("Scharf schalten").position((210, 110)).size((190, 32)).build(&mut c.btn_enforce)?;
        nwg::Button::builder().parent(&c.tab_overview).text("Schutz entfernen").position((410, 110)).size((190, 32)).build(&mut c.btn_remove)?;
        nwg::CheckBox::builder()
            .parent(&c.tab_overview)
            .text("Missbrauchte Windows-Bordmittel sperren (mshta, wscript, cscript, regsvr32, MSBuild …)")
            .position((10, 155))
            .size((800, 24))
            .build(&mut c.chk_lolbins)?;
        nwg::CheckBox::builder()
            .parent(&c.tab_overview)
            .text("Neue Freigaben sofort anwenden (praktisch, wenn du direkt im eingeschränkten Konto etwas freigibst)")
            .position((10, 182))
            .size((800, 24))
            .build(&mut c.chk_autoapply)?;
        nwg::Label::builder().parent(&c.tab_overview).text("").v_align(nwg::VTextAlign::Top).position((10, 220)).size((1000, 300)).build(&mut c.ov_info)?;

        // --- Konten ---
        build_list(&c.tab_accounts, &mut c.lv_users)?;
        add_columns(&c.lv_users, USER_COLUMNS);
        nwg::Button::builder().parent(&c.tab_accounts).text("Einschränken").position((10, 500)).size((160, 32)).build(&mut c.btn_restrict)?;
        nwg::Button::builder().parent(&c.tab_accounts).text("Nicht einschränken").position((180, 500)).size((160, 32)).build(&mut c.btn_unrestrict)?;
        nwg::Button::builder().parent(&c.tab_accounts).text("Neu laden").position((350, 500)).size((160, 32)).build(&mut c.btn_reload_users)?;

        // --- Ausnahmen ---
        build_list(&c.tab_exceptions, &mut c.lv_exc)?;
        add_columns(&c.lv_exc, EXC_COLUMNS);
        nwg::Button::builder().parent(&c.tab_exceptions).text("Entfernen").position((10, 400)).size((160, 32)).build(&mut c.btn_exc_remove)?;
        nwg::Button::builder()
            .parent(&c.tab_exceptions)
            .text("Vorlagen ergänzen (Microsoft, Zoom)")
            .position((180, 400))
            .size((300, 32))
            .build(&mut c.btn_presets)?;
        nwg::Label::builder()
            .parent(&c.tab_exceptions)
            .text("Pfadregel (nur für Ordner, in die das eingeschränkte Konto NICHT schreiben kann, z. B. D:\\Software\\*):")
            .position((10, 445))
            .size((900, 22))
            .build(&mut c.lbl_path)?;
        nwg::TextInput::builder()
            .parent(&c.tab_exceptions)
            .placeholder_text(Some("Bezeichnung"))
            .position((10, 470))
            .size((220, 26))
            .build(&mut c.txt_path_label)?;
        nwg::TextInput::builder()
            .parent(&c.tab_exceptions)
            .placeholder_text(Some("Pfad, z. B. D:\\Software\\*"))
            .position((240, 470))
            .size((500, 26))
            .build(&mut c.txt_path)?;
        nwg::Button::builder().parent(&c.tab_exceptions).text("Hinzufügen").position((750, 468)).size((140, 30)).build(&mut c.btn_path_add)?;
        nwg::RadioButton::builder()
            .parent(&c.tab_exceptions)
            .text("Programme")
            .flags(nwg::RadioButtonFlags::VISIBLE | nwg::RadioButtonFlags::GROUP | nwg::RadioButtonFlags::TAB_STOP)
            .check_state(nwg::RadioButtonState::Checked)
            .position((10, 505))
            .size((110, 24))
            .build(&mut c.rb_exe)?;
        nwg::RadioButton::builder().parent(&c.tab_exceptions).text("Skripte").position((130, 505)).size((110, 24)).build(&mut c.rb_script)?;
        nwg::RadioButton::builder().parent(&c.tab_exceptions).text("Installer").position((250, 505)).size((110, 24)).build(&mut c.rb_msi)?;

        // --- Audit ---
        nwg::CheckBox::builder()
            .parent(&c.tab_audit)
            .text("Nur angemeldetes Konto")
            .check_state(nwg::CheckBoxState::Checked)
            .position((10, 10))
            .size((300, 24))
            .build(&mut c.chk_only_session)?;
        nwg::CheckBox::builder()
            .parent(&c.tab_audit)
            .text("Bereits erlaubte ausblenden")
            .check_state(nwg::CheckBoxState::Checked)
            .position((320, 10))
            .size((240, 24))
            .build(&mut c.chk_hide_covered)?;
        nwg::Button::builder().parent(&c.tab_audit).text("Aktualisieren").position((700, 6)).size((140, 30)).build(&mut c.btn_refresh)?;
        nwg::Button::builder().parent(&c.tab_audit).text("Protokoll leeren").position((850, 6)).size((140, 30)).build(&mut c.btn_clear)?;
        build_list(&c.tab_audit, &mut c.lv_audit)?;
        add_columns(&c.lv_audit, AUDIT_COLUMNS);
        nwg::Button::builder()
            .parent(&c.tab_audit)
            .text("Herausgeber + Produkt erlauben")
            .position((10, 480))
            .size((240, 32))
            .build(&mut c.btn_allow_pub)?;
        nwg::Button::builder()
            .parent(&c.tab_audit)
            .text("Herausgeber (alles) erlauben")
            .position((260, 480))
            .size((240, 32))
            .build(&mut c.btn_allow_pub_all)?;
        nwg::Button::builder()
            .parent(&c.tab_audit)
            .text("Nur diese Datei erlauben")
            .position((510, 480))
            .size((240, 32))
            .build(&mut c.btn_allow_hash)?;
        nwg::Label::builder()
            .parent(&c.tab_audit)
            .text(
                "\"Herausgeber + Produkt\" erlaubt signierte Software inkl. künftiger Updates. \"Nur diese Datei\" erlaubt genau diese \
                 Version (Hash). Unbekannte, nicht signierte Dateien aus Downloads lieber nicht erlauben!",
            )
            .v_align(nwg::VTextAlign::Top)
            .position((10, 520))
            .size((1000, 40))
            .build(&mut c.lbl_audit_hint)?;

        Ok(())
    }

    fn build_list(parent: &nwg::Tab, out: &mut nwg::ListView) -> Result<(), nwg::NwgError> {
        nwg::ListView::builder()
            .parent(parent)
            .list_style(nwg::ListViewStyle::Detailed)
            .flags(
                nwg::ListViewFlags::VISIBLE
                    | nwg::ListViewFlags::TAB_STOP
                    | nwg::ListViewFlags::SINGLE_SELECTION
                    | nwg::ListViewFlags::ALWAYS_SHOW_SELECTION,
            )
            .ex_flags(nwg::ListViewExFlags::GRID | nwg::ListViewExFlags::FULL_ROW_SELECT)
            .position((10, 10))
            .size((1000, 400))
            .build(out)
    }

    fn add_columns(lv: &nwg::ListView, cols: &[(&str, i32)]) {
        for (i, (name, width)) in cols.iter().enumerate() {
            lv.insert_column(nwg::InsertListViewColumn {
                index: Some(i as i32),
                fmt: None,
                width: Some(*width),
                text: Some(name.to_string()),
            });
        }
        lv.set_headers_enabled(true);
    }

    /// Setzt die Spalten auf ihre Standardbreite beim aktuellen Zoomfaktor.
    fn scale_columns(lv: &nwg::ListView, cols: &[(&str, i32)]) {
        for (i, (_, width)) in cols.iter().enumerate() {
            lv.set_column_width(i, (f64::from(*width) * nwg::scale_factor()) as isize);
        }
    }

    /// Windows-Standardschrift (9 pt) und fette Kopfzeile. Ohne feste Größe würde
    /// Windows eine Schrift wählen, die nicht mit dem Zoomfaktor wächst.
    fn build_fonts() -> Result<(nwg::Font, nwg::Font), nwg::NwgError> {
        let (mut normal, mut bold) = (nwg::Font::default(), nwg::Font::default());
        nwg::Font::builder().family("Segoe UI").size_absolute(12).weight(400).build(&mut normal)?;
        nwg::Font::builder().family("Segoe UI").size_absolute(14).weight(700).build(&mut bold)?;
        Ok((normal, bold))
    }

    fn fill_list(lv: &nwg::ListView, rows: &[Vec<String>]) {
        let selected = lv.selected_item();
        lv.set_redraw(false);
        lv.clear();
        for row in rows {
            lv.insert_items_row(None, row.as_slice());
        }
        if let Some(i) = selected {
            if i < rows.len() {
                lv.select_item(i, true);
            }
        }
        lv.set_redraw(true);
        lv.invalidate();
    }

    fn is_checked(cb: &nwg::CheckBox) -> bool {
        matches!(cb.check_state(), nwg::CheckBoxState::Checked)
    }

    fn set_checked(cb: &nwg::CheckBox, on: bool) {
        cb.set_check_state(if on { nwg::CheckBoxState::Checked } else { nwg::CheckBoxState::Unchecked });
    }

    fn radio_on(rb: &nwg::RadioButton) -> bool {
        matches!(rb.check_state(), nwg::RadioButtonState::Checked)
    }

    // ------------------------------------------------------------------
    // Ereignisse und Aktionen
    // ------------------------------------------------------------------

    enum AuditAllow {
        PublisherProduct,
        PublisherAll,
        Hash,
    }

    impl App {
        fn on_event(&self, evt: nwg::Event, h: &nwg::ControlHandle) {
            let c = &self.c;
            match evt {
                nwg::Event::OnWindowClose if h == &c.window => nwg::stop_thread_dispatch(),
                nwg::Event::OnResize | nwg::Event::OnWindowMaximize if h == &c.window => self.layout(),
                nwg::Event::OnNotice if h == &c.notice => self.poll(),
                nwg::Event::OnButtonClick => self.on_click(h),
                _ => {}
            }
        }

        fn on_click(&self, h: &nwg::ControlHandle) {
            let c = &self.c;
            if h == &c.btn_audit {
                self.start_apply(Mode::Audit);
            } else if h == &c.btn_enforce {
                if self.confirm(
                    "Scharf schalten?",
                    "Eingeschränkte Konten können danach nur noch installierte Programme und deine Ausnahmen starten.\r\n\r\n\
                     Hast du den Audit-Modus vorher ein paar Tage laufen lassen?",
                ) {
                    self.start_apply(Mode::Enforce);
                }
            } else if h == &c.btn_remove {
                if self.confirm("Schutz entfernen?", "Alle SelbstSchutz-Regeln werden gelöscht. Die Konten sind danach ungeschützt.") {
                    self.spawn("Regeln werden entfernt …", || JobResult::Applied(system::remove(), None));
                }
            } else if h == &c.chk_lolbins {
                let on = is_checked(&c.chk_lolbins);
                self.state.borrow_mut().cfg.block_lolbins = on;
                self.changed();
            } else if h == &c.chk_autoapply {
                let on = is_checked(&c.chk_autoapply);
                self.state.borrow_mut().cfg.auto_apply = on;
                self.save();
            } else if h == &c.btn_restrict {
                self.set_selected_user_restricted(true);
            } else if h == &c.btn_unrestrict {
                self.set_selected_user_restricted(false);
            } else if h == &c.btn_reload_users {
                self.refresh_users();
            } else if h == &c.btn_exc_remove {
                self.remove_selected_exception();
            } else if h == &c.btn_presets {
                let added = {
                    let mut s = self.state.borrow_mut();
                    policy::presets().into_iter().filter(|p| s.cfg.add_exception(p.clone())).count()
                };
                self.status_ok(&format!("{} Vorlage(n) ergänzt.", added));
                if added > 0 {
                    self.changed();
                }
            } else if h == &c.btn_path_add {
                self.add_path_rule();
            } else if h == &c.chk_only_session || h == &c.chk_hide_covered {
                self.refresh_audit_view();
            } else if h == &c.btn_refresh {
                self.refresh_events();
            } else if h == &c.btn_clear {
                if self.confirm("Protokoll leeren?", "Alle AppLocker-Ereignisse werden gelöscht.") {
                    self.spawn("Protokoll wird geleert …", || JobResult::LogsCleared(system::clear_logs()));
                }
            } else if h == &c.btn_allow_pub {
                self.allow_from_audit(AuditAllow::PublisherProduct);
            } else if h == &c.btn_allow_pub_all {
                self.allow_from_audit(AuditAllow::PublisherAll);
            } else if h == &c.btn_allow_hash {
                self.allow_from_audit(AuditAllow::Hash);
            }
        }

        fn confirm(&self, title: &str, text: &str) -> bool {
            let params = nwg::MessageParams {
                title,
                content: text,
                buttons: nwg::MessageButtons::YesNo,
                icons: nwg::MessageIcons::Question,
            };
            nwg::modal_message(&self.c.window, &params) == nwg::MessageChoice::Yes
        }

        fn error(&self, text: &str) {
            self.status_err(text);
            let _ = nwg::modal_error_message(&self.c.window, "SelbstSchutz", text);
        }

        fn status_ok(&self, text: &str) {
            self.c.status.set_text(0, text);
        }

        fn status_err(&self, text: &str) {
            self.c.status.set_text(0, &format!("Fehler: {}", text.replace(['\r', '\n'], " ")));
        }

        // ---------- Hintergrundaufgaben ----------

        fn spawn(&self, label: &str, f: impl FnOnce() -> JobResult + Send + 'static) {
            self.state.borrow_mut().busy += 1;
            self.status_ok(label);
            self.update_buttons();
            let tx = self.tx.clone();
            let sender = self.c.notice.sender();
            std::thread::spawn(move || {
                let _ = tx.send(f());
                sender.notice();
            });
        }

        fn refresh_users(&self) {
            self.spawn("Konten werden geladen …", || JobResult::Users(system::list_users()));
        }

        fn refresh_service(&self) {
            self.spawn("Dienststatus wird geprüft …", || JobResult::Service(system::service_status()));
        }

        fn refresh_events(&self) {
            self.spawn("Ereignisprotokoll wird gelesen …", || JobResult::Events(system::read_events()));
        }

        fn start_apply(&self, mode: Mode) {
            let (cfg, users) = {
                let s = self.state.borrow();
                (s.cfg.clone(), s.users.clone())
            };
            if let Err(e) = system::validate(&cfg, &users) {
                self.error(&e);
                return;
            }
            self.spawn("Regeln werden als SYSTEM angewendet …", move || {
                JobResult::Applied(system::apply(&cfg, &users, mode), Some(mode))
            });
        }

        fn poll(&self) {
            while let Ok(job) = self.rx.try_recv() {
                {
                    let mut s = self.state.borrow_mut();
                    s.busy = s.busy.saturating_sub(1);
                }
                match job {
                    JobResult::Users(Ok(users)) => {
                        let suggestion = {
                            let mut s = self.state.borrow_mut();
                            let mut msg = None;
                            if s.cfg.restricted_sids.is_empty() {
                                if let Some(u) = users.iter().find(|u| u.is_session_user && !u.is_tool_user && !u.is_admin) {
                                    s.cfg.set_restricted(&u.sid, true);
                                    s.dirty = true;
                                    msg = Some(format!(
                                        "Vorschlag: Konto \"{}\" einschränken. Bitte im Reiter \"Konten\" prüfen.",
                                        u.name
                                    ));
                                }
                            }
                            s.users = users;
                            msg
                        };
                        if let Some(m) = suggestion {
                            self.save();
                            self.status_ok(&m);
                        } else {
                            self.status_ok("Bereit");
                        }
                    }
                    JobResult::Users(Err(e)) => self.status_err(&format!("Konten: {}", e)),
                    JobResult::Service(sv) => self.state.borrow_mut().service = sv,
                    JobResult::Applied(Ok(msg), mode) => {
                        {
                            let mut s = self.state.borrow_mut();
                            s.cfg.applied = mode;
                            s.dirty = false;
                        }
                        self.save();
                        self.status_ok(&msg);
                        self.refresh_service();
                    }
                    JobResult::Applied(Err(e), _) => self.error(&e),
                    JobResult::Events(Ok(groups)) => {
                        self.state.borrow_mut().groups = groups;
                        self.status_ok("Ereignisprotokoll aktualisiert.");
                    }
                    JobResult::Events(Err(e)) => self.status_err(&format!("Ereignisprotokoll: {}", e)),
                    JobResult::LogsCleared(Ok(())) => {
                        self.state.borrow_mut().groups.clear();
                        self.status_ok("Ereignisprotokolle geleert.");
                    }
                    JobResult::LogsCleared(Err(e)) => self.error(&e),
                }
            }
            self.refresh_all_views();
            self.try_pending_apply();
        }

        fn try_pending_apply(&self) {
            let mode = {
                let mut s = self.state.borrow_mut();
                if s.pending_apply && s.busy == 0 {
                    s.pending_apply = false;
                    s.cfg.applied
                } else {
                    None
                }
            };
            if let Some(m) = mode {
                self.start_apply(m);
            }
        }

        fn save(&self) {
            let result = {
                let s = self.state.borrow();
                system::save_config(&s.cfg)
            };
            if let Err(e) = result {
                self.status_err(&e);
            }
        }

        /// Nach jeder Änderung an Konten/Ausnahmen/Einstellungen.
        fn changed(&self) {
            {
                let mut s = self.state.borrow_mut();
                s.dirty = true;
                if s.cfg.auto_apply && s.cfg.applied.is_some() {
                    s.pending_apply = true;
                }
            }
            self.save();
            self.refresh_all_views();
            self.try_pending_apply();
        }

        // ---------- Konten ----------

        fn set_selected_user_restricted(&self, restrict: bool) {
            let Some(row) = self.c.lv_users.selected_item() else {
                self.status_err("Bitte zuerst ein Konto in der Liste auswählen.");
                return;
            };
            let Some(user) = self.state.borrow().users.get(row).cloned() else { return };
            if restrict && user.is_tool_user {
                self.error("Das Konto, unter dem das Tool läuft (deins), kann nicht eingeschränkt werden.");
                return;
            }
            if restrict
                && user.is_admin
                && !self.confirm(
                    "Administrator einschränken?",
                    &format!(
                        "\"{}\" ist Administrator. Admins können die Sperre per Rechteerhöhung umgehen.\r\n\r\n\
                         Besser: das Konto in den Windows-Einstellungen zum Standardkonto machen.\r\n\r\nTrotzdem einschränken?",
                        user.name
                    ),
                )
            {
                return;
            }
            self.state.borrow_mut().cfg.set_restricted(&user.sid, restrict);
            self.status_ok(&format!(
                "Konto \"{}\" wird {}eingeschränkt.",
                user.name,
                if restrict { "" } else { "nicht mehr " }
            ));
            self.changed();
        }

        // ---------- Ausnahmen ----------

        fn remove_selected_exception(&self) {
            let Some(row) = self.c.lv_exc.selected_item() else {
                self.status_err("Bitte zuerst eine Ausnahme in der Liste auswählen.");
                return;
            };
            let removed = {
                let mut s = self.state.borrow_mut();
                if row < s.cfg.exceptions.len() {
                    Some(s.cfg.exceptions.remove(row))
                } else {
                    None
                }
            };
            if let Some(r) = removed {
                self.status_ok(&format!("Ausnahme \"{}\" entfernt.", r.label));
                self.changed();
            }
        }

        fn add_path_rule(&self) {
            let path = self.c.txt_path.text().trim().to_string();
            if path.is_empty() {
                self.status_err("Bitte einen Pfad eingeben.");
                return;
            }
            let upper = path.to_uppercase();
            if upper == "*" || upper.contains("\\USERS\\") || upper.contains("%OSDRIVE%\\USERS") || upper.contains("APPDATA") || upper.contains("DOWNLOADS")
            {
                self.error("Dieser Pfad liegt im Benutzerbereich. Eine Pfadregel dort würde den Schutz aushebeln.");
                return;
            }
            let collection = if radio_on(&self.c.rb_script) {
                Collection::Script
            } else if radio_on(&self.c.rb_msi) {
                Collection::Msi
            } else {
                Collection::Exe
            };
            let label_text = self.c.txt_path_label.text().trim().to_string();
            let label = if label_text.is_empty() { path.clone() } else { label_text };
            let added = self
                .state
                .borrow_mut()
                .cfg
                .add_exception(AllowRule { label, collection, kind: ExceptionKind::Path { path } });
            if added {
                self.c.txt_path.set_text("");
                self.c.txt_path_label.set_text("");
                self.status_ok("Pfadregel hinzugefügt.");
                self.changed();
            } else {
                self.status_ok("Diese Pfadregel gibt es schon.");
            }
        }

        // ---------- Audit ----------

        fn allow_from_audit(&self, how: AuditAllow) {
            let group = {
                let s = self.state.borrow();
                self.c
                    .lv_audit
                    .selected_item()
                    .and_then(|row| s.visible.get(row).copied())
                    .and_then(|i| s.groups.get(i).cloned())
            };
            let Some(g) = group else {
                self.status_err("Bitte zuerst einen Eintrag in der Liste auswählen.");
                return;
            };
            let rule = match how {
                AuditAllow::Hash => {
                    if g.hash.is_empty() {
                        self.error("Die Datei wurde nicht gefunden oder ist nicht lesbar, daher lässt sich kein Hash berechnen. \
                             Wurde sie gelöscht oder verschoben? Dann bitte erneut starten lassen und hier \"Aktualisieren\" klicken.");
                        return;
                    }
                    AllowRule {
                        label: g.file_name(),
                        collection: g.collection,
                        kind: ExceptionKind::Hash { hash: g.hash.clone(), file_name: g.file_name(), file_len: system::file_len(&g.path) },
                    }
                }
                AuditAllow::PublisherProduct | AuditAllow::PublisherAll => {
                    let Some(f) = g.fqbn.clone() else {
                        self.error("Diese Datei ist nicht signiert. Möglich ist nur \"Nur diese Datei erlauben\".");
                        return;
                    };
                    let block_lolbins = self.state.borrow().cfg.block_lolbins;
                    if g.collection == Collection::Exe && block_lolbins && policy::is_microsoft_lolbin(&f.publisher, &f.binary) {
                        self.error("Dieses Windows-Bordmittel wird oft missbraucht und bleibt trotz Microsoft-Freigabe gesperrt. Möglich ist nur \"Nur diese Datei erlauben\".");
                        return;
                    }
                    let all = matches!(how, AuditAllow::PublisherAll) || f.product.trim().is_empty();
                    if all
                        && (g.collection == Collection::Script || !block_lolbins)
                        && f.publisher.to_uppercase().contains("MICROSOFT")
                        && !self.confirm(
                            "Wirklich alles von Microsoft erlauben?",
                            "Das würde jedes von Microsoft signierte Programm erlauben – auch Werkzeuge, die Angreifer missbrauchen. \
                             Besser: \"Herausgeber + Produkt\".\r\n\r\nTrotzdem fortfahren?",
                        )
                    {
                        return;
                    }
                    let product = if all { "*".to_string() } else { f.product.clone() };
                    let label = if all {
                        policy::short_publisher(&f.publisher)
                    } else {
                        format!("{} ({})", f.product, policy::short_publisher(&f.publisher))
                    };
                    AllowRule { label, collection: g.collection, kind: ExceptionKind::Publisher { publisher: f.publisher, product } }
                }
            };
            let desc = rule.describe();
            let added = self.state.borrow_mut().cfg.add_exception(rule);
            if added {
                self.status_ok(&format!("Erlaubt: {}", desc));
                self.changed();
            } else {
                self.status_ok("Diese Ausnahme gibt es schon.");
            }
        }

        // ---------- Anzeige ----------

        fn refresh_all_views(&self) {
            self.refresh_header();
            self.refresh_overview();
            self.refresh_users_view();
            self.refresh_exceptions_view();
            self.refresh_audit_view();
            self.update_buttons();
        }

        fn update_buttons(&self) {
            let idle = self.state.borrow().busy == 0;
            let applied = self.state.borrow().cfg.applied.is_some();
            let c = &self.c;
            c.btn_audit.set_enabled(idle);
            c.btn_enforce.set_enabled(idle);
            c.btn_remove.set_enabled(idle && applied);
            c.btn_reload_users.set_enabled(idle);
            c.btn_refresh.set_enabled(idle);
            c.btn_clear.set_enabled(idle);
        }

        fn refresh_header(&self) {
            let text = {
                let s = self.state.borrow();
                let mode = match s.cfg.applied {
                    None => "Schutz: AUS",
                    Some(Mode::Audit) => "Schutz: Audit-Modus",
                    Some(Mode::Enforce) => "Schutz: AKTIV",
                };
                let mut parts = vec![mode.to_string(), format!("Dienst AppIDSvc: {}", s.service)];
                if let Some(u) = s.users.iter().find(|u| u.is_session_user) {
                    parts.push(format!("Angemeldet: {}", u.name));
                }
                if let Some(u) = s.users.iter().find(|u| u.is_tool_user) {
                    parts.push(format!("Tool läuft als: {}", u.name));
                }
                if s.dirty && s.cfg.applied.is_some() {
                    parts.push("Änderungen noch nicht angewendet!".to_string());
                }
                parts.join("   |   ")
            };
            self.c.header.set_text(&text);
        }

        fn refresh_overview(&self) {
            let (lolbins, autoapply, info) = {
                let s = self.state.borrow();
                let mut lines = vec![format!(
                    "Aktueller Modus: {}",
                    s.cfg.applied.map(|m| m.label()).unwrap_or("kein Schutz aktiv")
                )];
                let restricted: Vec<String> =
                    s.users.iter().filter(|u| s.cfg.is_restricted(&u.sid)).map(|u| u.name.clone()).collect();
                lines.push(format!(
                    "Eingeschränkte Konten: {}",
                    if restricted.is_empty() { "noch keine".to_string() } else { restricted.join(", ") }
                ));
                lines.push(format!("Ausnahmen: {}", s.cfg.exceptions.len()));
                let admins: Vec<String> = s
                    .users
                    .iter()
                    .filter(|u| u.is_admin && s.cfg.is_restricted(&u.sid))
                    .map(|u| u.name.clone())
                    .collect();
                if !admins.is_empty() {
                    lines.push(String::new());
                    lines.push(format!(
                        "ACHTUNG: {} ist Administrator und kann die Sperre umgehen. Bitte zum Standardkonto machen \
                         (Einstellungen > Konten > Andere Benutzer).",
                        admins.join(", ")
                    ));
                }
                if s.dirty && s.cfg.applied.is_some() && !s.cfg.auto_apply {
                    lines.push(String::new());
                    lines.push("Es gibt Änderungen, die noch nicht angewendet sind. Zum Anwenden den gewünschten Modus erneut klicken.".into());
                }
                lines.push(String::new());
                lines.push(
                    "Hinweis: Neu angelegte Windows-Konten sind automatisch eingeschränkt, bis du die Regeln erneut anwendest. \
                     Administratoren sind nie eingeschränkt."
                        .into(),
                );
                (s.cfg.block_lolbins, s.cfg.auto_apply, lines.join("\r\n"))
            };
            set_checked(&self.c.chk_lolbins, lolbins);
            set_checked(&self.c.chk_autoapply, autoapply);
            self.c.ov_info.set_text(&info);
        }

        fn refresh_users_view(&self) {
            let rows: Vec<Vec<String>> = {
                let s = self.state.borrow();
                s.users
                    .iter()
                    .map(|u| {
                        let mut notes: Vec<&str> = Vec::new();
                        if u.is_tool_user {
                            notes.push("du (Tool läuft unter diesem Konto)");
                        }
                        if u.is_session_user {
                            notes.push("gerade angemeldet");
                        }
                        if !u.enabled {
                            notes.push("deaktiviert");
                        }
                        let restricted = s.cfg.is_restricted(&u.sid);
                        if restricted && u.is_admin {
                            notes.push("ADMIN – Sperre umgehbar!");
                        }
                        vec![
                            u.name.clone(),
                            if restricted { "Ja".into() } else { "Nein".into() },
                            if u.is_admin { "Administrator".into() } else { "Standard".into() },
                            notes.join(", "),
                        ]
                    })
                    .collect()
            };
            fill_list(&self.c.lv_users, &rows);
        }

        fn refresh_exceptions_view(&self) {
            let rows: Vec<Vec<String>> = {
                let s = self.state.borrow();
                s.cfg
                    .exceptions
                    .iter()
                    .map(|r| vec![r.collection.label().to_string(), r.label.clone(), r.describe()])
                    .collect()
            };
            fill_list(&self.c.lv_exc, &rows);
        }

        fn refresh_audit_view(&self) {
            let only_session = is_checked(&self.c.chk_only_session);
            let hide_covered = is_checked(&self.c.chk_hide_covered);
            let (visible, rows, session_name) = {
                let s = self.state.borrow();
                let session = s.users.iter().find(|u| u.is_session_user);
                let session_sid = session.map(|u| u.sid.clone());
                let visible: Vec<usize> = s
                    .groups
                    .iter()
                    .enumerate()
                    .filter(|(_, g)| {
                        if only_session {
                            if let Some(sid) = &session_sid {
                                // Nur filtern, wenn das angemeldete Konto auch eingeschränkt ist.
                                if s.cfg.is_restricted(sid) && !g.user_sid.eq_ignore_ascii_case(sid) {
                                    return false;
                                }
                            }
                        }
                        !(hide_covered && s.cfg.exceptions.iter().any(|r| g.is_covered_by(r)))
                    })
                    .map(|(i, _)| i)
                    .collect();
                let user_name = |sid: &str| {
                    s.users
                        .iter()
                        .find(|u| u.sid.eq_ignore_ascii_case(sid))
                        .map(|u| u.name.clone())
                        .unwrap_or_else(|| sid.to_string())
                };
                let rows: Vec<Vec<String>> = visible
                    .iter()
                    .map(|&i| {
                        let g = &s.groups[i];
                        let (publisher, product) = match &g.fqbn {
                            Some(f) => (policy::short_publisher(&f.publisher), format!("{} {}", f.product, f.version)),
                            None => ("nicht signiert".to_string(), String::new()),
                        };
                        vec![
                            g.last_time.clone(),
                            g.count.to_string(),
                            user_name(&g.user_sid),
                            if g.enforced { "blockiert".into() } else { "würde blockiert".into() },
                            g.file_name(),
                            g.collection.label().to_string(),
                            publisher,
                            product,
                            g.path.clone(),
                        ]
                    })
                    .collect();
                (visible, rows, session.map(|u| u.name.clone()))
            };
            let count = rows.len();
            self.state.borrow_mut().visible = visible;
            fill_list(&self.c.lv_audit, &rows);
            self.c.tab_audit.set_text(&if count > 0 { format!("Audit ({})", count) } else { "Audit".to_string() });
            self.c
                .chk_only_session
                .set_text(&format!("Nur angemeldetes Konto ({})", session_name.unwrap_or_else(|| "?".into())));
        }

        // ---------- Layout ----------

        fn apply_fonts(&self) {
            let fonts = self.fonts.borrow();
            if let Some(hwnd) = self.c.window.handle.hwnd() {
                dpi::set_child_fonts(hwnd as _, fonts.0.handle as _);
            }
            self.c.header.set_font(Some(&fonts.1));
        }

        fn on_dpi_changed(&self, new_dpi: i32, hwnd: dpi::Hwnd, suggested: isize) {
            nwg::set_dpi(new_dpi);
            if let Ok(fonts) = build_fonts() {
                let old = self.fonts.replace(fonts);
                self.apply_fonts();
                dpi::delete_font(old.0.handle as _);
                dpi::delete_font(old.1.handle as _);
            }
            scale_columns(&self.c.lv_users, USER_COLUMNS);
            scale_columns(&self.c.lv_exc, EXC_COLUMNS);
            scale_columns(&self.c.lv_audit, AUDIT_COLUMNS);
            dpi::move_to_suggested(hwnd, suggested);
            self.layout();
        }

        /// Alle Maße gelten für 100 % Zoom, nwg rechnet sie in echte Pixel um.
        fn layout(&self) {
            let c = &self.c;
            let (w, h) = c.window.size();
            let (w, h) = (w as i32, h as i32);
            if w == 0 || h == 0 {
                return; // minimiert
            }
            let status_h = 26;
            // Bei wenig Höhe (kleiner Bildschirm, hoher Zoom) ist der Inhalt wichtiger als der Banner.
            let show_banner = c.has_banner && h >= 540;
            let banner_h = if show_banner { banner::height_for(w) } else { 0 };
            c.banner.set_visible(show_banner);
            c.banner.set_size(w as u32, banner_h as u32);
            c.header.set_position(12, banner_h + 8);
            let tabs_y = banner_h + 40;
            let tabs_w = (w - 20).max(400);
            let tabs_h = (h - tabs_y - status_h - 4).max(300);
            c.header.set_size((w - 24).max(100) as u32, 26);
            c.tabs.set_position(10, tabs_y);
            c.tabs.set_size(tabs_w as u32, tabs_h as u32);

            // Innenfläche eines Reiters, von Windows gemessen
            let (iw, ih) = c.tabs.arrange();
            let full = (iw - 20).max(300) as u32;

            // Immer Position UND Größe setzen: Nach einem Zoomwechsel stimmt sonst beides nicht mehr.
            macro_rules! place {
                ($ctrl:expr, $x:expr, $y:expr, $w:expr, $h:expr) => {
                    $ctrl.set_position($x, $y);
                    $ctrl.set_size(($w) as u32, ($h) as u32);
                };
            }

            // Übersicht
            place!(c.ov_steps, 10, 10, full, 90);
            place!(c.btn_audit, 10, 110, 190, 32);
            place!(c.btn_enforce, 210, 110, 190, 32);
            place!(c.btn_remove, 410, 110, 190, 32);
            place!(c.chk_lolbins, 10, 155, full.min(800), 24);
            place!(c.chk_autoapply, 10, 182, full.min(800), 24);
            place!(c.ov_info, 10, 220, full, (ih - 230).max(60));

            // Konten
            place!(c.lv_users, 10, 10, full, (ih - 62).max(80));
            let by = ih - 42;
            place!(c.btn_restrict, 10, by, 160, 32);
            place!(c.btn_unrestrict, 180, by, 160, 32);
            place!(c.btn_reload_users, 350, by, 160, 32);

            // Ausnahmen
            place!(c.lv_exc, 10, 10, full, (ih - 160).max(80));
            let ey = ih - 140;
            place!(c.btn_exc_remove, 10, ey, 160, 32);
            place!(c.btn_presets, 180, ey, 300, 32);
            place!(c.lbl_path, 10, ey + 44, full, 22);
            place!(c.txt_path_label, 10, ey + 68, 220, 26);
            place!(c.txt_path, 240, ey + 68, (iw - 400).max(100), 26);
            place!(c.btn_path_add, iw - 150, ey + 66, 140, 30);
            place!(c.rb_exe, 10, ey + 102, 110, 24);
            place!(c.rb_script, 130, ey + 102, 110, 24);
            place!(c.rb_msi, 250, ey + 102, 110, 24);

            // Audit: In schmalen Fenstern rutschen die Knöpfe unter die Häkchen.
            let buttons_y = if iw < 870 { 38 } else { 6 };
            let list_y = buttons_y + 36;
            place!(c.chk_only_session, 10, 10, 300, 24);
            place!(c.chk_hide_covered, 320, 10, 240, 24);
            place!(c.btn_refresh, iw - 300, buttons_y, 140, 30);
            place!(c.btn_clear, iw - 150, buttons_y, 140, 30);
            place!(c.lv_audit, 10, list_y, full, (ih - list_y - 96).max(80));
            let ay = ih - 88;
            let bw = ((iw - 40) / 3).clamp(100, 240);
            place!(c.btn_allow_pub, 10, ay, bw, 32);
            place!(c.btn_allow_pub_all, 20 + bw, ay, bw, 32);
            place!(c.btn_allow_hash, 30 + 2 * bw, ay, bw, 32);
            place!(c.lbl_audit_hint, 10, ay + 40, full, 40);
        }
    }

    // ------------------------------------------------------------------
    // Schwere Fehler anzeigen (funktioniert auch, wenn die GUI nicht startet)
    // ------------------------------------------------------------------

    fn report_fatal(msg: &str) {
        eprintln!("{}", msg);
        let log = std::env::temp_dir().join("selbstschutz-fehler.txt");
        let _ = std::fs::write(&log, msg);
        message_box(&format!("{}\n\n(Gespeichert unter {})", msg, log.display()));
    }

    fn message_box(msg: &str) {
        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(hwnd: *mut core::ffi::c_void, text: *const u16, caption: *const u16, utype: u32) -> i32;
        }
        let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
        let (text, caption) = (wide(msg), wide("SelbstSchutz – Fehler"));
        // 0x10 = MB_ICONERROR
        unsafe {
            MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), 0x10);
        }
    }
}
