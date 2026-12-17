#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! Rust Browser — a tiny, HTTPS-only browser shell on the OS web engine.
//! Only ONE page webview is alive at a time; background tabs are just URLs,
//! which keeps RAM use low.

mod config;
mod filter;

use config::Config;
use filter::{Filter, Reason, Verdict};
use serde_json::{json, Value};
use std::{borrow::Cow, cell::Cell, rc::Rc};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy},
    window::WindowBuilder,
};
use wry::{
    dpi::LogicalPosition,
    http::{Request, Response},
    PageLoadEvent, Rect, WebView, WebViewBuilder,
};

const TOOLBAR_H: u32 = 92;
// WebView2 (Windows) serves custom protocols as http://<name>.localhost; others use rb://localhost.
#[cfg(windows)]
const BASE: &str = "http://rb.localhost";
#[cfg(not(windows))]
const BASE: &str = "rb://localhost";
#[cfg(windows)]
const HOME: &str = "http://rb.localhost/home";
#[cfg(not(windows))]
const HOME: &str = "rb://localhost/home";
const TOOLBAR_HTML: &str = include_str!("../ui/toolbar.html");
const HOME_HTML: &str = include_str!("../ui/home.html");

enum UserEvent {
    Ipc(String),
    Navigate(String),
    Title(String),
    Page { url: String, loading: bool },
    Blocked(u32),
    NewTab(String),
}

struct Tab {
    id: u32,
    url: String,
    title: String,
}

fn rect(x: u32, y: u32, w: u32, h: u32) -> Rect {
    Rect {
        position: LogicalPosition::new(x, y).into(),
        size: LogicalSize::new(w, h).into(),
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn blocked_url(reason: Reason, url: &str) -> String {
    let host = url::Url::parse(url).ok().and_then(|u| u.host_str().map(str::to_owned)).unwrap_or_default();
    let h: String = url::form_urlencoded::byte_serialize(host.as_bytes()).collect();
    format!("{BASE}/blocked?r={}&h={h}", reason.code())
}

fn blocked_page(query: &str) -> String {
    let mut r = String::new();
    let mut h = String::new();
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        match &*k {
            "r" => r = v.into_owned(),
            "h" => h = v.into_owned(),
            _ => {}
        }
    }
    let (icon, title, text) = match r.as_str() {
        "adult" => ("🚫", "This site is blocked", "Adult websites are blocked on this browser.".to_string()),
        "restricted" => ("👶", "Not available in Child Safety Mode", "A parent can turn off Child Safety Mode with the PIN.".to_string()),
        "query" => ("👶", "Blocked by Child Safety Mode", "This page or search isn't appropriate for Child Safety Mode.".to_string()),
        "ads" => ("🛡", "Ad or tracker blocked", format!("<b>{}</b> was blocked.", esc(&h))),
        _ => ("🔒", "Only secure sites are allowed", "This browser only opens HTTPS websites.".to_string()),
    };
    format!(
        r#"<!doctype html><meta charset=utf-8><title>Blocked</title><style>
*{{margin:0;box-sizing:border-box}}body{{height:100vh;display:grid;place-items:center;text-align:center;color:#eceef7;font:16px system-ui,"Segoe UI",sans-serif;background:radial-gradient(700px 400px at 50% 0,rgba(255,92,122,.22),transparent 60%),#0b0d13}}
.i{{font-size:64px;margin-bottom:14px}}h1{{font-size:26px;margin-bottom:10px}}p{{color:#8b92ab;margin-bottom:26px}}
a{{display:inline-block;padding:11px 26px;border-radius:24px;text-decoration:none;color:#07101a;font-weight:600;background:linear-gradient(135deg,#7c5cff,#00d4ff)}}</style>
<div><div class=i>{icon}</div><h1>{title}</h1><p>{text}</p><a href="{HOME}">Go to home</a></div>"#
    )
}

/// Turn whatever was typed into a URL: address, or an (HTTPS) search.
fn resolve_input(s: &str) -> String {
    let s = s.trim();
    if s.is_empty() {
        return HOME.into();
    }
    if s.starts_with("https://") || s.starts_with("http://") || s.starts_with("rb://") || s.starts_with("http://rb.localhost") {
        return s.into();
    }
    if !s.contains(' ') && !s.contains("://") && (s.contains('.') || s.starts_with("localhost")) {
        return format!("https://{s}");
    }
    let q: String = url::form_urlencoded::byte_serialize(s.as_bytes()).collect();
    format!("https://duckduckgo.com/?q={q}")
}

fn push_ui(toolbar: &WebView, tabs: &[Tab], active: u32, url: &str, loading: bool, blocked: u32, child: bool) {
    let st = json!({
        "tabs": tabs.iter().map(|t| json!({"id": t.id, "title": t.title, "url": t.url})).collect::<Vec<_>>(),
        "active": active, "url": url, "loading": loading, "blocked": blocked, "child": child
    });
    let _ = toolbar.evaluate_script(&format!("window.ui&&ui.update({st})"));
}

/// Network-level blocking on Linux: compile WebKit content-blocker rules (ads/trackers,
/// plus "upgrade every HTTP sub-resource to HTTPS") and attach them to the page view.
#[cfg(target_os = "linux")]
fn install_native_blocking(content: &WebView, filter: &Filter) {
    use std::{ffi::CString, os::raw::c_void, ptr};
    use webkit2gtk::glib::{self, object::ObjectType, translate::ToGlibPtr};
    use webkit2gtk::WebViewExt;
    use webkit2gtk_sys as ffi;
    use wry::WebViewExtUnix;

    unsafe extern "C" fn done(src: *mut glib::gobject_ffi::GObject, res: *mut webkit2gtk::gio::ffi::GAsyncResult, data: *mut c_void) {
        let ucm = data as *mut ffi::WebKitUserContentManager;
        let mut err = ptr::null_mut();
        let f = ffi::webkit_user_content_filter_store_save_finish(src as *mut ffi::WebKitUserContentFilterStore, res, &mut err);
        if f.is_null() {
            eprintln!("note: a native content filter could not be installed (older WebKitGTK?)");
            if !err.is_null() {
                glib::ffi::g_error_free(err);
            }
        } else {
            ffi::webkit_user_content_manager_add_filter(ucm, f);
            ffi::webkit_user_content_filter_unref(f);
        }
        glib::gobject_ffi::g_object_unref(ucm as *mut _);
    }

    let wv = content.webview();
    let Some(ucm) = wv.user_content_manager() else { return };
    let dir = config::dir().join("cache");
    let _ = std::fs::create_dir_all(&dir);
    let Ok(cdir) = CString::new(dir.to_string_lossy().as_bytes()) else { return };
    let (ads, https) = filter.webkit_rules();
    unsafe {
        // The store is intentionally kept alive for the lifetime of the process.
        let store = ffi::webkit_user_content_filter_store_new(cdir.as_ptr());
        for (id, json) in [("rb-ads", ads), ("rb-https", https)] {
            let cid = CString::new(id).unwrap();
            let bytes = glib::Bytes::from_owned(json.into_bytes());
            let ucm_ptr = ucm.as_ptr();
            glib::gobject_ffi::g_object_ref(ucm_ptr as *mut _);
            ffi::webkit_user_content_filter_store_save(
                store,
                cid.as_ptr(),
                bytes.to_glib_none().0,
                ptr::null_mut(),
                Some(done),
                ucm_ptr as *mut c_void,
            );
        }
    }
}

fn main() -> wry::Result<()> {
    let private = std::env::args().any(|a| a == "--private");
    let mut cfg = Config::load();
    let filter = Rc::new(Filter::load());
    let child = Rc::new(Cell::new(cfg.child_mode));
    let loading = Rc::new(Cell::new(false));

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy: EventLoopProxy<UserEvent> = event_loop.create_proxy();
    let window = WindowBuilder::new()
        .with_title("Rust Browser")
        .with_inner_size(LogicalSize::new(1280.0, 820.0))
        .with_min_inner_size(LogicalSize::new(640.0, 420.0))
        .build(&event_loop)
        .expect("window");

    #[cfg(target_os = "linux")]
    let fixed = {
        use gtk::prelude::*;
        use tao::platform::unix::WindowExtUnix;
        let fixed = gtk::Fixed::new();
        window.default_vbox().expect("vbox").pack_start(&fixed, true, true, 0);
        fixed.show_all();
        fixed
    };
    let builder = || {
        #[cfg(not(target_os = "linux"))]
        {
            WebViewBuilder::new_as_child(&window)
        }
        #[cfg(target_os = "linux")]
        {
            use wry::WebViewBuilderExtUnix;
            WebViewBuilder::new_gtk(&fixed)
        }
    };

    let size = window.inner_size().to_logical::<u32>(window.scale_factor());

    // ---- Toolbar (our own UI, rendered as a tiny local web page) ----
    let p = proxy.clone();
    let toolbar = builder()
        .with_bounds(rect(0, 0, size.width, TOOLBAR_H))
        .with_html(TOOLBAR_HTML)
        .with_devtools(false)
        .with_ipc_handler(move |req| {
            let _ = p.send_event(UserEvent::Ipc(req.body().clone()));
        })
        .build()?;

    // ---- Page view ----
    let (nf, nc, np, nl) = (filter.clone(), child.clone(), proxy.clone(), loading.clone());
    let (pp, pt, pb, pw) = (proxy.clone(), proxy.clone(), proxy.clone(), proxy.clone());
    let dc = child.clone();
    let content = builder()
        .with_bounds(rect(0, TOOLBAR_H, size.width, size.height.saturating_sub(TOOLBAR_H)))
        .with_url(HOME)
        .with_initialization_script(&filter::init_script_with_css(&filter))
        .with_autoplay(false)
        .with_incognito(private)
        .with_devtools(false)
        .with_custom_protocol("rb".into(), |req: Request<Vec<u8>>| {
            let (body, mime) = match req.uri().path() {
                "/home" => (HOME_HTML.to_string(), "text/html"),
                "/blocked" => (blocked_page(req.uri().query().unwrap_or("")), "text/html"),
                _ => (String::new(), "text/plain"),
            };
            Response::builder()
                .header("Content-Type", mime)
                .header(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action https://duckduckgo.com",
                )
                .body(Cow::Owned(body.into_bytes()))
                .unwrap()
        })
        .with_navigation_handler(move |url| match nf.check(&url, nc.get()) {
            Verdict::Allow => true,
            Verdict::Redirect(u) => {
                // While a page is still loading, this is almost certainly an embedded
                // frame, not a user navigation: drop it instead of hijacking the tab.
                if !nl.get() {
                    let _ = np.send_event(UserEvent::Navigate(u));
                }
                false
            }
            Verdict::Block(Reason::Ads) => false,
            Verdict::Block(r) => {
                let _ = np.send_event(UserEvent::Navigate(blocked_url(r, &url)));
                false
            }
        })
        .with_new_window_req_handler(move |url| {
            let _ = pw.send_event(UserEvent::NewTab(url));
            false
        })
        .with_on_page_load_handler({
            let l = loading.clone();
            move |ev, url| {
                let started = matches!(ev, PageLoadEvent::Started);
                l.set(started);
                let _ = pp.send_event(UserEvent::Page { url, loading: started });
            }
        })
        .with_document_title_changed_handler(move |t| {
            let _ = pt.send_event(UserEvent::Title(t));
        })
        .with_ipc_handler(move |req| {
            if let Some(n) = req.body().strip_prefix('b').and_then(|s| s.parse::<u32>().ok()) {
                let _ = pb.send_event(UserEvent::Blocked(n.min(200)));
            }
        })
        // Downloads: HTTPS (or blob:) sources only, and never in Child Safety Mode.
        .with_download_started_handler(move |url, _dest| {
            (url.starts_with("https://") || url.starts_with("blob:")) && !dc.get()
        })
        .build()?;

    #[cfg(target_os = "linux")]
    install_native_blocking(&content, &filter);

    let mut tabs = vec![Tab { id: 1, url: HOME.into(), title: String::new() }];
    let mut active: u32 = 1;
    let mut next_id: u32 = 2;
    let mut cur_url = String::new();
    let mut is_loading = false;
    let mut page_blocked: u32 = 0;

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => *flow = ControlFlow::Exit,
            Event::WindowEvent { event: WindowEvent::Resized(_), .. } => {
                let s = window.inner_size().to_logical::<u32>(window.scale_factor());
                let _ = toolbar.set_bounds(rect(0, 0, s.width, TOOLBAR_H));
                let _ = content.set_bounds(rect(0, TOOLBAR_H, s.width, s.height.saturating_sub(TOOLBAR_H)));
            }
            Event::UserEvent(ev) => {
                match ev {
                    UserEvent::Navigate(u) => {
                        let _ = content.load_url(&u);
                    }
                    UserEvent::NewTab(u) => {
                        if !matches!(filter.check(&u, child.get()), Verdict::Block(_)) {
                            tabs.push(Tab { id: next_id, url: u.clone(), title: String::new() });
                            active = next_id;
                            next_id += 1;
                            let _ = content.load_url(&u);
                        }
                    }
                    UserEvent::Title(t) => {
                        if let Some(tab) = tabs.iter_mut().find(|t| t.id == active) {
                            tab.title = t;
                        }
                    }
                    UserEvent::Blocked(n) => page_blocked += n,
                    UserEvent::Page { url, loading: l } => {
                        is_loading = l;
                        if l {
                            page_blocked = 0;
                        } else if let Some(css) = filter.cosmetic_css(&url) {
                            let js = format!(
                                "(function(){{var s=document.createElement('style');s.textContent={};(document.head||document.documentElement).appendChild(s)}})()",
                                Value::String(css)
                            );
                            let _ = content.evaluate_script(&js);
                        }
                        if let Some(tab) = tabs.iter_mut().find(|t| t.id == active) {
                            if tab.url != url {
                                tab.title.clear();
                            }
                            tab.url = url.clone();
                        }
                        cur_url = url;
                    }
                    UserEvent::Ipc(msg) => {
                        let v: Value = serde_json::from_str(&msg).unwrap_or(Value::Null);
                        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                        match s("cmd").as_str() {
                            "nav" => {
                                let _ = content.load_url(&resolve_input(&s("url")));
                            }
                            "back" => {
                                let _ = content.evaluate_script("history.back()");
                            }
                            "forward" => {
                                let _ = content.evaluate_script("history.forward()");
                            }
                            "reload" => {
                                let _ = content.evaluate_script("location.reload()");
                            }
                            "stop" => {
                                let _ = content.evaluate_script("window.stop()");
                            }
                            "home" => {
                                let _ = content.load_url(HOME);
                            }
                            "new_tab" => {
                                tabs.push(Tab { id: next_id, url: HOME.into(), title: String::new() });
                                active = next_id;
                                next_id += 1;
                                let _ = content.load_url(HOME);
                            }
                            "switch_tab" => {
                                let id = v.get("id").and_then(Value::as_u64).unwrap_or(0) as u32;
                                if let Some(t) = tabs.iter().find(|t| t.id == id) {
                                    active = id;
                                    let _ = content.load_url(&t.url.clone());
                                }
                            }
                            "close_tab" => {
                                let id = v.get("id").and_then(Value::as_u64).unwrap_or(0) as u32;
                                if let Some(i) = tabs.iter().position(|t| t.id == id) {
                                    tabs.remove(i);
                                    if tabs.is_empty() {
                                        tabs.push(Tab { id: next_id, url: HOME.into(), title: String::new() });
                                        next_id += 1;
                                    }
                                    if id == active {
                                        let t = &tabs[i.min(tabs.len() - 1)];
                                        active = t.id;
                                        let _ = content.load_url(&t.url.clone());
                                    }
                                }
                            }
                            "child_toggle" => {
                                let mode = if !child.get() {
                                    if cfg.has_pin() {
                                        // PIN already exists: just switch it on.
                                        child.set(true);
                                        cfg.child_mode = true;
                                        cfg.save();
                                        let _ = content.load_url(HOME);
                                        ""
                                    } else {
                                        "set"
                                    }
                                } else {
                                    "verify"
                                };
                                if !mode.is_empty() {
                                    let _ = toolbar.evaluate_script(&format!("ui.pin('{mode}')"));
                                }
                            }
                            "child_pin" => {
                                let pin = s("pin");
                                match s("mode").as_str() {
                                    "set" => {
                                        if pin.len() >= 4 && pin.len() <= 8 && pin.chars().all(|c| c.is_ascii_digit()) {
                                            cfg.set_pin(&pin);
                                            cfg.child_mode = true;
                                            cfg.save();
                                            child.set(true);
                                            let _ = toolbar.evaluate_script("ui.pinDone()");
                                            let _ = content.load_url(HOME);
                                        } else {
                                            let _ = toolbar.evaluate_script("ui.pinError('PIN must be 4–8 digits')");
                                        }
                                    }
                                    "verify" => {
                                        if cfg.check_pin(&pin) {
                                            cfg.child_mode = false;
                                            cfg.save();
                                            child.set(false);
                                            let _ = toolbar.evaluate_script("ui.pinDone()");
                                        } else {
                                            let _ = toolbar.evaluate_script("ui.pinError('Wrong PIN — try again')");
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            _ => {}
                        }
                    }
                }
                push_ui(&toolbar, &tabs, active, &cur_url, is_loading, page_blocked, child.get());
            }
            _ => {}
        }
    });
}
