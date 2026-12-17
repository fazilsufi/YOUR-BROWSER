# Rust Browser

A small, fast, HTTPS-only browser written in Rust. The browser shell (tabs, address bar,
security policy, ad blocking, child safety) is custom Rust + HTML/CSS UI. Page rendering uses the
operating system's web engine through [`wry`](https://github.com/tauri-apps/wry) (WebKitGTK / WebView2 / WKWebView).
Writing a new HTML/CSS/JS engine is a multi-year project; reusing the OS engine is also what keeps RAM and disk small
(binary ≈ 3 MB, no bundled Chromium).

## Features
- **HTTPS only** – `http://` is never loaded; typed/linked HTTP URLs are upgraded to `https://`. `ftp:`, `file:`, `data:` etc. are blocked. Sub-resources over HTTP are upgraded (Linux).
- **Ad & tracker blocking** – built-in domain list (network level on Linux via WebKit content rules; script/DOM hooks on every OS), plus optional EasyList / uBlock-format lists through Brave's `adblock-rust` engine (drop `*.txt` files into `<config>/filters/`).
- **Adult sites blocked completely, in every mode** – built-in list, adult TLDs (`.xxx .adult .porn .sex`), hostname keywords, and forced strict SafeSearch on Google, Bing, DuckDuckGo, Brave Search and Yahoo.
- **Child Safety Mode** – PIN-protected. Adds gambling / dating / anonymous-chat / unmoderated-forum blocking, keyword filtering of URLs and search queries, and disables downloads. Turning it off requires the PIN (stored salted + hashed).
- **Low memory** – one live page view; background tabs are plain URLs (suspended), no extension runtime, size-optimised release build. `--private` runs without persistent storage.

## Build & run
```bash
# Linux (Debian/Ubuntu)
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev libxdo-dev libssl-dev pkg-config
cargo run --release
```
Windows needs the WebView2 runtime (preinstalled on Windows 11); macOS needs nothing extra. Requires Rust ≥ 1.80.

## Customising lists
Config dir: `~/.config/rustbrowser` (Linux), `%APPDATA%\RustBrowser` (Windows), `~/Library/Application Support/RustBrowser` (macOS).

| File | Purpose |
|---|---|
| `blocklists/adult.txt` | extra adult domains (plain or hosts format, e.g. the StevenBlack *porn* list) |
| `blocklists/ads.txt` | extra ad/tracker domains |
| `blocklists/child.txt` | extra domains blocked in Child Safety Mode |
| `filters/*.txt` | EasyList / uBlock-syntax filter lists |

## Shortcuts (when the toolbar has focus)
`Ctrl+L` address bar · `Ctrl+T` new tab · `Ctrl+W` close tab · `F5` reload · `Alt+←/→` back/forward

## Known limitations (honest list)
- Ad blocking is strongest on Linux. On Windows/macOS the WebView API can't intercept sub-requests, so blocking relies on JS hooks + navigation checks — weaker than Brave. `<script>` tags written directly in a page's HTML can slip past the JS layer there.
- No YouTube-style in-stream video ad blocking.
- Domain/keyword lists can't catch every adult site; add a large community list for stronger coverage. Treat Child Safety Mode as a strong aid, not a replacement for supervision.
- Switching tabs reloads the page (that's the RAM saving); scroll position / form state of background tabs is not kept.
- Tested: policy unit tests (`cargo test`) and a launch smoke-test on Linux. Windows/macOS code paths are written but not compiled here.
- No bookmarks/history/password manager/extensions yet.

## Windows / macOS / Linux builds without installing anything
Push this folder to a GitHub repo → **Actions → Build Rust Browser → Run workflow**. It builds and tests on
Windows, macOS (Apple Silicon + Intel) and Linux, and attaches each binary as a downloadable artifact.

## Phones (Android / iOS)
Not included yet. `wry` supports mobile, but a phone app needs a different layout (single full-screen view with
a mobile tab switcher), packaging (APK / Xcode project) and store signing. The filtering/safety code in
`src/filter.rs` and `src/config.rs` is platform-independent and can be reused as-is.
