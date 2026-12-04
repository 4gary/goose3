//! goose-wallet-app: the goosecoin-3 Mini and Full wallets. The backend ([`backend::Backend`])
//! answers the screens' commands (UI-CONTRACT.md); the window ([`shell`], feature `gui`) is the
//! system webview showing the screens built into the binary from `ui/`. The UI has no network port:
//! the page talks to the backend through the webview's own message channel.

pub mod account;
pub mod backend;
pub mod bundle;
pub mod ending;
pub mod explorer;
pub mod full;
pub mod income;
pub mod kessler;
pub mod light;
pub mod power;
pub mod proxy;
pub mod science;
#[cfg(feature = "gui")]
pub mod shell;
pub mod store;
pub mod throttle;
pub mod tracker;
pub mod update;

pub mod assets {
    include!(concat!(env!("OUT_DIR"), "/ui_files.rs"));

    /// A file of the screens by its path ("index.html").
    pub fn get(path: &str) -> Option<(&'static [u8], &'static str)> {
        FILES.iter().find(|(p, ..)| *p == path).map(|(_, b, m)| (*b, *m))
    }
}

/// Opens one of the app's own https links in the person's browser.
pub fn open_url(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_whitespace() || c == '"' || c == '\'') {
        return Err("not a link the wallet opens".into());
    }
    #[cfg(target_os = "windows")]
    let r = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", url])
        .spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).spawn();
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(url).spawn();
    r.map(|_| ()).map_err(|e| format!("cannot open the browser: {e}"))
}
