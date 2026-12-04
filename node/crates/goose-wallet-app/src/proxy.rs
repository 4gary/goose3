//! The proxy setting (g's pick, 12-02): every connection the wallet makes (its node's peers, the
//! pool) goes through it when it is set. `socks5://host:port` (names resolved by the proxy, so Tor
//! works) or `http://host:port` (CONNECT).

pub fn set(text: &str) -> Result<(), String> {
    let t = text.trim();
    let p = if t.is_empty() {
        None
    } else {
        Some(goose_node::net::client::Proxy::parse(t)?)
    };
    goose_node::net::client::set_proxy(p);
    Ok(())
}
