//! The Kessler@Home account on the wallet's own BOINC client: signing in and joining team 79.
//!
//! What the person types is the Kessler@Home account's email and password. The password is used once, here:
//!
//! - it becomes BOINC's login hash (`md5(password + lower-case email)`, what the BOINC client itself sends to
//!   a project's `lookup_account.php`) and is dropped; it is never written to a file, never logged, never put
//!   in a command line and never sent as typed;
//! - the project answers with the account key (its "authenticator"); the key goes to the wallet's own BOINC
//!   client (over its control port, never on a command line) and to the project's own web site (the team join), and nowhere else.
//!   The wallet keeps no copy: BOINC keeps its own, in the client's folder, as it does for any account.
//!
//! Every answer the project gives is turned into fixed words: nothing the server printed is passed on.
//! All traffic goes through the wallet's proxy setting. The wallet never makes or changes an account.

use zeroize::Zeroizing;

pub const HOST: &str = "kesslerathome.org";
pub const URL: &str = "https://kesslerathome.org/";
pub const TEAM: u32 = 79;
/// The most of any page the wallet reads.
const PAGE_MAX: usize = 512 * 1024;

// ------------------------------------------------------------------ the login hash

/// MD5 (RFC 1321). Only BOINC's account protocol needs it: it is not used for anything the wallet protects.
pub fn md5(data: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14,
        20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6,
        10, 15, 21,
    ];
    let k: Vec<u32> = (0..64)
        .map(|i| ((i as f64 + 1.0).sin().abs() * 4294967296.0) as u32)
        .collect();
    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    let mut m = Zeroizing::new(data.to_vec());
    m.push(0x80);
    while m.len() % 64 != 56 {
        m.push(0);
    }
    m.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_le_bytes());
    for chunk in m.chunks(64) {
        let w: Vec<u32> = chunk
            .chunks(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f2 = f.wrapping_add(a).wrapping_add(k[i]).wrapping_add(w[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f2.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, v) in [a0, b0, c0, d0].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    out
}

/// What BOINC sends in place of the password: `md5(password + lower-case email)`, in hex.
pub fn passwd_hash(password: &str, email: &str) -> String {
    let mut text = Zeroizing::new(String::with_capacity(password.len() + email.len()));
    text.push_str(password);
    text.push_str(&email.to_ascii_lowercase());
    goose_update::hex(&md5(text.as_bytes()))
}

/// Percent-encoding for a query value (everything but letters, digits and `-._~`).
pub fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ------------------------------------------------------------------ the web

pub struct Page {
    pub status: u16,
    pub body: String,
    /// The `Location` of a redirect.
    pub location: Option<String>,
}

/// kesslerathome.org over HTTPS. A trait so that the tests can stand in for the site.
pub trait Web: Send + Sync {
    /// `cookie`: the value of the `auth` cookie (the account key), for pages that need the person logged in.
    fn get(&self, target: &str, cookie: Option<&str>) -> Result<Page, String>;
    fn post(&self, target: &str, cookie: &str, form: &str) -> Result<Page, String>;
}

/// The real site, through the wallet's proxy setting. A dropped connection is tried again a few times (the
/// project's server sometimes drops a TLS handshake).
pub struct Site;

impl Site {
    fn request(&self, method: &str, target: &str, cookie: Option<&str>, form: Option<&str>) -> Result<Page, String> {
        let lim = goose_node::net::limits::NetLimits::default();
        let mut cookie_line = String::new();
        if let Some(c) = cookie {
            cookie_line = format!("auth={c}");
        }
        let headers: Vec<(&str, &str)> = if cookie.is_some() {
            vec![("Cookie", &cookie_line)]
        } else {
            vec![]
        };
        let mut last = String::new();
        for pause in [2u64, 4, 8, 0] {
            match goose_node::net::client::fetch_page(
                "https",
                HOST,
                443,
                method,
                target,
                &headers,
                form.map(str::as_bytes),
                PAGE_MAX,
                &lim,
            ) {
                Ok((status, body, location)) => {
                    return Ok(Page {
                        status,
                        body: String::from_utf8_lossy(&body).into_owned(),
                        location,
                    })
                }
                Err(e) => last = e.kind.to_string(),
            }
            if pause > 0 {
                std::thread::sleep(std::time::Duration::from_secs(pause));
            }
        }
        Err(format!("the wallet could not reach Kessler@Home ({last})"))
    }
}

impl Web for Site {
    fn get(&self, target: &str, cookie: Option<&str>) -> Result<Page, String> {
        self.request("GET", target, cookie, None)
    }
    fn post(&self, target: &str, cookie: &str, form: &str) -> Result<Page, String> {
        self.request("POST", target, Some(cookie), Some(form))
    }
}

// ------------------------------------------------------------------ signing in

/// An account key as BOINC projects give it: 32 hex digits (a full key), or `<user id>_<32 hex>` (a weak one).
pub fn is_key(k: &str) -> bool {
    let hex32 = |s: &str| s.len() == 32 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    match k.split_once('_') {
        None => hex32(k),
        Some((id, h)) => !id.is_empty() && id.len() <= 12 && id.bytes().all(|c| c.is_ascii_digit()) && hex32(h),
    }
}

fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let i = xml.find(&open)? + open.len();
    let j = xml[i..].find(&format!("</{name}>"))? + i;
    Some(xml[i..j].trim())
}

/// The project's answer to `lookup_account.php`: the account key, or plain words (fixed ones).
pub fn parse_lookup(xml: &str) -> Result<String, String> {
    if let Some(k) = tag(xml, "authenticator") {
        return if is_key(k) {
            Ok(k.to_string())
        } else {
            Err("Kessler@Home sent something the wallet does not understand".into())
        };
    }
    let code: i32 = tag(xml, "error_num").and_then(|c| c.parse().ok()).unwrap_or(0);
    Err(match code {
        -136 => "Kessler@Home has no account with that email.".into(),
        -206 => "Kessler@Home says the password is wrong.".into(),
        -137 => "Kessler@Home does not take that email address.".into(),
        _ => "Kessler@Home did not accept the sign-in.".into(),
    })
}

/// Asks the project for the account key. The password is turned into BOINC's hash first and dropped by the
/// caller; only the hash is used here.
pub fn lookup(web: &dyn Web, email: &str, hash: &str) -> Result<String, String> {
    let target = format!(
        "/lookup_account.php?email_addr={}&passwd_hash={}",
        urlencode(email),
        hash
    );
    let page = web.get(&target, None)?;
    if page.status != 200 {
        return Err("Kessler@Home did not answer the sign-in".into());
    }
    parse_lookup(&page.body)
}

// ------------------------------------------------------------------ team 79

/// Whether this page (the account's home page) links to team 79.
fn names_team(page: &str) -> bool {
    let needle = format!("team_display.php?teamid={TEAM}");
    page.match_indices(&needle)
        .any(|(i, _)| !page.as_bytes().get(i + needle.len()).is_some_and(u8::is_ascii_digit))
}

/// Whether text names `teamid=79` and no longer number.
fn is_team(s: &str) -> bool {
    let needle = format!("teamid={TEAM}");
    s.match_indices(&needle).any(|(i, _)| !s.as_bytes().get(i + needle.len()).is_some_and(u8::is_ascii_digit))
}

fn unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#039;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

/// The first `href="...team_join..."` of a page.
fn join_link(page: &str) -> Option<String> {
    let mut rest = page;
    while let Some(i) = rest.find("href=\"") {
        rest = &rest[i + 6..];
        let j = rest.find('"')?;
        if rest[..j].contains("team_join") && is_team(&unescape(&rest[..j])) {
            return Some(unescape(&rest[..j]));
        }
    }
    None
}

/// A `<form>` whose action names team_join: (action, "name=value&..." of its inputs that have a name and a value).
fn join_form(page: &str) -> Option<(String, String)> {
    let low = page.to_ascii_lowercase(); // ASCII only: the offsets are the page's own
    let mut at = 0;
    while let Some(i) = low[at..].find("<form") {
        let start = at + i;
        let end = low[start..].find("</form>").map(|e| start + e)?;
        let (form, fl) = (&page[start..end], &low[start..end]);
        if let Some(action) = attr(form, "action").filter(|a| a.contains("team_join")) {
            let (mut fields, mut off) = (vec![], 0);
            while let Some(k) = fl[off..].find("<input") {
                let s = off + k;
                let e = fl[s..].find('>').map(|e| s + e).unwrap_or(fl.len());
                if let (Some(n), Some(v)) = (attr(&form[s..e], "name"), attr(&form[s..e], "value")) {
                    fields.push(format!("{}={}", urlencode(&unescape(&n)), urlencode(&unescape(&v))));
                }
                off = e;
            }
            // only the form that joins team 79 (a team's own text can hold links and forms of its own)
            let form_says = format!("&{}&{}&", fields.join("&"), unescape(&action).replace('?', "&"));
            if !is_team(&form_says) {
                at = end;
                continue;
            }
            return Some((unescape(&action), fields.join("&")));
        }
        at = end;
    }
    None
}

/// The value of `name="..."` (or `'...'`) inside one tag's text.
fn attr(tag_text: &str, name: &str) -> Option<String> {
    let low = tag_text.to_ascii_lowercase();
    let key = format!("{name}=");
    let mut from = 0;
    while let Some(i) = low[from..].find(&key) {
        let p = from + i;
        let boundary = p == 0 || !low.as_bytes()[p - 1].is_ascii_alphanumeric() && low.as_bytes()[p - 1] != b'-';
        if boundary {
            let q = tag_text[p + key.len()..].chars().next()?;
            if q == '"' || q == '\'' {
                let body = &tag_text[p + key.len() + 1..];
                return body.find(q).map(|j| body[..j].to_string());
            }
        }
        from = p + key.len();
    }
    None
}

/// A target on the project's own site, from a link or form action the site gave (never another host).
fn local_target(link: &str) -> Option<String> {
    let l = link.trim();
    if l.contains(['\r', '\n', ' ']) {
        return None;
    }
    if let Some(rest) = l.strip_prefix(URL) {
        return Some(format!("/{rest}"));
    }
    if l.starts_with("http://") || l.starts_with("https://") || l.starts_with("//") {
        return None;
    }
    Some(if l.starts_with('/') {
        l.to_string()
    } else {
        format!("/{l}")
    })
}

/// Joins team 79 the way the web site's "Join this team" button does, logged in with the account key as the
/// site's own cookie. Ok when the account's page shows the team afterwards.
pub fn join_team(web: &dyn Web, key: &str) -> Result<(), String> {
    if !is_key(key) {
        return Err("no account key".into());
    }
    let sorry =
        "Kessler@Home did not let the wallet join the team: join it on the web site (Science, Kessler@Home team page)";
    let on_team = |w: &dyn Web| -> Result<bool, String> { Ok(names_team(&w.get("/home.php", Some(key))?.body)) };
    if on_team(web)? {
        return Ok(());
    }
    let page = web.get(&format!("/team_display.php?teamid={TEAM}"), Some(key))?;
    let link = join_link(&page.body).and_then(|l| local_target(&l)).ok_or(sorry)?;
    let confirm = web.get(&link, Some(key))?;
    if let Some((action, form)) = join_form(&confirm.body) {
        let target = local_target(&action).ok_or(sorry)?;
        web.post(&target, key, &form)?;
    }
    if on_team(web)? {
        Ok(())
    } else {
        Err(sorry.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn md5_matches_rfc_1321() {
        let h = |s: &str| goose_update::hex(&md5(s.as_bytes()));
        assert_eq!(h(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(h("a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(h("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(h("message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(h("abcdefghijklmnopqrstuvwxyz"), "c3fcd3d76192e4007dfb496cca67e13b");
        assert_eq!(
            h("12345678901234567890123456789012345678901234567890123456789012345678901234567890"),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
        // a length that needs a second block for the padding
        assert_eq!(h(&"a".repeat(64)), "014842d480b571495a4a0363793f7367");
    }

    #[test]
    fn the_login_hash_is_boincs() {
        // md5("password" + "me@example.com"), the lower-cased email (BOINC's own rule)
        let want = goose_update::hex(&md5(b"passwordme@example.com"));
        assert_eq!(passwd_hash("password", "Me@Example.COM"), want);
        assert_ne!(
            passwd_hash("password", "me@example.com"),
            passwd_hash("Password", "me@example.com")
        );
        assert_eq!(passwd_hash("x", "a@b").len(), 32);
    }

    #[test]
    fn urlencoding() {
        assert_eq!(urlencode("me+tag@example.com"), "me%2Btag%40example.com");
        assert_eq!(urlencode("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(urlencode("ü"), "%C3%BC");
    }

    #[test]
    fn keys_and_lookup_answers() {
        let full = "0123456789abcdef0123456789abcdef";
        assert!(is_key(full) && is_key(&format!("12345_{full}")));
        for bad in [
            "",
            "xyz",
            "0123456789ABCDEF0123456789ABCDEF",
            "_0123456789abcdef0123456789abcdef",
            "1_2_0123456789abcdef0123456789abcdef",
            &format!("{full}0"),
        ] {
            assert!(!is_key(bad), "{bad}");
        }
        let ok = format!(
            "<?xml version=\"1.0\"?>\n<account_out>\n    <authenticator>{full}</authenticator>\n</account_out>"
        );
        assert_eq!(parse_lookup(&ok).unwrap(), full);
        // what the live site answers for an unknown email (checked 12-03): the words are the wallet's
        let none = "<?xml version=\"1.0\" encoding=\"ISO-8859-1\" ?>\n<error>\n    <error_num>-136</error_num>\n    <error_msg>Not found</error_msg>\n</error>";
        assert_eq!(
            parse_lookup(none).unwrap_err(),
            "Kessler@Home has no account with that email."
        );
        let wrong = none
            .replace("-136", "-206")
            .replace("Not found", "<script>do this</script>");
        let e = parse_lookup(&wrong).unwrap_err();
        assert_eq!(e, "Kessler@Home says the password is wrong.");
        assert!(!e.contains("script"));
        assert!(
            parse_lookup("<error><error_num>-1</error_num><error_msg>secret words</error_msg></error>")
                .unwrap_err()
                .ends_with("sign-in.")
        );
        assert!(parse_lookup("<authenticator>not a key</authenticator>").is_err());
        assert!(parse_lookup("").is_err());
    }

    /// A stand-in for the site: pages by target, a log of what was asked, a team that is joined by a POST.
    struct Fake {
        log: Mutex<Vec<String>>,
        joined: Mutex<bool>,
        has_link: bool,
    }

    impl Web for Fake {
        fn get(&self, target: &str, cookie: Option<&str>) -> Result<Page, String> {
            self.log
                .lock()
                .unwrap()
                .push(format!("GET {target} cookie={}", cookie.is_some()));
            let body = match target {
                "/home.php" if *self.joined.lock().unwrap() => "<a href=\"team_display.php?teamid=79\">GOOSECOIN</a>".to_string(),
                "/home.php" => "<a href=\"team_display.php?teamid=790\">Another team</a>".to_string(),
                t if t.starts_with("/team_display.php") && self.has_link => {
                    "<p><a href=\"team_join.php?teamid=79&amp;x=1\">Join this team</a></p>".to_string()
                }
                t if t.starts_with("/team_display.php") => "<p>no link</p>".to_string(),
                t if t.starts_with("/team_join.php") => "<form method=\"post\" action=\"team_join_action.php\"><input type=\"hidden\" name=\"teamid\" value=\"79\"><input type=\"submit\" name=\"submit\" value=\"Yes, join\"><input name=\"nothing\"></form>".to_string(),
                _ => String::new(),
            };
            Ok(Page {
                status: 200,
                body,
                location: None,
            })
        }
        fn post(&self, target: &str, cookie: &str, form: &str) -> Result<Page, String> {
            self.log
                .lock()
                .unwrap()
                .push(format!("POST {target} {form} cookie={}", !cookie.is_empty()));
            *self.joined.lock().unwrap() = true;
            Ok(Page {
                status: 302,
                body: String::new(),
                location: Some("home.php".into()),
            })
        }
    }

    #[test]
    fn only_team_79s_link_and_form_are_taken() {
        let page = "<p>founder: <a href=\"team_join.php?teamid=666\">join</a> <a href=\"team_join.php?teamid=790\">x</a></p>\
                    <a href=\"team_join.php?teamid=79\">Join this team</a>";
        assert_eq!(join_link(page).unwrap(), "team_join.php?teamid=79");
        assert!(join_link("<a href=\"team_join.php?teamid=666\">join</a>").is_none());
        let forms = "<form action=\"team_join_action.php\"><input type=\"hidden\" name=\"teamid\" value=\"666\"><input type=\"submit\" name=\"submit\" value=\"Yes\"></form>\
                     <form action=\"team_join_action.php\"><input type=\"hidden\" name=\"teamid\" value=\"79\"><input type=\"submit\" name=\"submit\" value=\"Yes\"></form>";
        assert_eq!(join_form(forms).unwrap().1, "teamid=79&submit=Yes");
        assert!(join_form(&forms[..forms.find("</form><form").unwrap() + 7]).is_none());
    }

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn the_team_is_joined_the_way_the_button_does() {
        let f = Fake {
            log: Mutex::new(vec![]),
            joined: Mutex::new(false),
            has_link: true,
        };
        join_team(&f, KEY).unwrap();
        let log = f.log.lock().unwrap().join("\n");
        assert!(
            log.contains("POST /team_join_action.php teamid=79&submit=Yes%2C%20join cookie=true"),
            "{log}"
        );
        assert!(
            log.contains("GET /team_join.php?teamid=79&x=1"),
            "the link's &amp; is read as &: {log}"
        );
        // already on the team: nothing is posted
        let f = Fake {
            log: Mutex::new(vec![]),
            joined: Mutex::new(true),
            has_link: true,
        };
        join_team(&f, KEY).unwrap();
        assert!(
            !f.log.lock().unwrap().iter().any(|l| l.starts_with("POST")),
            "{:?}",
            f.log.lock().unwrap()
        );
        // no link on the page: words, nothing posted
        let f = Fake {
            log: Mutex::new(vec![]),
            joined: Mutex::new(false),
            has_link: false,
        };
        assert!(join_team(&f, KEY).unwrap_err().contains("join it on the web site"));
        assert!(!f.log.lock().unwrap().iter().any(|l| l.starts_with("POST")));
        assert!(join_team(&f, "not a key").is_err());
    }

    #[test]
    fn a_link_or_form_to_another_host_is_never_followed() {
        assert_eq!(
            local_target("team_join.php?teamid=79").as_deref(),
            Some("/team_join.php?teamid=79")
        );
        assert_eq!(
            local_target("https://kesslerathome.org/team_join.php?x=1").as_deref(),
            Some("/team_join.php?x=1")
        );
        assert_eq!(local_target("/team_join.php").as_deref(), Some("/team_join.php"));
        for bad in [
            "https://evil.example/team_join.php",
            "http://kesslerathome.org/x",
            "//evil.example/team_join.php",
            "a b",
            "a\r\nHost: x",
        ] {
            assert_eq!(local_target(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_home_page_check_does_not_mistake_another_team() {
        assert!(names_team("x team_display.php?teamid=79 y"));
        assert!(names_team("<a href=\"team_display.php?teamid=79\">"));
        assert!(!names_team("team_display.php?teamid=790"));
        assert!(!names_team("team_display.php?teamid=7"));
    }

    /// The code never names a file for the login or logs it.
    #[test]
    fn the_login_code_has_no_file_or_log_in_it() {
        let code = include_str!("kessler.rs").split("#[cfg(test)]").next().unwrap();
        for bad in [
            "std::fs",
            "File::",
            "println!",
            "eprintln!",
            "format!(\"{password",
            "dbg!",
            "log::",
            "write!(f",
        ] {
            assert!(!code.contains(bad), "{bad}");
        }
    }
}
