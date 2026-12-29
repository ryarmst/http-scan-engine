//! Which request gets which cookie of a session slot, and what a response changes about them (RFC 6265).

use std::net::IpAddr;

use engine_core::{Scheme, SlotCookie, Target};

fn now() -> f64 {
    chrono::Utc::now().timestamp_millis() as f64 / 1000.0
}

fn bare(domain: &str) -> String {
    domain.trim_start_matches('.').to_ascii_lowercase()
}

fn is_ip(host: &str) -> bool {
    host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
}

/// Browsers treat this machine as secure, also without TLS.
fn is_secure(target: &Target) -> bool {
    let host = target.host.trim_matches(['[', ']']);
    target.scheme == Scheme::Https
        || host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_below(host: &str, domain: &str) -> bool {
    host == domain || (!is_ip(host) && host.strip_suffix(domain).is_some_and(|h| h.ends_with('.')))
}

fn covers_path(cookie: &str, path: &str) -> bool {
    path.strip_prefix(cookie).is_some_and(|rest| rest.is_empty() || cookie.ends_with('/') || rest.starts_with('/'))
}

fn path_of(target: &Target, url: &str) -> String {
    let path = url.strip_prefix(&target.origin_url()).unwrap_or("/");
    path.split(['?', '#']).next().unwrap_or("/").to_string()
}

fn applies(c: &SlotCookie, target: &Target, path: &str, now: f64) -> bool {
    let host = target.host.to_ascii_lowercase();
    let domain = bare(&c.domain);
    let host_fits = if c.domain.starts_with('.') { is_below(&host, &domain) } else { host == domain };
    host_fits && covers_path(&c.path, path) && (!c.secure || is_secure(target)) && (c.expires < 0.0 || c.expires > now)
}

/// The cookies for a request to `url` on `target`. Of two with one name, the last is the more specific.
pub(crate) fn cookies_for<'a>(cookies: &'a [SlotCookie], target: &Target, url: &str) -> Vec<&'a SlotCookie> {
    let (path, now) = (path_of(target, url), now());
    let mut list: Vec<_> = cookies.iter().filter(|c| applies(c, target, &path, now)).collect();
    list.sort_by_key(|c| (c.path.len(), bare(&c.domain).len(), !c.domain.starts_with('.')));
    list
}

/// Applies one `Set-Cookie` header of a response from `url`.
pub(crate) fn receive(cookies: &mut Vec<SlotCookie>, target: &Target, url: &str, header: &str) {
    let mut parts = header.split(';');
    let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else { return };
    let host = target.host.to_ascii_lowercase();
    let from = path_of(target, url);
    let default_path = match from.rfind('/') {
        None | Some(0) => "/".to_string(),
        Some(end) => from[..end].to_string(),
    };
    let mut cookie = SlotCookie {
        name: name.trim().into(),
        value: value.trim().into(),
        domain: host.clone(),
        path: default_path,
        expires: -1.0,
        http_only: false,
        secure: false,
        same_site: None,
    };
    if cookie.name.is_empty() {
        return;
    }
    let mut max_age = None;
    for part in parts {
        let (key, value) = part.split_once('=').unwrap_or((part, ""));
        let value = value.trim();
        match key.trim().to_ascii_lowercase().as_str() {
            "domain" if !bare(value).is_empty() => {
                let domain = bare(value);
                // A host can't set a cookie for another one, or for a whole top-level domain.
                if !is_below(&host, &domain) || (host != domain && !domain.contains('.')) {
                    return;
                }
                if !is_ip(&host) {
                    cookie.domain = format!(".{domain}");
                }
            }
            "path" if value.starts_with('/') => cookie.path = value.into(),
            "max-age" => max_age = value.parse::<i64>().ok(),
            "expires" => {
                let date = value.replace('-', " ");
                if let Ok(at) = chrono::DateTime::parse_from_rfc2822(&date) {
                    cookie.expires = at.timestamp().max(0) as f64;
                }
            }
            "secure" => cookie.secure = true,
            "httponly" => cookie.http_only = true,
            "samesite" => {
                cookie.same_site = ["Strict", "Lax", "None"].iter().find(|s| s.eq_ignore_ascii_case(value)).map(|s| s.to_string());
            }
            _ => {}
        }
    }
    if cookie.secure && !is_secure(target) {
        return;
    }
    if let Some(age) = max_age {
        cookie.expires = if age > 0 { now() + age as f64 } else { 0.0 };
    }
    let same = |c: &SlotCookie| c.name == cookie.name && c.path == cookie.path && bare(&c.domain) == bare(&cookie.domain);
    let at = cookies.iter().position(same);
    let gone = cookie.expires >= 0.0 && cookie.expires <= now();
    match (at, gone) {
        (Some(at), true) => drop(cookies.remove(at)),
        (Some(at), false) => cookies[at] = cookie,
        (None, true) => {}
        (None, false) => cookies.push(cookie),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn https(host: &str) -> Target {
        Target::from_url(&format!("https://{host}/")).unwrap().0
    }

    fn sent(cookies: &[SlotCookie], url: &str) -> Vec<String> {
        let target = Target::from_url(url).unwrap().0;
        cookies_for(cookies, &target, url).iter().map(|c| format!("{}={}", c.name, c.value)).collect()
    }

    fn after(from: &str, headers: &[&str]) -> Vec<SlotCookie> {
        let mut jar = Vec::new();
        let target = Target::from_url(from).unwrap().0;
        for h in headers {
            receive(&mut jar, &target, from, h);
        }
        jar
    }

    #[test]
    fn a_cookie_goes_only_where_a_browser_sends_it() {
        let jar = after(
            "https://shop.example/account/login",
            &["host=1", "wide=1; Domain=shop.example; Path=/", "admin=1; Path=/admin", "secure=1; Path=/; Secure"],
        );
        assert_eq!(sent(&jar, "https://shop.example/account/x"), ["wide=1", "secure=1", "host=1"]);
        assert_eq!(sent(&jar, "https://shop.example/accounts"), ["wide=1", "secure=1"]);
        assert_eq!(sent(&jar, "https://shop.example/admin?x=/account/"), ["wide=1", "secure=1", "admin=1"]);
        assert_eq!(sent(&jar, "https://api.shop.example/account/"), ["wide=1"]);
        assert_eq!(sent(&jar, "http://shop.example/"), ["wide=1"]);
        assert_eq!(sent(&jar, "https://notshop.example/"), [""; 0]);
        let local = after("http://127.0.0.1:81/", &["a=1; Secure; Domain=127.0.0.1"]);
        assert_eq!(sent(&local, "http://127.0.0.1:82/"), ["a=1"]);
        assert_eq!(sent(&local, "http://localhost/"), [""; 0]);
    }

    #[test]
    fn a_host_cannot_set_cookies_for_others() {
        for bad in ["a=1; Domain=other.example", "a=1; Domain=example", "a=1; Domain=evil.shop.example", "=1", "novalue"] {
            assert!(after("https://shop.example/", &[bad]).is_empty(), "{bad}");
        }
        assert!(after("http://shop.example/", &["a=1; Secure"]).is_empty());
    }

    #[test]
    fn cookies_change_and_end() {
        let first = "s=1; Path=/";
        for (next, left) in [
            ("s=2; Path=/; Max-Age=60", vec!["s=2"]),
            ("s=2; Path=/; Expires=Wed, 21 Oct 2099 07:28:00 GMT", vec!["s=2"]),
            ("s=; Path=/; Max-Age=0", vec![]),
            ("s=x; Path=/; Expires=Thu, 01-Jan-1970 00:00:00 GMT", vec![]),
            ("s=x; Path=/; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT", vec!["s=x"]),
            ("s=3; Path=/a", vec!["s=1", "s=3"]),
        ] {
            assert_eq!(sent(&after("https://shop.example/", &[first, next]), "https://shop.example/a"), left, "{next}");
        }
        let mut old = after("https://shop.example/", &[first]);
        old[0].expires = 1.0;
        assert_eq!(cookies_for(&old, &https("shop.example"), "https://shop.example/").len(), 0);
    }
}
