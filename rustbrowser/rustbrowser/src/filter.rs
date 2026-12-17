//! Navigation policy: HTTPS-only, adult-site blocking, child safety mode,
//! forced SafeSearch and ad/tracker blocking.

use crate::config;
use adblock::{
    lists::{FilterSet, ParseOptions},
    request::Request,
    Engine,
};
use serde_json::json;
use std::{collections::HashSet, fs};
use url::Url;

const ADULT_BUILTIN: &str = include_str!("../data/adult_domains.txt");
const ADS_BUILTIN: &str = include_str!("../data/ad_domains.txt");
const CHILD_BUILTIN: &str = include_str!("../data/child_blocked.txt");

/// ICANN adult TLDs — blocked outright.
const ADULT_TLDS: &[&str] = &["xxx", "adult", "porn", "sex"];
/// Words that, inside a hostname, mark it as adult. Conservative on purpose.
const ADULT_HOST_WORDS: &[&str] = &[
    "porn", "hentai", "xvideos", "xnxx", "xhamster", "redtube", "youporn",
];
/// Extra keywords checked in paths and search queries while Child Safety Mode is on.
const CHILD_WORDS: &[&str] = &[
    "porn", "xxx", "nsfw", "hentai", "nude", "naked", "erotic", "fetish", "onlyfans",
    "camgirl", "milf", "escort", "sex video", "sex tape", "gore", "bestiality",
];

#[derive(Default)]
pub struct DomainSet(HashSet<String>);

impl DomainSet {
    /// Accepts one-domain-per-line or hosts-file format; `#` starts a comment.
    pub fn add_text(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let tok = line.split_whitespace().last().unwrap_or("").to_ascii_lowercase();
            if tok.contains('.')
                && tok.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
            {
                self.0.insert(tok);
            }
        }
    }

    /// True if `host` or any parent domain is in the set.
    pub fn contains_host(&self, host: &str) -> bool {
        let mut h = host;
        loop {
            if self.0.contains(h) {
                return true;
            }
            match h.find('.') {
                Some(i) => h = &h[i + 1..],
                None => return false,
            }
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &String> {
        self.0.iter()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Reason {
    Adult,
    Ads,
    Restricted,
    Scheme,
    Query,
}

impl Reason {
    pub fn code(self) -> &'static str {
        match self {
            Reason::Adult => "adult",
            Reason::Ads => "ads",
            Reason::Restricted => "restricted",
            Reason::Scheme => "scheme",
            Reason::Query => "query",
        }
    }
}

pub enum Verdict {
    Allow,
    Redirect(String),
    Block(Reason),
}

pub fn is_internal(url: &Url) -> bool {
    url.scheme() == "rb" || url.host_str() == Some("rb.localhost")
}

pub struct Filter {
    adult: DomainSet,
    ads: DomainSet,
    child: DomainSet,
    engine: Option<Engine>,
}

impl Filter {
    pub fn load() -> Self {
        let bl = config::dir().join("blocklists");
        let build = |builtin: &str, file: &str| {
            let mut s = DomainSet::default();
            s.add_text(builtin);
            if let Ok(t) = fs::read_to_string(bl.join(file)) {
                s.add_text(&t);
            }
            s
        };
        Filter {
            adult: build(ADULT_BUILTIN, "adult.txt"),
            ads: build(ADS_BUILTIN, "ads.txt"),
            child: build(CHILD_BUILTIN, "child.txt"),
            engine: load_engine(),
        }
    }

    /// Decide what to do with a navigation to `raw`.
    pub fn check(&self, raw: &str, child_mode: bool) -> Verdict {
        let Ok(url) = Url::parse(raw) else {
            return Verdict::Block(Reason::Scheme);
        };
        if is_internal(&url) {
            return Verdict::Allow;
        }
        match url.scheme() {
            "https" => {}
            "http" => {
                // HTTPS-only: never load plain HTTP, only ever try the https:// twin.
                let mut u = url.clone();
                return match u.set_scheme("https") {
                    Ok(()) => Verdict::Redirect(u.to_string()),
                    Err(()) => Verdict::Block(Reason::Scheme),
                };
            }
            "blob" => return Verdict::Allow,
            "about" => {
                return if raw == "about:blank" { Verdict::Allow } else { Verdict::Block(Reason::Scheme) }
            }
            _ => return Verdict::Block(Reason::Scheme),
        }

        let host = url.host_str().unwrap_or("").to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return Verdict::Block(Reason::Scheme);
        }

        // Adult content: always blocked, in every mode.
        let tld = host.rsplit('.').next().unwrap_or("");
        if ADULT_TLDS.contains(&tld)
            || self.adult.contains_host(host)
            || ADULT_HOST_WORDS.iter().any(|w| host.contains(w))
        {
            return Verdict::Block(Reason::Adult);
        }

        if child_mode {
            if self.child.contains_host(host) {
                return Verdict::Block(Reason::Restricted);
            }
            let mut hay = url.path().to_lowercase();
            for (_, v) in url.query_pairs() {
                hay.push(' ');
                hay.push_str(&v.to_lowercase());
            }
            if CHILD_WORDS.iter().any(|w| hay.contains(w)) {
                return Verdict::Block(Reason::Query);
            }
        }

        if let Some(safe) = safe_search(&url) {
            return Verdict::Redirect(safe);
        }

        if self.ads.contains_host(host) {
            return Verdict::Block(Reason::Ads);
        }
        if let Some(e) = &self.engine {
            if let Ok(req) = Request::new(raw, raw, "document") {
                if e.check_network_request(&req).matched {
                    return Verdict::Block(Reason::Ads);
                }
            }
        }
        Verdict::Allow
    }

    /// CSS hiding rules from user-supplied EasyList-style filters for this page.
    pub fn cosmetic_css(&self, url: &str) -> Option<String> {
        let e = self.engine.as_ref()?;
        let res = e.url_cosmetic_resources(url);
        if res.hide_selectors.is_empty() {
            return None;
        }
        let mut css = String::new();
        for s in res.hide_selectors.iter().take(4000) {
            css.push_str(s);
            css.push_str("{display:none!important}\n");
        }
        Some(css)
    }

    /// JS injected into every page/frame at document start (all platforms).
    pub fn init_script(&self) -> String {
        let domains: Vec<&String> = self.ads.iter().collect();
        INIT_JS.replace("__DOMAINS__", &serde_json::to_string(&domains).unwrap_or("[]".into()))
    }

    /// WebKit content-blocker rule lists (network-level blocking, Linux/WebKitGTK).
    #[allow(dead_code)]
    pub fn webkit_rules(&self) -> (String, String) {
        let types = json!(["image", "style-sheet", "script", "font", "raw", "svg-document", "media", "popup"]);
        let mut ads = Vec::new();
        for d in self.ads.iter() {
            let esc = d.replace('.', "\\.");
            for f in [format!("^https?://{esc}[/:]"), format!("^https?://[^/]*\\.{esc}[/:]")] {
                ads.push(json!({"trigger": {"url-filter": f, "resource-type": types}, "action": {"type": "block"}}));
            }
        }
        ads.push(json!({"trigger": {"url-filter": ".*"}, "action": {"type": "css-display-none", "selector": GENERIC_HIDE}}));
        let https = json!([{"trigger": {"url-filter": "^http://", "resource-type": types}, "action": {"type": "make-https"}}]);
        (serde_json::Value::Array(ads).to_string(), https.to_string())
    }
}

fn load_engine() -> Option<Engine> {
    let dir = config::dir().join("filters");
    let mut rules: Vec<String> = Vec::new();
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let p = entry.path();
        if p.extension().map_or(false, |e| e == "txt") {
            if let Ok(t) = fs::read_to_string(&p) {
                rules.extend(t.lines().map(str::to_owned));
            }
        }
    }
    if rules.is_empty() {
        return None;
    }
    let mut set = FilterSet::new(false);
    set.add_filters(&rules, ParseOptions::default());
    Some(Engine::from_filter_set(set, true))
}

/// Force strict SafeSearch on the major search engines.
fn safe_search(url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let path = url.path();
    let (param, val) = if (host.starts_with("www.google.") || host.starts_with("google.")) && path == "/search" {
        ("safe", "active")
    } else if (host == "www.bing.com" || host == "bing.com") && path.starts_with("/search") {
        ("adlt", "strict")
    } else if matches!(host, "duckduckgo.com" | "www.duckduckgo.com" | "html.duckduckgo.com") {
        ("kp", "1")
    } else if host == "search.brave.com" && path == "/search" {
        ("safesearch", "strict")
    } else if host == "search.yahoo.com" && path.starts_with("/search") {
        ("vm", "r")
    } else {
        return None;
    };
    if url.query_pairs().any(|(k, v)| k == param && v == val) {
        return None;
    }
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(k, _)| k != param)
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let mut u = url.clone();
    u.query_pairs_mut().clear().extend_pairs(pairs).append_pair(param, val);
    Some(u.to_string())
}

const GENERIC_HIDE: &str = "ins.adsbygoogle,[id^='google_ads_'],[id^='div-gpt-ad'],[data-ad-slot],[data-google-query-id],.advertisement,.ad-banner,.adsbox,.ad-container,iframe[src*='doubleclick.net'],iframe[src*='googlesyndication.com']";

const INIT_JS: &str = r#"(function(){
if(window.__rbInit)return;window.__rbInit=1;
var B=new Set(__DOMAINS__),pending=0,t=null;
function blocked(u){try{var h=new URL(u,location.href).hostname.toLowerCase();while(true){if(B.has(h))return true;var i=h.indexOf('.');if(i<0)return false;h=h.slice(i+1);}}catch(e){return false}}
function hit(){pending++;if(t)return;t=setTimeout(function(){t=null;var n=pending;pending=0;try{window.ipc.postMessage('b'+n)}catch(e){}},400)}
function bad(el){if(!el||el.nodeType!==1)return false;var n=el.tagName;
 if(n==='SCRIPT'||n==='IFRAME'||n==='IMG'||n==='VIDEO'||n==='SOURCE'||n==='EMBED'||n==='OBJECT'){var s=el.getAttribute('src')||el.getAttribute('data');if(s&&blocked(s)){hit();return true}}
 if(n==='LINK'&&el.getAttribute('href')&&blocked(el.getAttribute('href'))){hit();return true}
 return false}
var oF=window.fetch;if(oF)window.fetch=function(i){var u=typeof i==='string'?i:(i&&i.url);if(u&&blocked(u)){hit();return Promise.reject(new TypeError('blocked'))}return oF.apply(this,arguments)};
var oO=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){if(u&&blocked(u)){hit();arguments[1]='data:,'}return oO.apply(this,arguments)};
var oB=navigator.sendBeacon;if(oB)navigator.sendBeacon=function(u){if(blocked(u)){hit();return false}return oB.apply(navigator,arguments)};
var oW=window.open;window.open=function(u){if(u&&blocked(u)){hit();return null}return oW.apply(window,arguments)};
['appendChild','insertBefore'].forEach(function(k){var o=Node.prototype[k];Node.prototype[k]=function(a){if(bad(a))return a;return o.apply(this,arguments)}});
['append','prepend'].forEach(function(k){var o=Element.prototype[k];if(o)Element.prototype[k]=function(){for(var i=0;i<arguments.length;i++){if(bad(arguments[i]))return}return o.apply(this,arguments)}});
new MutationObserver(function(ms){for(var i=0;i<ms.length;i++){var a=ms[i].addedNodes;for(var j=0;j<a.length;j++){if(bad(a[j])&&a[j].parentNode)a[j].parentNode.removeChild(a[j])}}}).observe(document,{childList:true,subtree:true});
var st=document.createElement('style');st.textContent="__HIDE__{display:none!important}";
(document.head||document.documentElement).appendChild(st);
})();"#;

pub fn init_script_with_css(f: &Filter) -> String {
    f.init_script().replace("__HIDE__", GENERIC_HIDE)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f() -> Filter {
        let mut adult = DomainSet::default();
        adult.add_text(ADULT_BUILTIN);
        let mut ads = DomainSet::default();
        ads.add_text(ADS_BUILTIN);
        let mut child = DomainSet::default();
        child.add_text(CHILD_BUILTIN);
        Filter { adult, ads, child, engine: None }
    }
    fn blocked(v: Verdict, r: Reason) -> bool {
        matches!(v, Verdict::Block(x) if x == r)
    }

    #[test]
    fn http_is_never_loaded_only_upgraded() {
        match f().check("http://example.com/a?b=1", false) {
            Verdict::Redirect(u) => assert_eq!(u, "https://example.com/a?b=1"),
            _ => panic!("expected https upgrade"),
        }
    }
    #[test]
    fn non_web_schemes_blocked() {
        for u in ["ftp://x.com/f", "file:///etc/passwd", "data:text/html,hi", "javascript:alert(1)"] {
            assert!(blocked(f().check(u, false), Reason::Scheme), "{u}");
        }
    }
    #[test]
    fn adult_sites_blocked_always() {
        let f = f();
        for u in [
            "https://pornhub.com/", "https://www.xvideos.com/x", "https://de.xhamster.com/",
            "https://something.xxx/", "https://freeporn-site.net/", "https://cdn.onlyfans.com/a",
        ] {
            assert!(blocked(f.check(u, false), Reason::Adult), "{u}");
        }
        assert!(matches!(f.check("https://en.wikipedia.org/wiki/Sussex", false), Verdict::Allow));
    }
    #[test]
    fn ads_blocked() {
        assert!(blocked(f().check("https://ads.doubleclick.net/x", false), Reason::Ads));
    }
    #[test]
    fn child_mode_extras() {
        let f = f();
        assert!(matches!(f.check("https://www.reddit.com/", false), Verdict::Allow));
        assert!(blocked(f.check("https://www.reddit.com/", true), Reason::Restricted));
        assert!(blocked(f.check("https://example.com/watch?q=nude+photos", true), Reason::Query));
        assert!(matches!(f.check("https://example.com/watch?q=cats", true), Verdict::Allow));
    }
    #[test]
    fn safesearch_enforced_without_loops() {
        let f = f();
        let Verdict::Redirect(u) = f.check("https://www.google.com/search?q=cats", false) else { panic!() };
        assert!(u.contains("safe=active"));
        assert!(matches!(f.check(&u, false), Verdict::Allow));
        let Verdict::Redirect(u) = f.check("https://duckduckgo.com/?q=cats&kp=-2", false) else { panic!() };
        assert!(u.contains("kp=1") && !u.contains("kp=-2"));
    }
    #[test]
    fn internal_pages_allowed() {
        assert!(matches!(f().check("rb://localhost/home", true), Verdict::Allow));
    }
}
