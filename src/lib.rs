use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::raw::c_char;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static REC_CANCEL: AtomicBool = AtomicBool::new(false);
static REC_RUNNING: AtomicBool = AtomicBool::new(false);
static RNG_STATE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn jitter_ms(min_ms: u64, max_ms: u64) -> u64 {
    if max_ms <= min_ms {
        return min_ms;
    }
    let mut s = RNG_STATE.load(Ordering::Relaxed);
    if s == 0 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        s = nanos ^ ((std::process::id() as u64) << 17) ^ 0xa076_1d64_78bd_642f;
    }
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    RNG_STATE.store(s, Ordering::Relaxed);
    min_ms + (s % (max_ms - min_ms + 1))
}

fn detect_captcha_kind(cdp: &mut CdpWs) -> Option<String> {
    let cap_js = "(()=>{if(document.querySelector('iframe[src*=\"recaptcha/api2/bframe\"],iframe[src*=\"recaptcha/enterprise/bframe\"]'))return 'recaptcha_img';if(document.querySelector('iframe[src*=\"recaptcha\"]'))return 'recaptcha_v2';if(location.pathname.startsWith('/sorry')||document.querySelector('form#captcha-form')||/unusual traffic|異常流量|not a robot/i.test((document.body?.innerText||'').slice(0,1200)))return 'google_sorry';return 'OK';})()";
    let resp = cdp.eval_js(cap_js)?;
    match json_extract_value_str(&resp).as_deref() {
        Some("OK") | None => None,
        Some(k) => Some(k.to_string()),
    }
}
static REC_LOGS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();
static API_STARTED: AtomicBool = AtomicBool::new(false);
static HTTP_BIND_FAILED: AtomicBool = AtomicBool::new(false);

/// v2.9.36 L13: 1 when the local API could not bind 127.0.0.1:19527.
#[no_mangle]
pub extern "C" fn ez2_http_api_failed() -> i32 {
    i32::from(HTTP_BIND_FAILED.load(Ordering::Acquire))
}
static API_TOKEN: OnceLock<String> = OnceLock::new();
static INDEX_LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// v2.9.34 P0: paths, API token, allowed recording roots
// ---------------------------------------------------------------------------
const DEFAULT_REC_ROOT: &str = "~/Desktop/hisstw";
const DEFAULT_OUT_DIR: &str = "~/Desktop/hisstw/recordings";
const BACKUP_KEEP: usize = 300;
/// v2.9.36 L12: backup folder size and age limits (the newest BACKUP_MIN_KEEP stay).
const BACKUP_MAX_BYTES: u64 = 500 * 1024 * 1024;
const BACKUP_MAX_DAYS: u64 = 90;
const BACKUP_MIN_KEEP: usize = 20;
const SCHEMA_VERSION: u32 = 2;
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const MIN_FREE_DISK_GB: f64 = 2.0;
/// v2.9.35 M14: Google result pages per day, all folders together.
const DEFAULT_DAILY_CAP: usize = 400;

// v2.9.34 P1-8: domain matching by hostname. Injected in front of every SERP script;
// expects a `dom` variable (normalized domain, no www). Also used by tests/ (node).
// HOST_JS_BEGIN
const HOST_JS: &str = r#"const ez2G=/(^|\.)google\.[a-z.]+$/;const ez2Host=u=>{try{let x=new URL(u,location.href);if(ez2G.test(x.hostname)&&x.pathname==='/url'){const t=x.searchParams.get('q')||x.searchParams.get('url');if(t)x=new URL(t);}return x.hostname.toLowerCase().replace(/^www\./,'');}catch(e){return '';}};const ez2Is=h=>!!h&&!!dom&&(h===dom||h.endsWith('.'+dom));const ez2Cite=t=>{const m=String(t||'').toLowerCase().trim().match(/^(?:https?:\/\/)?([a-z0-9.-]+)/);return m?m[1].replace(/^www\./,''):'';};const ez2Self=(href,cite)=>{const h=ez2Host(href);if(h&&!ez2G.test(h))return ez2Is(h);return ez2Is(ez2Cite(cite));};"#;
// HOST_JS_END

/// "https://www.Example.com/en/" -> "example.com"; keeps only [a-z0-9.-].
// v2.9.36 H2: readiness of the Google home page (see record_one_keyword).
const HOME_READY_JS: &str = "(()=>{if(window.__ez2Old)return 'WAIT';const h=location.hostname;if(h.includes('consent.google'))return 'READY';if(location.pathname.startsWith('/sorry'))return 'READY';if(document.readyState!=='complete')return 'WAIT';if(!/(^|\\.)google\\./.test(h))return 'WAIT';if(location.pathname!=='/'&&location.pathname!=='/webhp')return 'WAIT';if(/[?&#]q=/.test(location.search+location.hash))return 'WAIT';return document.querySelector('textarea[name=q],input[name=q],#L2AGLb,#W0wltc,form[action*=\"consent\"]')?'READY':'WAIT';})()";

fn normalize_domain(raw: &str) -> String {
    let t = raw.trim().to_lowercase();
    let t = t.trim_start_matches("https://").trim_start_matches("http://");
    let t = t.trim_start_matches("www.");
    let host = t.split(['/', '?', '#', ':']).next().unwrap_or("");
    host.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-').collect()
}

/// v2.9.34 P2-11: Google interface language for a country.
/// mode "legacy" = old behaviour (tw zh-TW, jp ja, everything else en);
/// mode "manual" = use `manual` if it looks like a language code; otherwise auto.
fn hl_for_gl(gl: &str, mode: &str, manual: &str) -> String {
    let m = manual.trim();
    if mode == "manual"
        && !m.is_empty()
        && m.len() <= 8
        && m.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return m.to_string();
    }
    if mode == "legacy" {
        return match gl {
            "tw" => "zh-TW",
            "jp" => "ja",
            _ => "en",
        }
        .to_string();
    }
    match gl {
        "tw" => "zh-TW",
        "jp" => "ja",
        "de" => "de",
        "fr" => "fr",
        "es" => "es",
        "it" => "it",
        "nl" => "nl",
        "hk" => "zh-HK",
        "kr" => "ko",
        "br" => "pt-BR",
        _ => "en",
    }
    .to_string()
}

/// v2.9.34 P2-14a: SHA-256 via macOS `shasum -a 256`; empty string if unavailable.
fn sha256_file(path: &std::path::Path) -> String {
    if !path.exists() {
        return String::new();
    }
    Command::new("/usr/bin/shasum")
        .args(["-a", "256", path.to_str().unwrap_or("")])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.split_whitespace().next().map(|h| h.to_string()))
        .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or_default()
}

/// v2.9.34 P1-9: country of the exit IP, through the same proxy Chrome uses.
fn egress_country(proxy: &str) -> String {
    let mut args: Vec<String> = vec!["-s".into(), "-m".into(), "8".into()];
    if !proxy.is_empty() {
        args.push("--proxy".into());
        args.push(proxy.to_string());
    }
    args.push("https://www.cloudflare.com/cdn-cgi/trace".into());
    let out = Command::new("/usr/bin/curl").args(&args).output();
    if let Ok(o) = out {
        let txt = String::from_utf8_lossy(&o.stdout);
        for line in txt.lines() {
            if let Some(v) = line.strip_prefix("loc=") {
                let v = v.trim().to_uppercase();
                if v.len() == 2 && v.chars().all(|c| c.is_ascii_uppercase()) {
                    return v;
                }
            }
        }
    }
    String::new()
}

fn gl_matches_country(gl: &str, cc: &str) -> bool {
    let g = if gl == "uk" { "gb" } else { gl };
    g.eq_ignore_ascii_case(cc)
}

/// v2.9.34 P3-17: free space (GB) on the volume holding `path`, via `df -k`.
fn free_disk_gb(path: &std::path::Path) -> Option<f64> {
    let o = Command::new("/bin/df").args(["-k", path.to_str()?]).output().ok()?;
    let txt = String::from_utf8_lossy(&o.stdout);
    let line = txt.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    let avail_kb: f64 = cols.get(3)?.parse().ok()?;
    Some(avail_kb / 1024.0 / 1024.0)
}

/// Count today's finished/failed rows in index.json (for the daily cap).
/// v2.9.35 M14: the daily cap counts Google result pages actually loaded today,
/// shared by every output folder (kept in Application Support), because that is
/// what Google sees — not the number of rows in one folder's index.json.
static DAILY_LOADS_LOCK: Mutex<()> = Mutex::new(());

fn daily_loads_path() -> PathBuf {
    app_support_dir().join("daily-google-loads.txt")
}

fn google_loads_today(today: &str) -> usize {
    let _g = DAILY_LOADS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let txt = fs::read_to_string(daily_loads_path()).unwrap_or_default();
    match txt.trim().split_once(' ') {
        Some((d, n)) if d == today => n.trim().parse().unwrap_or(0),
        _ => 0,
    }
}

fn bump_google_loads() {
    let today = now_parts().1;
    let _g = DAILY_LOADS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let txt = fs::read_to_string(daily_loads_path()).unwrap_or_default();
    let n: usize = match txt.trim().split_once(' ') {
        Some((d, n)) if d == today => n.trim().parse().unwrap_or(0),
        _ => 0,
    };
    let _ = fs::create_dir_all(app_support_dir());
    let _ = fs::write(daily_loads_path(), format!("{} {}\n", today, n + 1));
}

/// Insert extra JSON members (`"a":1,"b":"x"`) before the closing brace of an object string.
fn add_json_fields(entry: &str, extra: &str) -> String {
    if extra.is_empty() {
        return entry.to_string();
    }
    match entry.rfind('}') {
        Some(i) => format!("{},{}{}", &entry[..i], extra, &entry[i..]),
        None => entry.to_string(),
    }
}

/// Per-batch values recorded with every row.
struct RecOpts {
    hl: String,
    egress: String,
    overlay: bool,
    /// v2.9.36 L3 (off by default): skip result cards inside video / news / image
    /// packs and other SERP feature blocks when counting the rank.
    organic_only: bool,
}

/// v2.9.36 L3: SERP feature containers whose h3 links are not organic results.
const SERP_FEATURE_SEL: &str = "g-scrolling-carousel,g-section-with-header,#iur,#imagebox_bigimages,.related-question-pair,block-component,.xpdopen,[data-attrid^=\\\"kc:\\\"],div[data-mcpr],.M8OgIe,.YzCcne,video-voyager,[role=\\\"complementary\\\"]";

/// v2.9.36 M2: which search this is inside the current Chrome session (1 = a fresh
/// incognito profile). Recorded on every row as session_seq.
static SESSION_SEQ: AtomicU32 = AtomicU32::new(0);

impl RecOpts {
    fn skip_js(&self) -> String {
        if self.organic_only {
            format!("const ez2Skip='{}';", SERP_FEATURE_SEL)
        } else {
            "const ez2Skip=null;".to_string()
        }
    }
    fn rank_method(&self) -> &'static str {
        if self.organic_only {
            "organic-v1"
        } else {
            "all-h3"
        }
    }
    fn meta_json(&self) -> String {
        format!(
            "\"schema_version\":{},\"app_version\":\"{}\",\"hl\":\"{}\",\"egress_country\":\"{}\"",
            SCHEMA_VERSION,
            APP_VERSION,
            json_escape(&self.hl),
            json_escape(&self.egress)
        )
    }
}

#[cfg(not(test))]
fn home_dir() -> String {
    std::env::var("HOME").unwrap_or_default()
}

/// v2.9.36 L15: tests never touch the real home folder and never change the
/// process-wide HOME variable (other tests run in parallel threads).
#[cfg(test)]
static TEST_HOME: Mutex<Option<String>> = Mutex::new(None);

#[cfg(test)]
fn home_dir() -> String {
    let cur = TEST_HOME.lock().unwrap_or_else(|e| e.into_inner()).clone();
    cur.unwrap_or_else(|| {
        let d = std::env::temp_dir().join(format!("ez2test-default-home-{}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        d.to_string_lossy().to_string()
    })
}

fn expand_tilde(s: &str) -> String {
    let t = s.trim();
    if t == "~" {
        return home_dir();
    }
    if let Some(rest) = t.strip_prefix("~/") {
        return format!("{}/{}", home_dir(), rest);
    }
    t.to_string()
}

fn app_support_dir() -> PathBuf {
    PathBuf::from(home_dir()).join("Library/Application Support/Ez2Incognito")
}

fn random_hex(n_bytes: usize) -> String {
    let mut buf = vec![0u8; n_bytes];
    let mut ok = false;
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        ok = f.read_exact(&mut buf).is_ok();
    }
    if !ok {
        for b in buf.iter_mut() {
            *b = (jitter_ms(0, 255) & 0xff) as u8;
        }
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Token required by POST /record, POST /stop and GET /results.
/// Stored in ~/Library/Application Support/Ez2Incognito/api-token (mode 0600).
fn api_token() -> &'static str {
    API_TOKEN.get_or_init(|| {
        let dir = app_support_dir();
        let path = dir.join("api-token");
        if let Ok(t) = fs::read_to_string(&path) {
            let t = t.trim().to_string();
            if t.len() >= 32 {
                return t;
            }
        }
        let _ = fs::create_dir_all(&dir);
        let tok = random_hex(24);
        {
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(mut f) = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
            {
                let _ = f.write_all(tok.as_bytes());
            }
        }
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        tok
    })
}

/// Recording roots the HTTP API may write to / read from.
/// Default ~/Desktop/hisstw, plus one absolute or ~ path per line in allowed-roots.txt.
fn allowed_roots() -> Vec<PathBuf> {
    let mut roots = vec![PathBuf::from(expand_tilde(DEFAULT_REC_ROOT))];
    if let Ok(txt) = fs::read_to_string(app_support_dir().join("allowed-roots.txt")) {
        for line in txt.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let p = PathBuf::from(expand_tilde(l));
            if p.is_absolute() && p.components().count() >= 3 {
                roots.push(p);
            }
        }
    }
    roots
}

/// Returns the expanded path if it is inside an allowed root and has no `..`.
fn path_in_allowed_root(raw: &str) -> Option<PathBuf> {
    let p = PathBuf::from(expand_tilde(raw));
    if !p.is_absolute() {
        return None;
    }
    if p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return None;
    }
    let canon_or = |x: &PathBuf| fs::canonicalize(x).unwrap_or_else(|_| x.clone());
    for root in allowed_roots() {
        if p.starts_with(&root) {
            // If the directory already exists, make sure symlinks don't escape the root.
            if p.exists() && !canon_or(&p).starts_with(canon_or(&root)) {
                continue;
            }
            return Some(p);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// v2.9.34 P0: index.json backup + atomic write (format stays one object per line)
// ---------------------------------------------------------------------------
fn millis_stamp() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_millis())
        .unwrap_or(0);
    format!("{}-{:03}", now_parts().0, ms)
}

fn backup_index(out_dir: &Path) {
    let idx_path = out_dir.join("index.json");
    if !idx_path.exists() {
        return;
    }
    let bdir = out_dir.join("_backup");
    if fs::create_dir_all(&bdir).is_err() {
        return;
    }
    let mut dest = bdir.join(format!("index-{}.json", millis_stamp()));
    let mut n = 1;
    while dest.exists() {
        dest = bdir.join(format!("index-{}-{}.json", millis_stamp(), n));
        n += 1;
    }
    let _ = fs::copy(&idx_path, &dest);
    prune_backups(&bdir, BACKUP_KEEP, BACKUP_MAX_BYTES, BACKUP_MAX_DAYS, BACKUP_MIN_KEEP);
}

/// Keep only the newest `keep` backups (only our own index-*.json copies).
fn prune_backups(bdir: &Path, keep: usize, max_bytes: u64, max_days: u64, min_keep: usize) {
    if let Ok(rd) = fs::read_dir(bdir) {
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("index-") && n.ends_with(".json"))
            .collect();
        // v2.9.36 L12: besides the count, keep the folder under BACKUP_MAX_BYTES and drop
        // copies older than BACKUP_MAX_DAYS, but always keep the newest BACKUP_MIN_KEEP.
        names.sort();
        names.reverse(); // newest first (names carry a millisecond stamp)
        let now = SystemTime::now();
        let mut total: u64 = 0;
        for (i, n) in names.iter().enumerate() {
            let p = bdir.join(n);
            let meta = fs::metadata(&p).ok();
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let age_days = meta
                .and_then(|m| m.modified().ok())
                .and_then(|t| now.duration_since(t).ok())
                .map(|d| d.as_secs() / 86_400)
                .unwrap_or(0);
            total += size;
            let over = i >= keep || total > max_bytes || age_days > max_days;
            if over && i >= min_keep {
                let _ = fs::remove_file(&p);
            }
        }
    }
}

fn write_index_atomic(out_dir: &PathBuf, content: &str) -> bool {
    // v2.9.36 S2: never write a file JSON.parse would reject.
    if !json_valid(content) {
        log_rec("⚠️ 要寫入的 index.json 不是有效 JSON，已拒絕寫入（原檔未變動）");
        return false;
    }
    backup_index(out_dir);
    let idx_path = out_dir.join("index.json");
    let tmp = out_dir.join(format!(".index.json.tmp-{}", std::process::id()));
    let ok = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, &idx_path)?;
        // v2.9.36 L12: make the rename itself durable.
        if let Ok(d) = fs::File::open(out_dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if ok.is_err() {
        let _ = fs::remove_file(&tmp);
        log_rec(&format!("⚠️ index.json 寫入失敗：{:?}", ok.err()));
        return false;
    }
    true
}

struct CleanChromeSession {
    child: Child,
    port: u16,
    prof_dir: String,
    proxy: String,
    /// v2.9.36 L11: DevTools path of the tab this app opened, so a tab the user opens
    /// in the recorder's Chrome is never driven by mistake.
    page_ws: String,
}

/// v2.9.36 L11: Chrome in /Applications or ~/Applications.
fn chrome_bin() -> Option<PathBuf> {
    let rel = "Google Chrome.app/Contents/MacOS/Google Chrome";
    [PathBuf::from("/Applications"), PathBuf::from(expand_tilde("~/Applications"))]
        .into_iter()
        .map(|d| d.join(rel))
        .find(|p| p.exists())
}

/// v2.9.36 L11: the page target whose DevTools path matches `want`, else the first page.
fn pick_page_ws(json_str: &str, want: &str) -> Option<String> {
    if !want.is_empty() && json_str.contains(want) {
        return Some(want.to_string());
    }
    extract_ws_path(json_str)
}

static LIVE_CHROME: OnceLock<Mutex<Option<CleanChromeSession>>> = OnceLock::new();
/// v2.9.35 F2: PID of the recorder's own Chrome (0 = none). The Obj-C side only
/// measures/records windows owned by this PID, never the user's everyday Chrome.
static LIVE_CHROME_PID: AtomicU32 = AtomicU32::new(0);

#[no_mangle]
pub extern "C" fn ez2_live_chrome_pid() -> i32 {
    LIVE_CHROME_PID.load(Ordering::Acquire) as i32
}

fn close_live_chrome() {
    if let Some(m) = LIVE_CHROME.get() {
        if let Ok(mut guard) = m.lock() {
            if let Some(mut sess) = guard.take() {
                LIVE_CHROME_PID.store(0, Ordering::Release);
                let _ = sess.child.kill();
                let _ = sess.child.wait();
                let _ = fs::remove_dir_all(&sess.prof_dir);
            }
        }
    }
}

fn ensure_live_chrome_cdp(home_url: &str, proxy: &str, idx_label: &str, gl: &str) -> Result<CdpWs, String> {
    let m = LIVE_CHROME.get_or_init(|| Mutex::new(None));
    let mut reuse_port: Option<u16> = None;
    let mut reuse_ws = String::new();
    if let Ok(mut guard) = m.lock() {
        if let Some(sess) = guard.as_mut() {
            let alive = sess.child.try_wait().ok().flatten().is_none();
            if alive && sess.proxy == proxy {
                reuse_port = Some(sess.port);
                reuse_ws = sess.page_ws.clone();
            } else {
                LIVE_CHROME_PID.store(0, Ordering::Release);
                let _ = sess.child.kill();
                let _ = sess.child.wait();
                let _ = fs::remove_dir_all(&sess.prof_dir);
                *guard = None;
            }
        }
    }
    if let Some(port) = reuse_port {
        if let Some(ws_path) = http_get_local(port, "/json/list").and_then(|j| pick_page_ws(&j, &reuse_ws)) {
            if let Some(mut cdp) = CdpWs::connect(port, &ws_path) {
                SESSION_SEQ.fetch_add(1, Ordering::AcqRel);
                send_status(&format!("{} 沿用乾淨無痕視窗前往 Google 首頁（{}）…", idx_label, gl.to_uppercase()));
                // v2.9.36 H2: mark the current (old) document first. The readiness check
                // waits until this marker is gone, so an old results page can never be
                // mistaken for the freshly loaded Google home page.
                let nav_js = format!("window.__ez2Old=1;window.location.href='{}';'NAV'", js_sq(home_url));
                let _ = cdp.eval_js(&nav_js);
                thread::sleep(Duration::from_millis(550));
                return Ok(cdp);
            }
        }
        close_live_chrome();
    }

    // v2.9.36 L11: Chrome picks its own free DevTools port (port 0) and writes it to
    // DevToolsActivePort, so there is no race between choosing a port and using it.
    let Some(chrome_path) = chrome_bin() else {
        return Err("找不到 Google Chrome（/Applications 或 ~/Applications）".to_string());
    };
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let prof_dir = format!("/tmp/ez2-rec-prof-{}-{:x}", std::process::id(), nanos);
    let _ = fs::remove_dir_all(&prof_dir);

    send_status(&format!("{} 開啟乾淨無痕 Chrome（{}）…", idx_label, gl.to_uppercase()));
    let mut chrome_args = vec![
        "--incognito".to_string(),
        format!("--user-data-dir={}", prof_dir),
        "--remote-debugging-port=0".to_string(),
        "--window-position=60,60".to_string(),
        "--window-size=1280,820".to_string(),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
    ];
    if !proxy.is_empty() {
        chrome_args.push(format!("--proxy-server={}", proxy));
    }
    chrome_args.push(home_url.to_string());
    let mut chrome = Command::new(&chrome_path)
        .args(&chrome_args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("無法啟動 Chrome ({})", e))?;

    let mut ws_path = None;
    let mut port: u16 = 0;
    for _ in 0..40 {
        if port == 0 {
            port = fs::read_to_string(format!("{}/DevToolsActivePort", prof_dir))
                .ok()
                .and_then(|t| t.lines().next().and_then(|l| l.trim().parse().ok()))
                .unwrap_or(0);
        }
        if port != 0 {
            if let Some(j) = http_get_local(port, "/json/list") {
                if let Some(wp) = extract_ws_path(&j) {
                    ws_path = Some(wp);
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    let page_ws = ws_path.clone().unwrap_or_default();
    let Some(cdp) = ws_path.and_then(|p| CdpWs::connect(port, &p)) else {
        let _ = chrome.kill();
        let _ = chrome.wait();
        let _ = fs::remove_dir_all(&prof_dir);
        return Err(format!("無法連線 Chrome DevTools（埠 {}）", port));
    };
    LIVE_CHROME_PID.store(chrome.id(), Ordering::Release);
    SESSION_SEQ.store(1, Ordering::Release);
    if let Ok(mut guard) = m.lock() {
        *guard = Some(CleanChromeSession {
            child: chrome,
            port,
            prof_dir,
            proxy: proxy.to_string(),
            page_ws,
        });
    }
    Ok(cdp)
}

extern "C" {
    fn ez2_show_incognito_red_box(seconds: i32);
    fn ez2_show_target_red_box(x: i32, y: i32, w: i32, h: i32, label: *const c_char, seconds: i32);
    fn ez2_rec_status(msg: *const c_char);
    fn ez2_get_chrome_bounds(x: *mut i32, y: *mut i32, w: *mut i32, h: *mut i32) -> i32;
    fn ez2_get_perm_flags(ax: *mut i32, sc: *mut i32, ch: *mut i32, ff: *mut i32);
}

/// v2.9.34 P3-17: persistent log in ~/Library/Logs (was /tmp).
fn rec_log_path() -> PathBuf {
    let dir = PathBuf::from(home_dir()).join("Library/Logs");
    let _ = fs::create_dir_all(&dir);
    dir.join("Ez2Incognito.log")
}

/// v2.9.35 L2: keep log lines short (full SERP JSON made the log grow fast).
fn log_trim(s: &str) -> String {
    if s.chars().count() <= 600 {
        s.to_string()
    } else {
        let head: String = s.chars().take(600).collect();
        format!("{}…(+{} 字)", head, s.chars().count() - 600)
    }
}

/// v2.9.35 L2: the log file rolls over to Ez2Incognito.log.1 at this size.
const LOG_ROTATE_BYTES: u64 = 5 * 1024 * 1024;
static LOG_FILE_LOCK: Mutex<()> = Mutex::new(());

fn rotate_log_if_big(path: &Path, limit: u64) {
    if fs::metadata(path).map(|m| m.len() >= limit).unwrap_or(false) {
        let mut old = path.as_os_str().to_owned();
        old.push(".1");
        let _ = fs::rename(path, PathBuf::from(old));
    }
}

fn log_rec(msg: &str) {
    {
        let _g = LOG_FILE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let path = rec_log_path();
        rotate_log_if_big(&path, LOG_ROTATE_BYTES);
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{}", msg);
        }
    }
    let m = REC_LOGS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut v) = m.lock() {
        v.push(msg.to_string());
        if v.len() > 120 {
            let drain_n = v.len() - 120;
            v.drain(0..drain_n);
        }
    }
}

/// v2.9.35 M2: set once a batch has reported its final DONE:/ERR: line.
static FINAL_SENT: AtomicBool = AtomicBool::new(false);

fn send_status(msg: &str) {
    if msg.starts_with("DONE:") || msg.starts_with("ERR:") {
        FINAL_SENT.store(true, Ordering::Release);
    }
    log_rec(msg);
    if let Ok(c) = CString::new(msg) {
        unsafe { ez2_rec_status(c.as_ptr()) };
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(h), Some(l)) = (
                    (bytes[i + 1] as char).to_digit(16),
                    (bytes[i + 2] as char).to_digit(16),
                ) {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let mut parts = pair.splitn(2, '=');
        let k = percent_decode(parts.next().unwrap_or(""));
        let v = percent_decode(parts.next().unwrap_or(""));
        map.insert(k, v);
    }
    map
}

struct Params {
    q: String,
    p: u32,
    gl: String,
    hl: String,
    rec: bool,
    dom: String,
    _delay_ms: u64,
}

fn validate_url(raw: &str) -> Result<Params, &'static str> {
    let trimmed = raw.trim();
    let lower_prefix = trimmed.get(..15).map(|s| s.to_ascii_lowercase());
    if lower_prefix.as_deref() != Some("ez2incognito://") {
        return Err("bad scheme");
    }
    let rest = &trimmed[15..];
    let query = rest.split_once('?').map(|x| x.1).unwrap_or("");
    let params = parse_query(query);

    let q = params.get("q").cloned().unwrap_or_default();
    let q_chars = q.chars().count();
    if q_chars == 0 || q_chars > 100 {
        return Err("invalid q");
    }

    let p_str = params.get("p").map(String::as_str).unwrap_or("1");
    let p: u32 = p_str.parse().map_err(|_| "invalid p")?;
    if !(1..=10).contains(&p) {
        return Err("p out of range");
    }

    let raw_gl = params.get("gl").cloned().unwrap_or_else(|| "tw".to_string()).to_lowercase();
    let gl = if raw_gl == "uk" { "gb".to_string() } else { raw_gl };
    if gl.len() != 2 || !gl.bytes().all(|b| b.is_ascii_lowercase()) {
        return Err("invalid gl");
    }

    let hl = params.get("hl").cloned().unwrap_or_else(|| "zh-TW".to_string());
    if !matches!(
        hl.as_str(),
        "zh-TW" | "zh-HK" | "en" | "ja" | "de" | "fr" | "es" | "it" | "nl" | "ko" | "pt-BR"
    ) {
        return Err("invalid hl");
    }
    let dom = normalize_domain(params.get("dom").map(String::as_str).unwrap_or(""));

    let rec = params.get("rec").map(String::as_str).unwrap_or("1") != "0";
    let delay_secs: u64 = params
        .get("delay")
        .and_then(|s| s.parse::<f64>().ok())
        .map(|s| (s.clamp(0.0, 10.0) * 1000.0) as u64)
        .unwrap_or(1400);

    Ok(Params {
        q,
        p,
        gl,
        hl,
        rec,
        dom,
        _delay_ms: delay_secs,
    })
}

fn show_dialog(msg: &str) {
    let script = format!(
        "display dialog \"{}\" buttons {{\"好\"}} default button 1 with title \"Ez2 無痕查看\"",
        msg.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let _ = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(script)
        .status();
}

fn show_settings_dialog(msg: &str, pref_url: &str) {
    let script = format!(
        "set r to button returned of (display dialog \"{}\" buttons {{\"關閉\", \"前往系統設定\"}} default button 2 with title \"Ez2 無痕查看\")\nreturn r",
        msg.replace('\\', "\\\\").replace('"', "\\\"")
    );
    if let Ok(out) = Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(script)
        .output()
    {
        let btn = String::from_utf8_lossy(&out.stdout);
        if btn.trim() == "前往系統設定" {
            let _ = Command::new("/usr/bin/open").arg(pref_url).status();
        }
    }
}

fn handle_url_inner(raw: &str) {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().starts_with("ez2incognito://open-settings") {
        let _ = Command::new("/usr/bin/open")
            .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility")
            .status();
        return;
    }

    let cfg = match validate_url(raw) {
        Ok(c) => c,
        Err(e) => {
            show_dialog(&format!("無法開啟連結（{}）", e));
            return;
        }
    };

    // v2.9.35 M4: both link kinds now open the search URL directly in a new
    // incognito Chrome window. No clipboard change and no simulated Cmd+V/Enter,
    // which could type into whatever window happened to be in front.
    let start = if cfg.rec { 0 } else { (cfg.p - 1) * 10 };
    // v2.9.34 P2-12: highlight the domain passed in `dom` (no hard-coded client).
    let frag = if cfg.dom.is_empty() || cfg.rec { String::new() } else { format!("#:~:text={}", percent_encode(&cfg.dom)) };
    let url = format!(
        "https://www.google.com/search?q={}&gl={}&hl={}&pws=0&start={}{}",
        percent_encode(&cfg.q),
        cfg.gl,
        cfg.hl,
        start,
        frag
    );
    let _ = Command::new("/usr/bin/open")
        .args(["-na", "Google Chrome", "--args", "--incognito", &url])
        .status();
}

// --- Minimal HTTP + RFC6455 WebSocket CDP client (zero external crates) ---

fn http_get_local(port: u16, path: &str) -> Option<String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        path, port
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                let s = String::from_utf8_lossy(&raw);
                if let Some(sep) = s.find("\r\n\r\n") {
                    if s[sep + 4..].contains(']') {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    text.split("\r\n\r\n").nth(1).map(|s| s.to_string())
}

fn extract_ws_path(json_str: &str) -> Option<String> {
    // Look for "type": "page" and its "webSocketDebuggerUrl": "ws://127.0.0.1:19222/devtools/page/..."
    for chunk in json_str.split('{') {
        if chunk.contains("\"page\"") {
            if let Some(pos) = chunk.find("\"webSocketDebuggerUrl\"") {
                let rest = &chunk[pos..];
                if let Some(q1) = rest.find("ws://") {
                    let after = &rest[q1..];
                    if let Some(q2) = after.find('"') {
                        let ws_url = &after[..q2];
                        if let Some(slash) = ws_url[5..].find('/') {
                            return Some(ws_url[5 + slash..].to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

struct CdpWs {
    stream: TcpStream,
    next_id: u32,
    /// v2.9.35 L1: set when a read failed part-way through a frame; the byte stream
    /// is then out of step, so every later read fails instead of misparsing.
    broken: bool,
}

/// v2.9.35 L1: largest CDP message we accept (full-page screenshots are the biggest).
const CDP_MAX_MSG: u64 = 64 * 1024 * 1024;

impl CdpWs {
    fn connect(port: u16, ws_path: &str) -> Option<Self> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            ws_path, port
        );
        stream.write_all(req.as_bytes()).ok()?;
        let mut hdr = Vec::new();
        let mut b = [0u8; 1];
        while stream.read_exact(&mut b).is_ok() {
            hdr.push(b[0]);
            if hdr.ends_with(b"\r\n\r\n") {
                break;
            }
            if hdr.len() > 8192 {
                return None;
            }
        }
        let hs = String::from_utf8_lossy(&hdr);
        if !hs.contains("101") {
            return None;
        }
        Some(Self { stream, next_id: 1, broken: false })
    }

    fn send_text(&mut self, txt: &str) -> bool {
        let payload = txt.as_bytes();
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x81); // FIN + text
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        if payload.len() < 126 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() < 65536 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[i % 4]);
        }
        self.stream.write_all(&frame).is_ok()
    }

    fn recv_text(&mut self) -> Option<String> {
        if self.broken {
            return None;
        }
        let r = self.recv_text_inner();
        if r.is_none() && self.broken {
            log_rec("  CDP stream out of step (partial frame or oversize), connection dropped");
        }
        r
    }

    fn recv_text_inner(&mut self) -> Option<String> {
        let mut full = Vec::new();
        let mut in_text = false;
        loop {
            // A timeout before the first byte of a frame is harmless (nothing consumed).
            let mut h0 = [0u8; 1];
            if self.stream.read_exact(&mut h0).is_err() {
                // Between fragments of one message we'd lose the first half.
                if in_text {
                    self.broken = true;
                }
                return None;
            }
            // From here on a failure leaves us mid-frame.
            self.broken = true;
            let mut h1 = [0u8; 1];
            self.stream.read_exact(&mut h1).ok()?;
            let h = [h0[0], h1[0]];
            let fin = (h[0] & 0x80) != 0;
            let opcode = h[0] & 0x0f;
            let masked = (h[1] & 0x80) != 0;
            let mut len = (h[1] & 0x7f) as u64;
            if len == 126 {
                let mut b = [0u8; 2];
                self.stream.read_exact(&mut b).ok()?;
                len = u16::from_be_bytes(b) as u64;
            } else if len == 127 {
                let mut b = [0u8; 8];
                self.stream.read_exact(&mut b).ok()?;
                len = u64::from_be_bytes(b);
            }
            if len > CDP_MAX_MSG || full.len() as u64 + len > CDP_MAX_MSG {
                return None; // stays broken: we can't skip an oversize frame safely
            }
            let mut mask_key = [0u8; 4];
            if masked {
                self.stream.read_exact(&mut mask_key).ok()?;
            }
            let mut data = vec![0u8; len as usize];
            self.stream.read_exact(&mut data).ok()?;
            self.broken = false;
            if masked {
                for i in 0..data.len() {
                    data[i] ^= mask_key[i % 4];
                }
            }
            if opcode == 0x8 {
                return None;
            }
            if opcode == 0x9 || opcode == 0xA {
                continue;
            }
            if opcode == 0x1 {
                full.clear();
                full.extend_from_slice(&data);
                in_text = true;
            } else if opcode == 0x0 && in_text {
                full.extend_from_slice(&data);
            }
            if fin && in_text {
                return Some(String::from_utf8_lossy(&full).into_owned());
            }
        }
    }

    fn capture_webp(&mut self, full_page: bool) -> Option<Vec<u8>> {
        let id = self.next_id;
        self.next_id += 1;
        let cmd = format!(
            "{{\"id\":{},\"method\":\"Page.captureScreenshot\",\"params\":{{\"format\":\"webp\",\"quality\":82,\"captureBeyondViewport\":{}}}}}",
            id,
            if full_page { "true" } else { "false" }
        );
        if !self.send_text(&cmd) {
            return None;
        }
        let id_pat = format!("\"id\":{},", id);
        let id_pat2 = format!("\"id\":{}}}", id);
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            {
                let msg = self.recv_text()?;
                if msg.contains(&id_pat) || msg.contains(&id_pat2) {
                    let key = "\"data\":\"";
                    if let Some(pos) = msg.find(key) {
                        let rest = &msg[pos + key.len()..];
                        if let Some(end) = rest.find('"') {
                            return Some(base64_decode(&rest[..end]));
                        }
                    }
                    return None;
                }
            }
        }
        None
    }

    fn eval_js(&mut self, expr: &str) -> Option<String> {
        let id = self.next_id;
        self.next_id += 1;
        // v2.9.36 L1: full JSON escaping (control chars, U+2028/9), not just \\ " \\n.
        let escaped = json_escape(expr);
        let cmd = format!(
            "{{\"id\":{},\"method\":\"Runtime.evaluate\",\"params\":{{\"expression\":\"{}\",\"returnByValue\":true}}}}",
            id, escaped
        );
        if !self.send_text(&cmd) {
            return None;
        }
        let id_pat = format!("\"id\":{},", id);
        let id_pat2 = format!("\"id\":{}}}", id);
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            {
                let msg = self.recv_text()?;
                if msg.contains(&id_pat) || msg.contains(&id_pat2) {
                    return Some(msg);
                }
            }
        }
        None
    }
}

fn read_hex4(chars: &mut std::str::Chars) -> Option<u32> {
    let mut v = 0u32;
    for _ in 0..4 {
        v = v * 16 + chars.next()?.to_digit(16)?;
    }
    Some(v)
}

/// v2.9.35 M5: decode a JSON string body (the text right after the opening quote)
/// with every escape, including \uXXXX surrogate pairs. Returns the value and
/// whether the closing quote was reached.
fn json_unescape_until_quote(rest: &str) -> (String, bool) {
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return (out, true),
            '\\' => match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('b') => out.push('\u{8}'),
                Some('f') => out.push('\u{c}'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('u') => match read_hex4(&mut chars) {
                    Some(hi) if (0xD800..0xDC00).contains(&hi) => {
                        let mut look = chars.clone();
                        let lo = if look.next() == Some('\\') && look.next() == Some('u') { read_hex4(&mut look) } else { None };
                        match lo {
                            Some(lo) if (0xDC00..0xE000).contains(&lo) => {
                                chars = look;
                                let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                                out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            }
                            _ => out.push('\u{FFFD}'),
                        }
                    }
                    Some(cp) => out.push(char::from_u32(cp).unwrap_or('\u{FFFD}')),
                    None => out.push('\u{FFFD}'),
                },
                Some(o) => out.push(o),
                None => break,
            },
            _ => out.push(c),
        }
    }
    (out, false)
}

fn json_extract_value_str(cdp_resp: &str) -> Option<String> {
    let key = "\"value\":\"";
    let pos = cdp_resp.find(key)? + key.len();
    match json_unescape_until_quote(&cdp_resp[pos..]) {
        (v, true) => Some(v),
        _ => None,
    }
}

fn slugify(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_alphanumeric() {
            for lc in c.to_lowercase() {
                out.push(lc);
            }
        } else if (c.is_whitespace() || c == '-' || c == '_')
            && !out.ends_with('-') {
                out.push('-');
            }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "search".to_string()
    } else {
        trimmed.chars().take(36).collect()
    }
}

/// v2.9.35 H2: PID of the running `screencapture -v` (0 = none), so app quit /
/// session cleanup can stop it; ScProc also stops it on every early return or panic.
static SC_PID: AtomicU32 = AtomicU32::new(0);

struct ScProc(Option<Child>);

impl Drop for ScProc {
    fn drop(&mut self) {
        stop_screencapture(self);
    }
}

fn stop_screencapture(sc: &mut ScProc) {
    if let Some(mut child) = sc.0.take() {
        let pid = child.id().to_string();
        let _ = Command::new("/bin/kill").args(["-INT", &pid]).status();
        // give screencapture up to 5 s to finalise the file, then force it
        let mut done = false;
        for _ in 0..50 {
            if let Ok(Some(_)) = child.try_wait() {
                done = true;
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if !done {
            let _ = child.kill();
            let _ = child.wait();
        }
        SC_PID.store(0, Ordering::Release);
    }
}

/// v2.9.35 M15: run a helper (ffmpeg/ffprobe) with a time limit; kill it on timeout.
fn run_with_timeout(cmd: &mut Command, secs: u64) -> Option<std::process::Output> {
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) if std::time::Instant::now() < deadline => thread::sleep(Duration::from_millis(200)),
            _ => {
                log_rec(&format!("  helper timed out after {} s, killed", secs));
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// v2.9.35 M1: refuse a recording that is missing, empty or too short (typically
/// the Screen Recording permission was lost after re-signing the app).
fn find_tool(name: &str) -> Option<&'static str> {
    let c: &[&'static str] = match name {
        "ffprobe" => &["/opt/homebrew/bin/ffprobe", "/usr/local/bin/ffprobe"],
        "ffmpeg" => &["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg"],
        _ => &[],
    };
    c.iter().find(|p| std::path::Path::new(p).exists()).copied()
}

/// v2.9.36 M11: is the frame at `at` seconds one flat colour (black screen,
/// blank window)? None = could not tell (no ffmpeg, decode error).
fn frame_is_uniform(path: &std::path::Path, at: f64) -> Option<bool> {
    let ff = find_tool("ffmpeg")?;
    let o = run_with_timeout(
        Command::new(ff)
            .args(["-v", "error", "-ss", &format!("{:.2}", at.max(0.0)), "-i"])
            .arg(path)
            .args(["-frames:v", "1", "-vf", "signalstats,metadata=print:file=-", "-f", "null", "-"]),
        30,
    )?;
    let txt = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    let get = |k: &str| -> Option<f64> {
        let i = txt.find(&format!("lavfi.signalstats.{}=", k))?;
        let rest = &txt[i + k.len() + 19..];
        rest.split(|c: char| c.is_whitespace()).next()?.parse().ok()
    };
    let (ymin, ymax) = (get("YMIN")?, get("YMAX")?);
    Some(ymax - ymin <= 6.0)
}

/// v2.9.36 M1/M11: Ok(warn) — warn is set when the content could not be fully
/// checked. Err((msg, keep)) — keep=true means the file is kept (renamed) for you
/// to look at instead of being removed.
fn check_recording(path: &std::path::Path) -> Result<Option<String>, (String, bool)> {
    let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size < 20 * 1024 {
        return Err((format!(
            "VIDEO_BAD:錄影檔沒有產生或只有 {} KB（多半是「螢幕錄製」權限失效，重新簽章後請到 系統設定 > 隱私權與安全性 > 螢幕錄製 重新勾選），這筆記成失敗",
            size / 1024
        ), false));
    }
    let Some(fp) = find_tool("ffprobe") else {
        return Ok(Some("影片完整性未檢查（沒有安裝 ffprobe）".to_string()));
    };
    let out = run_with_timeout(
        Command::new(fp).args(["-v", "error", "-show_entries", "format=duration", "-of", "default=nw=1:nk=1"]).arg(path),
        30,
    );
    let Some(o) = out else {
        return Ok(Some("影片完整性未檢查（ffprobe 逾時）".to_string()));
    };
    let dur: f64 = String::from_utf8_lossy(&o.stdout).trim().parse().unwrap_or(-1.0);
    if !o.status.success() || dur < 0.0 {
        return Err(("VIDEO_BAD:錄影檔讀不出長度（檔案可能沒錄完整），這筆記成失敗；原始檔已改名保留為 -bad.mp4".to_string(), true));
    }
    if dur < 1.0 {
        return Err((format!("VIDEO_BAD:錄影檔只有 {:.1} 秒，判斷錄影失敗，這筆記成失敗", dur), false));
    }
    // M11: a recording that is one flat colour at both 1 s and the middle is a
    // black / blank capture (e.g. macOS asked again for screen-recording permission).
    let a = frame_is_uniform(path, 1.0);
    let b = frame_is_uniform(path, dur / 2.0);
    match (a, b) {
        (Some(true), Some(true)) => Err((
            "VIDEO_BAD:錄影畫面整段是單一顏色（多半是黑畫面：macOS 可能又在詢問「螢幕錄製」權限），這筆記成失敗；原始檔已改名保留為 -bad.mp4".to_string(),
            true,
        )),
        (None, _) | (_, None) => Ok(Some("畫面內容未檢查（沒有 ffmpeg 或解碼失敗）".to_string())),
        _ => Ok(None),
    }
}

/// Stop a screencapture started by this app from outside the recording thread
/// (app quit / window close). SIGINT lets it finalise the file it was writing.
fn kill_orphan_screencapture() {
    let pid = SC_PID.swap(0, Ordering::AcqRel);
    if pid != 0 {
        let _ = Command::new("/bin/kill").args(["-INT", &pid.to_string()]).status();
    }
}

fn base64_decode(s: &str) -> Vec<u8> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        if let Some(v) = val(b) {
            buf = (buf << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(((buf >> bits) & 0xff) as u8);
            }
        }
    }
    out
}

/// Integer member `"key":123` from a flat JSON string; 0 if absent.
fn json_num(val: &str, key: &str) -> i64 {
    let pat = format!("\"{}\":", key);
    val.find(&pat)
        .and_then(|i| {
            let sub = &val[i + pat.len()..];
            let end = sub
                .find(|c: char| !c.is_ascii_digit() && c != '-')
                .unwrap_or(sub.len());
            sub[..end].parse().ok()
        })
        .unwrap_or(0)
}

// v2.9.36 H1: escape every control character, so a Tab or other control byte in
// a keyword, title or URL can never produce a line JSON.parse rejects.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            _ => out.push(c),
        }
    }
    out
}

// v2.9.36 L1: text placed inside a single-quoted JS string literal.
fn js_sq(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            '<' => out.push_str("\\x3c"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            _ => out.push(c),
        }
    }
    out
}

// v2.9.36 H1: a pasted keyword line may carry Tabs (copied from a spreadsheet) or
// other control characters. "keyword<Tab>US" becomes "keyword | US"; any other
// control character becomes a space; runs of spaces collapse.
fn clean_query_line(line: &str) -> String {
    let mut s = line.to_string();
    if s.contains('\t') && !s.contains('|') {
        let cols: Vec<&str> = s.split('\t').map(str::trim).filter(|c| !c.is_empty()).collect();
        if cols.len() >= 2 && normalize_gl(cols[cols.len() - 1]).is_some() {
            s = format!("{} | {}", cols[..cols.len() - 1].join(" "), cols[cols.len() - 1]);
        } else {
            s = cols.join(" ");
        }
    }
    let mapped: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    mapped.split(' ').filter(|p| !p.is_empty()).collect::<Vec<_>>().join(" ")
}

fn base64_encode(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn build_uule(city_code: &str) -> Option<String> {
    let trimmed = city_code.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return None;
    }
    let lower = trimmed.to_lowercase();
    let canonical = match lower.as_str() {
        "sydney" => "Sydney,New South Wales,Australia",
        "melbourne" => "Melbourne,Victoria,Australia",
        "brisbane" => "Brisbane,Queensland,Australia",
        "perth" => "Perth,Western Australia,Australia",
        "adelaide" => "Adelaide,South Australia,Australia",
        "goldcoast" | "gold coast" => "Gold Coast,Queensland,Australia",
        "canberra" => "Canberra,Australian Capital Territory,Australia",
        "la" | "los angeles" => "Los Angeles,California,United States",
        "ny" | "new york" => "New York,New York,United States",
        "sf" | "san francisco" => "San Francisco,California,United States",
        "chicago" => "Chicago,Illinois,United States",
        "houston" => "Houston,Texas,United States",
        "seattle" => "Seattle,Washington,United States",
        "miami" => "Miami,Florida,United States",
        "london" => "London,England,United Kingdom",
        "manchester" => "Manchester,England,United Kingdom",
        "birmingham" => "Birmingham,England,United Kingdom",
        "edinburgh" => "Edinburgh,Scotland,United Kingdom",
        "berlin" => "Berlin,Germany",
        "munich" => "Munich,Bavaria,Germany",
        "hamburg" => "Hamburg,Germany",
        "frankfurt" => "Frankfurt,Hesse,Germany",
        "cologne" => "Cologne,North Rhine-Westphalia,Germany",
        "taipei" => "Taipei,Taiwan",
        "newtaipei" | "new taipei" => "New Taipei,Taiwan",
        "taichung" => "Taichung,Taiwan",
        "tainan" => "Tainan,Taiwan",
        "kaohsiung" => "Kaohsiung,Taiwan",
        "hsinchu" => "Hsinchu,Taiwan",
        "toronto" => "Toronto,Ontario,Canada",
        "vancouver" => "Vancouver,British Columbia,Canada",
        "montreal" => "Montreal,Quebec,Canada",
        "calgary" => "Calgary,Alberta,Canada",
        "singapore" => "Singapore",
        "auckland" => "Auckland,New Zealand",
        "wellington" => "Wellington,New Zealand",
        "christchurch" => "Christchurch,New Zealand",
        "tokyo" => "Tokyo,Japan",
        "osaka" => "Osaka,Japan",
        "yokohama" => "Yokohama,Kanagawa,Japan",
        "nagoya" => "Nagoya,Aichi,Japan",
        "fukuoka" => "Fukuoka,Japan",
        "kl" | "kuala lumpur" => "Kuala Lumpur,Federal Territory of Kuala Lumpur,Malaysia",
        "penang" => "George Town,Penang,Malaysia",
        "johor" | "johor bahru" => "Johor Bahru,Johor,Malaysia",
        "mumbai" => "Mumbai,Maharashtra,India",
        "delhi" | "new delhi" => "New Delhi,Delhi,India",
        "bangalore" | "bengaluru" => "Bengaluru,Karnataka,India",
        _ => trimmed,
    };
    const LEN_MAP: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut end = canonical.len().min(LEN_MAP.len() - 1);
    while end > 0 && !canonical.is_char_boundary(end) {
        end -= 1;
    }
    let b = &canonical.as_bytes()[..end];
    if b.is_empty() {
        return None;
    }
    let ch = LEN_MAP[b.len()] as char;
    Some(format!("w+CAIQICI{}{}", ch, base64_encode(b)))
}

#[repr(C)]
struct Tm {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
    tm_gmtoff: i64,
    tm_zone: *const c_char,
}

extern "C" {
    fn localtime_r(t: *const i64, out: *mut Tm) -> *mut Tm;
}

/// v2.9.36 L12: local time via libc instead of starting /bin/date every call.
fn now_parts() -> (String, String, String, String) {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let mut tm = Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 0,
        tm_mon: 0,
        tm_year: 0,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: std::ptr::null(),
    };
    // SAFETY: both pointers are valid for the call; localtime_r only writes into `tm`.
    if !unsafe { localtime_r(&secs, &mut tm) }.is_null() {
        let (y, mo, d) = (tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday);
        let (h, mi, se) = (tm.tm_hour, tm.tm_min, tm.tm_sec);
        return (
            format!("{:04}{:02}{:02}-{:02}{:02}{:02}", y, mo, d, h, mi, se),
            format!("{:04}-{:02}-{:02}", y, mo, d),
            format!("{:02}:{:02}:{:02}", h, mi, se),
            format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, mo, d, h, mi, se),
        );
    }
    if let Ok(out) = Command::new("/bin/date")
        .arg("+%Y%m%d-%H%M%S|%Y-%m-%d|%H:%M:%S|%Y-%m-%d %H:%M:%S")
        .output()
    {
        if let Ok(s) = String::from_utf8(out.stdout) {
            let parts: Vec<&str> = s.trim().split('|').collect();
            if parts.len() == 4 {
                return (
                    parts[0].to_string(),
                    parts[1].to_string(),
                    parts[2].to_string(),
                    parts[3].to_string(),
                );
            }
        }
    }
    ("00000000-000000".into(), "2026-01-01".into(), "00:00:00".into(), "2026-01-01 00:00:00".into())
}

fn is_already_recorded(out_dir: &Path, q: &str, gl: &str, domain: &str, skip_mode: &str, today: &str) -> bool {
    if skip_mode == "none" {
        return false;
    }
    let idx_path = out_dir.join("index.json");
    let Ok(txt) = fs::read_to_string(&idx_path) else {
        return false;
    };
    let q_pat = format!("\"q\":\"{}\"", json_escape(q));
    let gl_pat = format!("\"gl\":\"{}\"", gl);
    let dom_pat = format!("\"domain\":\"{}\"", json_escape(domain));
    let date_pat = format!("\"date\":\"{}\"", today);
    for line in txt.lines() {
        if line.contains(&q_pat) && line.contains(&gl_pat) {
            if line.contains("\"status\":\"pending\"") || line.contains("\"status\":\"error\"") {
                continue;
            }
            if line.contains("\"domain\":\"") && !line.contains(&dom_pat) {
                continue;
            }
            if skip_mode == "today" && !line.contains(&date_pat) {
                continue;
            }
            if let Some(fp) = line.find("\"f\":\"") {
                let rest = &line[fp + 5..];
                if let Some(fe) = rest.find('"') {
                    let f_val = &rest[..fe];
                    if !f_val.is_empty() && out_dir.join(format!("{}.mp4", f_val)).exists() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// v2.9.35 H4: index.json must be one JSON object per line between `[` and `]`.
/// Anything else (pretty-printed JSON, a hand edit, a truncated file) is refused
/// so a write can never silently drop the rows it can't see.
// v2.9.36 S2: a small strict JSON checker (no external crates). Every row and
// every whole index.json is checked before it is written, so a broken line can
// never reach disk.
fn json_valid(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0usize;
    fn ws(b: &[u8], i: &mut usize) {
        while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\n' | b'\r') {
            *i += 1;
        }
    }
    fn string(b: &[u8], i: &mut usize) -> bool {
        if *i >= b.len() || b[*i] != b'"' {
            return false;
        }
        *i += 1;
        while *i < b.len() {
            let c = b[*i];
            if c == b'"' {
                *i += 1;
                return true;
            }
            if c < 0x20 {
                return false;
            }
            if c == b'\\' {
                *i += 1;
                if *i >= b.len() {
                    return false;
                }
                match b[*i] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => *i += 1,
                    b'u' => {
                        if *i + 4 >= b.len() || !b[*i + 1..*i + 5].iter().all(|x| x.is_ascii_hexdigit()) {
                            return false;
                        }
                        *i += 5;
                    }
                    _ => return false,
                }
                continue;
            }
            *i += 1;
        }
        false
    }
    fn value(b: &[u8], i: &mut usize, depth: u32) -> bool {
        if depth > 64 {
            return false;
        }
        ws(b, i);
        if *i >= b.len() {
            return false;
        }
        match b[*i] {
            b'"' => string(b, i),
            b'{' => {
                *i += 1;
                ws(b, i);
                if *i < b.len() && b[*i] == b'}' {
                    *i += 1;
                    return true;
                }
                loop {
                    ws(b, i);
                    if !string(b, i) {
                        return false;
                    }
                    ws(b, i);
                    if *i >= b.len() || b[*i] != b':' {
                        return false;
                    }
                    *i += 1;
                    if !value(b, i, depth + 1) {
                        return false;
                    }
                    ws(b, i);
                    if *i >= b.len() {
                        return false;
                    }
                    if b[*i] == b',' {
                        *i += 1;
                        continue;
                    }
                    if b[*i] == b'}' {
                        *i += 1;
                        return true;
                    }
                    return false;
                }
            }
            b'[' => {
                *i += 1;
                ws(b, i);
                if *i < b.len() && b[*i] == b']' {
                    *i += 1;
                    return true;
                }
                loop {
                    if !value(b, i, depth + 1) {
                        return false;
                    }
                    ws(b, i);
                    if *i >= b.len() {
                        return false;
                    }
                    if b[*i] == b',' {
                        *i += 1;
                        continue;
                    }
                    if b[*i] == b']' {
                        *i += 1;
                        return true;
                    }
                    return false;
                }
            }
            b't' => {
                let ok = b[*i..].starts_with(b"true");
                *i += 4;
                ok
            }
            b'f' => {
                let ok = b[*i..].starts_with(b"false");
                *i += 5;
                ok
            }
            b'n' => {
                let ok = b[*i..].starts_with(b"null");
                *i += 4;
                ok
            }
            b'-' | b'0'..=b'9' => {
                let st = *i;
                if b[*i] == b'-' {
                    *i += 1;
                }
                let ds = *i;
                while *i < b.len() && b[*i].is_ascii_digit() {
                    *i += 1;
                }
                if *i == ds || (b[ds] == b'0' && *i - ds > 1) {
                    return false;
                }
                if *i < b.len() && b[*i] == b'.' {
                    *i += 1;
                    let f = *i;
                    while *i < b.len() && b[*i].is_ascii_digit() {
                        *i += 1;
                    }
                    if *i == f {
                        return false;
                    }
                }
                if *i < b.len() && (b[*i] == b'e' || b[*i] == b'E') {
                    *i += 1;
                    if *i < b.len() && (b[*i] == b'+' || b[*i] == b'-') {
                        *i += 1;
                    }
                    let e = *i;
                    while *i < b.len() && b[*i].is_ascii_digit() {
                        *i += 1;
                    }
                    if *i == e {
                        return false;
                    }
                }
                *i > st
            }
            _ => false,
        }
    }
    if !value(b, &mut i, 0) {
        return false;
    }
    ws(b, &mut i);
    i == b.len()
}

// v2.9.36 H1: rows written by v2.9.35 and earlier may hold a raw Tab or other
// control byte inside a string. Escape those (only inside strings) so old rows
// become valid JSON again instead of blocking every later write.
fn repair_json_line(t: &str) -> String {
    let mut out = String::with_capacity(t.len() + 8);
    let mut in_str = false;
    let mut esc = false;
    for c in t.chars() {
        if in_str {
            if esc {
                esc = false;
                out.push(c);
                continue;
            }
            match c {
                '\\' => {
                    esc = true;
                    out.push(c);
                }
                '"' => {
                    in_str = false;
                    out.push(c);
                }
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                '\n' => out.push_str("\\n"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                _ => out.push(c),
            }
        } else {
            if c == '"' {
                in_str = true;
            }
            out.push(c);
        }
    }
    out
}

static ROW_SEQ: AtomicU32 = AtomicU32::new(0);
// v2.9.36 H3/S1: every row written by the recorder gets a stable id, so the
// wizard edits/deletes the row it showed you, not whatever sits at that position.
fn new_row_id() -> String {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let n = ROW_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("r{}-{:x}-{}", ms, std::process::id(), n)
}

fn with_row_id(entry: &str) -> String {
    if entry.contains("\"id\":\"") || !entry.starts_with('{') {
        return entry.to_string();
    }
    let rest = entry[1..].trim_start();
    if rest.starts_with('}') {
        format!("{{\"id\":\"{}\"}}", new_row_id())
    } else {
        format!("{{\"id\":\"{}\",{}", new_row_id(), rest)
    }
}

fn index_line_format_ok(content: &str) -> bool {
    let mut saw_open = false;
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if !saw_open {
            if t == "[]" || t == "[" {
                saw_open = true;
                continue;
            }
            return false;
        }
        if t == "]" || t == "[]" {
            continue;
        }
        let r = t.trim_end_matches(',');
        if !(r.starts_with('{') && r.ends_with('}')) {
            return false;
        }
    }
    true
}

/// v2.9.35 H6: a country code is exactly two ASCII letters (uk → gb).
fn normalize_gl(raw: &str) -> Option<String> {
    let g = raw.trim().to_ascii_lowercase();
    let g = if g == "uk" { "gb".to_string() } else { g };
    if g.len() == 2 && g.bytes().all(|b| b.is_ascii_lowercase()) {
        Some(g)
    } else {
        None
    }
}

fn upsert_task_json(out_dir: &PathBuf, q: &str, gl: &str, domain: &str, entry_json: &str) -> Result<(), String> {
    let _lk = INDEX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let idx_path = out_dir.join("index.json");
    // v2.9.35 H4: only a missing file counts as empty; any other read error
    // (permissions, iCloud placeholder, bad UTF-8) stops instead of overwriting.
    let existing = match fs::read_to_string(&idx_path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "[]".to_string(),
        Err(e) => {
            let m = format!("INDEX_WRITE:讀不到 index.json（{}），為避免覆蓋舊紀錄已停止寫入", e);
            log_rec(&m);
            return Err(m);
        }
    };
    if !index_line_format_ok(&existing) {
        let m = "INDEX_WRITE:index.json 不是「一行一筆」格式（可能被手動編輯或寫壞），為避免丟失紀錄已停止寫入；可到 _backup 找最近的備份".to_string();
        log_rec(&m);
        return Err(m);
    }
    let q_pat = format!("\"q\":\"{}\"", json_escape(q));
    let gl_pat = format!("\"gl\":\"{}\"", gl);
    let dom_pat = format!("\"domain\":\"{}\"", json_escape(domain));
    let mut entries: Vec<String> = Vec::new();
    let mut inherit_hidden = false;
    let mut total_rows = 0usize;
    let mut dropped = 0usize;
    for line in existing.lines() {
        let t0 = line.trim().trim_end_matches(',');
        if t0.starts_with('{') && t0.ends_with('}') {
            total_rows += 1;
            let repaired;
            let t: &str = if json_valid(t0) {
                t0
            } else {
                repaired = repair_json_line(t0);
                if !json_valid(&repaired) {
                    let m = format!("INDEX_WRITE:index.json 第 {} 筆不是有效 JSON、也無法自動修復，為避免丟失紀錄已停止寫入；可到 _backup 找最近的備份", total_rows);
                    log_rec(&m);
                    return Err(m);
                }
                log_rec(&format!("🩹 index.json 第 {} 筆含未跳脫的控制字元，已自動修復", total_rows));
                &repaired
            };
            let is_same = t.contains(&q_pat) && t.contains(&gl_pat) && (!t.contains("\"domain\":\"") || t.contains(&dom_pat));
            if is_same && t.contains("\"client_hidden\":true") {
                inherit_hidden = true;
            }
            // v2.9.35 M6: only the placeholder "pending" row is replaced; earlier
            // error rows stay as history (the wizard uses the latest row per key).
            if is_same && t.contains("\"status\":\"pending\"") {
                dropped += 1;
                continue;
            }
            entries.push(t.to_string());
        }
    }
    if entries.len() + dropped != total_rows {
        let m = "INDEX_WRITE:index.json 列數核對不符，已停止寫入".to_string();
        log_rec(&m);
        return Err(m);
    }
    let final_entry = if inherit_hidden && !entry_json.contains("\"client_hidden\":") && entry_json.ends_with('}') {
        format!("{},\"client_hidden\":true}}", &entry_json[..entry_json.len() - 1])
    } else {
        entry_json.to_string()
    };
    let final_entry = with_row_id(&final_entry);
    if !json_valid(&final_entry) {
        let m = "INDEX_WRITE:這筆新紀錄組出來不是有效 JSON（程式錯誤），已停止寫入以保護 index.json".to_string();
        log_rec(&format!("{}：{}", m, final_entry));
        return Err(m);
    }
    entries.push(final_entry);
    let new_content = format!("[\n  {}\n]\n", entries.join(",\n  "));
    if write_index_atomic(out_dir, &new_content) {
        Ok(())
    } else {
        Err("INDEX_WRITE:index.json 寫入失敗（磁碟滿或沒有權限？），已停止批次".to_string())
    }
}

#[derive(Default)]
struct GeoInfo {
    has_aio: bool,
    aio_cited: bool,
    aio_cite_rank: u32,
    featured_snippet: bool,
    paa_cited: bool,
    geo_url: String,
}

fn extract_json_field_str(val: &str, key: &str) -> String {
    let pat = format!("\"{}\":\"", key);
    let Some(pos) = val.find(&pat) else {
        return String::new();
    };
    // single-line display value: newline → space, \r and \t dropped
    json_unescape_until_quote(&val[pos + pat.len()..])
        .0
        .replace('\n', " ")
        .replace(['\r', '\t'], "")
}

fn parse_geo_json(val: &str) -> GeoInfo {
    let has_b = |k: &str| val.contains(&format!("\"{}\":true", k));
    let get_u = |k: &str| -> u32 {
        let pat = format!("\"{}\":", k);
        val.find(&pat)
            .and_then(|i| {
                let sub = &val[i + pat.len()..];
                let end = sub.find(|c: char| !c.is_ascii_digit()).unwrap_or(sub.len());
                sub[..end].parse().ok()
            })
            .unwrap_or(0)
    };
    GeoInfo {
        has_aio: has_b("has_aio"),
        aio_cited: has_b("aio_cited"),
        aio_cite_rank: get_u("aio_cite_rank"),
        featured_snippet: has_b("featured_snippet"),
        paa_cited: has_b("paa_cited"),
        geo_url: extract_json_field_str(val, "geo_url"),
    }
}

#[allow(clippy::too_many_arguments)]
fn record_one_keyword(
    q: &str,
    company: &str,
    domain: &str,
    gl: &str,
    hl: &str,
    city: &str,
    uule: Option<&str>,
    proxy: &str,
    max_pages: u32,
    only_found: bool,
    out_dir: &PathBuf,
    idx_label: &str,
    opts: &RecOpts,
) -> Result<(), String> {
    // v2.9.36 L12: the record's date/time is when this keyword started, so a search
    // that runs past midnight is not filed under the next day.
    let started = now_parts();
    let mut home_url = format!("https://www.google.com/?gl={}&hl={}&pws=0", gl, hl);
    if let Some(u) = uule {
        home_url.push_str("&uule=");
        home_url.push_str(&percent_encode(u));
    }

    let mut cdp = ensure_live_chrome_cdp(&home_url, proxy, idx_label, gl)?;
    let session_seq = SESSION_SEQ.load(Ordering::Acquire);
    // v2.9.36 M10: the Google home page is a Google load too.
    bump_google_loads();

    // Wait for Google homepage (or consent.google.com) to finish loading before interacting.
    // v2.9.36 H2: the page must be a new document (no __ez2Old marker), on the home
    // path with no q= in the address; an old results page never counts as ready.
    let mut home_ready = false;
    for _ in 0..48 {
        if let Some(r) = cdp.eval_js(HOME_READY_JS) {
            if json_extract_value_str(&r).as_deref() == Some("READY") {
                home_ready = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    if !home_ready {
        return Err("HOME_NOT_READY:Google 首頁 12 秒內沒有載入完成（可能還停在上一筆的結果頁），為避免錄到舊頁，這筆記為錯誤".to_string());
    }

    // Dismiss Google Cookie consent popup/interstitial if shown (common in DE/GB)
    let consent_js = "(()=>{const b=document.querySelector('#L2AGLb,#W0wltc,form[action*=\"consent\"] button[type=\"submit\"],form[action*=\"consent\"] input[type=\"submit\"]');if(b){b.click();return 'CLICKED';}const btns=[...document.querySelectorAll('button,input[type=\"submit\"]')];for(const x of btns){const t=((x.innerText||x.value)||'').trim();if(/^(Accept all|Reject all|I agree|Agree to all|Alle akzeptieren|Alle ablehnen|すべて同意|同意する|すべて拒否|全部接受|全部拒絕)$/i.test(t)){x.click();return 'CLICKED';}}return 'NONE';})()";
    if let Some(r) = cdp.eval_js(consent_js) {
        if json_extract_value_str(&r).as_deref() == Some("CLICKED") {
            for _ in 0..16 {
                if let Some(rr) = cdp.eval_js("(!location.hostname.includes('consent.google') && document.readyState==='complete' && !!document.querySelector('textarea[name=q],input[name=q]'))?'BACK':'WAIT'") {
                    if json_extract_value_str(&rr).as_deref() == Some("BACK") {
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
    }

    let tmp_mp4 = out_dir.join(format!("{}-{}-tmp.mp4", slugify(q), gl));
    let (mut rx, mut ry, mut rw, mut rh) = (60i32, 60i32, 1280i32, 820i32);
    // v2.9.35 F2: bounds come only from the recorder's own Chrome window (matched by
    // PID). If it can't be found, stop rather than record a guessed screen area that
    // may contain other windows.
    let got = unsafe { ez2_get_chrome_bounds(&mut rx, &mut ry, &mut rw, &mut rh) };
    if got == 0 {
        return Err("CHROME_WINDOW:找不到錄影專用的 Chrome 視窗（可能被最小化或在其他桌面），為避免錄到別的視窗已停止這筆".to_string());
    }
    let region = format!("{},{},{},{}", rx, ry, rw, rh);
    thread::sleep(Duration::from_millis(jitter_ms(700, 1700)));
    send_status(&format!("{} 開始動態視窗錄影（{}）…", idx_label, region));
    // v2.9.35 H2: -V caps the recording length so a crashed/killed app can never
    // leave screencapture recording forever.
    let max_secs = (90 + max_pages * 75).min(900).to_string();
    let sc_child = Command::new("/usr/sbin/screencapture")
        .args([
            "-v",
            "-V",
            &max_secs,
            "-R",
            &region,
            tmp_mp4.to_str().unwrap_or("/tmp/ez2-rec.mp4"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("無法啟動 screencapture ({})", e))?;
    SC_PID.store(sc_child.id(), Ordering::Release);
    let mut sc = ScProc(Some(sc_child));

    thread::sleep(Duration::from_millis(450));
    let focus_js = "(()=>{const el=document.querySelector('textarea[name=q],input[name=q]');if(!el)return 'NO_INPUT';el.focus();el.click();el.value='';return 'FOCUSED';})()";
    let mut has_input = false;
    for _ in 0..8 {
        if let Some(r) = cdp.eval_js(focus_js) {
            if json_extract_value_str(&r).as_deref() == Some("FOCUSED") {
                has_input = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
    unsafe { ez2_show_incognito_red_box(5) };
    // Hold 2.0 seconds with blinking cursor inside search box so viewer clearly sees clean incognito Google homepage
    for _ in 0..8 {
        if REC_CANCEL.load(Ordering::Relaxed) {
            stop_screencapture(&mut sc);
            let _ = fs::remove_file(&tmp_mp4);
            return Err("使用者手動停止".to_string());
        }
        thread::sleep(Duration::from_millis(250));
    }

    send_status(&format!("{} 以程式逐字填入「{}」（JS 設值＋模擬事件，非實體鍵盤）並送出搜尋…", idx_label, q));
    if has_input {
        let chars: Vec<char> = q.chars().collect();
        let (min_d, max_d) = if chars.len() > 22 { (28, 52) } else { (45, 82) };
        let mut built = String::new();
        for ch in chars {
            if REC_CANCEL.load(Ordering::Relaxed) {
                stop_screencapture(&mut sc);
                let _ = fs::remove_file(&tmp_mp4);
                return Err("使用者手動停止".to_string());
            }
            built.push(ch);
            let b_js = js_sq(&built);
            let c_js = js_sq(&ch.to_string());
            let step_js = format!(
                "(()=>{{const el=document.querySelector('textarea[name=q],input[name=q]');if(!el)return 'NO';el.focus();el.dispatchEvent(new KeyboardEvent('keydown',{{key:'{}',bubbles:true}}));el.value='{}';el.dispatchEvent(new InputEvent('input',{{data:'{}',inputType:'insertText',bubbles:true}}));el.dispatchEvent(new KeyboardEvent('keyup',{{key:'{}',bubbles:true}}));return 'OK';}})()",
                c_js, b_js, c_js, c_js
            );
            let _ = cdp.eval_js(&step_js);
            thread::sleep(Duration::from_millis(jitter_ms(min_d, max_d)));
        }
    } else {
        send_status(&format!("{} ⚠️ 未偵測到搜尋框，改直接導向搜尋頁…", idx_label));
    }
    thread::sleep(Duration::from_millis(550));
    let uule_pair = if let Some(u) = uule {
        format!(",['uule','{}']", u.replace('\'', ""))
    } else {
        String::new()
    };
    let uule_q = if let Some(u) = uule {
        format!("&uule={}", percent_encode(u))
    } else {
        String::new()
    };
    let submit_js = format!(
        "(()=>{{window.__ez2Sub=1;const el=document.querySelector('textarea[name=q],input[name=q]');if(el){{el.dispatchEvent(new KeyboardEvent('keydown',{{key:'Enter',code:'Enter',keyCode:13,which:13,bubbles:true}}));const f=el.closest('form');if(f){{for(const[k,v]of[['gl','{}'],['hl','{}'],['pws','0']{}]){{let i=f.querySelector('input[name=\"'+k+'\"]');if(!i){{i=document.createElement('input');i.type='hidden';i.name=k;f.appendChild(i);}}i.value=v;}}if(f.requestSubmit)f.requestSubmit();else f.submit();return 'SUBMITTED';}}}}window.location.href='https://www.google.com/search?q={}&gl={}&hl={}&pws=0{}';return 'NAV';}})()",
        gl,
        hl,
        uule_pair,
        percent_encode(q),
        gl,
        hl,
        uule_q
    );
    let sr = cdp.eval_js(&submit_js);
    if sr.is_none() {
        send_status(&format!("{} ⚠️ CDP 送出無回應", idx_label));
    }
    for _ in 0..28 {
        // v2.9.36 H2: results count only on the new document (no __ez2Sub marker).
        if let Some(r) = cdp.eval_js("window.__ez2Sub?'WAIT':(location.hostname.includes('consent.google')?'CONSENT':(((document.readyState==='complete' && /[?&]q=/.test(location.search) && document.querySelectorAll('#rso h3,#search h3,#captcha-form').length>0) || location.pathname.startsWith('/sorry'))?'SERP_OK':'WAIT'))") {
            let v = json_extract_value_str(&r);
            if v.as_deref() == Some("CONSENT") {
                let _ = cdp.eval_js(consent_js);
            } else if v.as_deref() == Some("SERP_OK") {
                break;
            }
        }
        thread::sleep(Duration::from_millis(250));
    }

    // v2.9.34 P1-8: normalized host (no scheme/www/path); matching is done by HOST_JS.
    let dom_escaped = normalize_domain(domain);
    let mut abs_offset: u32 = 0;
    let mut found_abs: u32 = 0;
    let mut found_page: Option<u32> = None;
    let mut found_rank: Option<u32> = None;
    let mut found_url = String::new();
    let mut found_title = String::new();
    let mut page1_tops = String::new();
    let mut geo = GeoInfo::default();
    let mut cover_webp_bytes: Option<Vec<u8>> = None;
    let mut full_webp_bytes: Option<Vec<u8>> = None;
    // v2.9.36 L2: how many result pages were really scanned (Google may have fewer).
    let mut pages_scanned: u32 = 0;
    // v2.9.36 L4/S5: GEO detection state and what Google actually searched.
    let mut geo_unknown = false;
    let mut final_url = String::new();
    let mut autocorrect_to = String::new();

    for page in 1..=max_pages {
        if REC_CANCEL.load(Ordering::Relaxed) {
            stop_screencapture(&mut sc);
            let _ = fs::remove_file(&tmp_mp4);
            return Err("使用者手動停止".to_string());
        }
        bump_google_loads();
        send_status(&format!("{} 掃描第 {} 頁…", idx_label, page));
        let _ = cdp.eval_js("window.scrollBy(0, Math.floor(80 + Math.random()*160));");
        thread::sleep(Duration::from_millis(jitter_ms(450, 1100)));

        if let Some(cap_kind) = detect_captcha_kind(&mut cdp) {
            let cap_file = format!("{}-{}-{}-captcha.webp", slugify(q), gl, now_parts().0);
            if let Some(bytes) = cdp.capture_webp(false) {
                let _ = fs::write(out_dir.join(&cap_file), bytes);
            }
            stop_screencapture(&mut sc);
            let _ = fs::remove_file(&tmp_mp4);
            // Keep clean incognito Chrome window open on screen so human user may inspect or complete it directly in visible UI
            return Err(format!("CAPTCHA:{}|{}", cap_kind, cap_file));
        }
        pages_scanned = page;

        if page == 1 {
            // v2.9.36 S5: keep the final search address, and whether Google replaced
            // the keyword ("Showing results for …"), so a corrected search is never
            // taken as the rank of the original keyword without a mark.
            if let Some(r) = cdp.eval_js("JSON.stringify({u:location.href,c:(document.querySelector('#fprs #fprsl, #fprs a.gL9Hy, #taw a.gL9Hy')?.innerText||'').trim()})") {
                if let Some(val) = json_extract_value_str(&r) {
                    final_url = extract_json_field_str(&val, "u");
                    autocorrect_to = extract_json_field_str(&val, "c");
                }
            }
            let geo_js = format!(
                "(()=>{{const dom='{}';{}const rso=document.querySelector('#rso');let hasAio=false,aioCited=false,aioRank=0,fsCited=false,paaCited=false,geoUrl='';const markGeo=(el,txt)=>{{if(!el||el.dataset.ez2Geo)return;el.dataset.ez2Geo='1';el.style.outline='5px solid #7c3aed';el.style.outlineOffset='5px';el.style.boxShadow='0 0 0 9px rgba(6,182,212,0.32)';el.style.borderRadius='10px';const b=document.createElement('div');b.textContent=txt;b.style.cssText='display:inline-block;margin-bottom:6px;padding:3px 10px;border-radius:6px;background:linear-gradient(90deg,#7c3aed,#0891b2);color:#fff;font:700 12.5px/1.4 system-ui,sans-serif';el.prepend(b);}};const aioRe=/AI Overview|AI 摘要|AI 總覽|AI による概要|Übersicht mit KI|Aperçu IA|Panoramica IA|Vista creada con IA|AI-overzicht/i;if(document.querySelector('.M8OgIe,div[data-mcpr],.YzCcne'))hasAio=true;const txtTop=(document.querySelector('#rcnt')?.innerText||'').slice(0,1200);if(aioRe.test(txtTop))hasAio=true;const aioBox=[...document.querySelectorAll('.M8OgIe,div[data-mcpr],.YzCcne,[data-attrid=\"wa:/description\"]')].find(el=>aioRe.test((el.innerText||'').slice(0,400)));if(aioBox){{hasAio=true;let idx=0;for(const a of aioBox.querySelectorAll('a[href]')){{if(!(a.href||'').startsWith('http')||a.closest('[data-text-ad]'))continue;idx++;if(ez2Self(a.href,'')){{aioCited=true;aioRank=idx;geoUrl=a.href;markGeo(a.closest('div[data-hveid]')||a,'🤖 GEO AI 摘要第 '+aioRank+' 引用');break;}}}}}}const fsEl=document.querySelector('.xpdopen,[data-attrid=\"wa:/description\"],block-component');if(fsEl){{const hitA=[...fsEl.querySelectorAll('a[href]')].find(a=>ez2Self(a.href||'',''));if(hitA){{fsCited=true;if(!geoUrl&&(hitA.href||'').startsWith('http'))geoUrl=hitA.href;markGeo(fsEl,'💡 GEO 精選摘要 (第0位)');}}}}const paas=[...document.querySelectorAll('.related-question-pair')];for(const p of paas){{const hitA=[...p.querySelectorAll('a[href]')].find(a=>ez2Self(a.href||'',''));if(hitA){{paaCited=true;if(!geoUrl&&(hitA.href||'').startsWith('http'))geoUrl=hitA.href;markGeo(p,'❓ GEO PAA 相關問題引用');break;}}}}return JSON.stringify({{has_aio:hasAio,aio_cited:aioCited,aio_cite_rank:aioRank,featured_snippet:fsCited,paa_cited:paaCited,geo_url:geoUrl}});}})()",
                dom_escaped,
                HOST_JS
            );
            let geo_val = cdp.eval_js(&geo_js).as_deref().and_then(json_extract_value_str);
            if geo_val.is_none() {
                geo_unknown = true;
                log_rec("  page 1 geo_js FAILED: GEO 未判讀");
            }
            {
                if let Some(val) = geo_val {
                    geo = parse_geo_json(&val);
                    log_rec(&format!("  page 1 geo_js: {}", val));
                    if geo.aio_cited || geo.featured_snippet || geo.paa_cited {
                        thread::sleep(Duration::from_millis(350));
                        cover_webp_bytes = cdp.capture_webp(false);
                        full_webp_bytes = cdp.capture_webp(true);
                    }
                }
            }
        }

        let find_js = format!(
            "(()=>{{const dom='{}';{}{}const hs=[...document.querySelectorAll('#rso h3, #search h3')];const seen=new Set(),tops=[];let rank=0,hit=null;for(const h of hs){{if(ez2Skip&&h.closest(ez2Skip))continue;const a=h.closest('a')||h.querySelector('a');if(!a)continue;const href=a.href||'';if(!href.startsWith('http'))continue;if(a.closest('[data-text-ad]'))continue;const card=a.closest('div.g, div.MjjYud, div[data-hveid]')||a;if(seen.has(card))continue;seen.add(card);rank++;const cite=(card.querySelector('cite')?.innerText||'');const isSelf=ez2Self(href,cite);if(!isSelf&&tops.length<8){{let host='';try{{host=new URL(href).hostname.replace(/^www\\./,'');}}catch(e){{}}if(host)tops.push('#'+rank+' '+host);}}if(isSelf&&!hit){{hit={{card,rank,href,title:(h.innerText||'').trim()}};}}}}if(hit){{hit.card.scrollIntoView({{block:'center',behavior:'instant'}});const r=hit.card.getBoundingClientRect();const topOff=window.outerHeight-window.innerHeight;return JSON.stringify({{found:true,rank:hit.rank,x:Math.round(window.screenX+r.left),y:Math.round(window.screenY+topOff+r.top),w:Math.round(r.width),h:Math.round(r.height),url:hit.href,title:hit.title,tops:tops.join(' · ')}});}}return JSON.stringify({{found:false,total:rank,tops:tops.join(' · ')}});}})()",
            dom_escaped,
            HOST_JS,
            opts.skip_js()
        );

        // v2.9.35 F1: a failed/timed-out evaluation (Chrome closed, DevTools dropped,
        // JS exception) must never be recorded as "not ranked". Stop this keyword with
        // an error row instead.
        let find_resp = cdp.eval_js(&find_js);
        let find_val = find_resp.as_deref().and_then(json_extract_value_str);
        if find_val.is_none() {
            log_rec(&format!("  page {} find_js FAILED: {:?}", page, find_resp.as_deref().map(|s| s.chars().take(300).collect::<String>())));
            stop_screencapture(&mut sc);
            let _ = fs::remove_file(&tmp_mp4);
            return Err(format!("CDP_LOST:第 {} 頁讀不到搜尋結果（Chrome 斷線、關閉或逾時），這筆不記成未進榜", page));
        }
        if let Some(resp) = find_resp {
            log_rec(&format!("  page {} find_js resp: {}", page, log_trim(&resp)));
            if let Some(val) = find_val {
                if page == 1 {
                    page1_tops = extract_json_field_str(&val, "tops");
                }
                if val.contains("\"found\":true") {
                    let extract_num = |k: &str| -> i32 {
                        let pat = format!("\"{}\":", k);
                        val.find(&pat)
                            .and_then(|i| {
                                let sub = &val[i + pat.len()..];
                                let end = sub
                                    .find(|c: char| !c.is_ascii_digit() && c != '-')
                                    .unwrap_or(sub.len());
                                sub[..end].parse().ok()
                            })
                            .unwrap_or(0)
                    };
                    let rank = extract_num("rank").max(1) as u32;
                    let rx = extract_num("x");
                    let ry = extract_num("y");
                    let rw = extract_num("w").max(320);
                    let rh = extract_num("h").clamp(70, 260);
                    found_page = Some(page);
                    found_rank = Some(rank);
                    found_abs = abs_offset + rank;
                    found_url = extract_json_field_str(&val, "url");
                    found_title = extract_json_field_str(&val, "title");

                    let any_geo = geo.aio_cited || geo.featured_snippet || geo.paa_cited;
                    let ai_tag = if any_geo { "＋GEO" } else { "" };
                    let lbl = format!("✅ 第 {} 頁 / 第 {} 名{}", page, rank, ai_tag);
                    send_status(&format!("{} 找到標的物：{}，畫紅框錄影中…", idx_label, lbl));
                    // Inject DOM red box + badge on matched card FIRST so cover .jpg, .mp4, and -full.jpg all show it cleanly
                    let mark_js = format!(
                        "(()=>{{const dom='{}';{}{}const hs=[...document.querySelectorAll('#rso h3,#search h3')];let target=null;for(const h of hs){{if(ez2Skip&&h.closest(ez2Skip))continue;const a=h.closest('a')||h.querySelector('a');if(!a||a.closest('[data-text-ad]'))continue;const card=a.closest('div.g,div.MjjYud,div[data-hveid]')||a;const cite=(card.querySelector('cite')?.innerText||'');if(ez2Self(a.href||'',cite)){{target=card;break;}}}}if(!target)return 'NONE';target.style.outline='6px solid #ef4444';target.style.outlineOffset='6px';target.style.borderRadius='10px';target.style.position='relative';const b=document.createElement('div');b.textContent='{}';b.style.cssText='display:inline-block;margin-bottom:6px;padding:3px 10px;border-radius:6px;background:#ef4444;color:#fff;font:700 13px/1.4 system-ui,sans-serif';target.prepend(b);return 'OK';}})()",
                        dom_escaped,
                        HOST_JS,
                        opts.skip_js(),
                        js_sq(&lbl)
                    );
                    let _ = cdp.eval_js(&mark_js);
                    thread::sleep(Duration::from_millis(350));
                    if let Ok(clbl) = CString::new(lbl.as_str()) {
                        unsafe { ez2_show_target_red_box(rx, ry, rw, rh, clbl.as_ptr(), 4) };
                    }
                    thread::sleep(Duration::from_millis(550));
                    cover_webp_bytes = cdp.capture_webp(false);
                    let page_box_js = format!(
                        "(()=>{{const nav=document.querySelector('div[role=\"navigation\"] table.AaVjTc, #botstuff div[role=\"navigation\"] table, #xjs table, div[role=\"navigation\"] table');if(!nav)return 'NO_NAV';const p=String({});const tds=[...nav.querySelectorAll('td')];let cur=nav.querySelector('td.YyVfkd')||tds.find(td=>!td.querySelector('a')&&new RegExp('(^|\\\\D)'+p+'$').test((td.innerText||'').replace(/\\\\s+/g,'')));if(!cur)return 'NO_CUR';cur.style.outline='4px solid #ef4444';cur.style.outlineOffset='3px';cur.style.borderRadius='8px';cur.style.background='rgba(239,68,68,0.14)';return 'PAGED';}})()",
                        page
                    );
                    let _ = cdp.eval_js(&page_box_js);
                    if geo.has_aio {
                        let aio_box_js = format!(
                            "(()=>{{const cited={};const c=cited?'#7c3aed':'#f59e0b';const st=cited?'5px solid ':'4px dashed ';const txt=cited?'🤖 AI 摘要引用':'🎯 AI 摘要機會區（未引用）';const cand=[...document.querySelectorAll('div[data-attrid=\"wa:/description\"],div.YzCcne,div.M8OgIe,[data-async-type=\"folwr\"]')].find(el=>/AI Overview|AI 摘要/i.test(el.innerText||'')&&el.offsetHeight>60)||[...document.querySelectorAll('h1,h2,h3,div,span')].find(el=>/^(AI Overview|AI 摘要)$/i.test((el.innerText||'').trim()))?.closest('div.MjjYud,div.M8OgIe,div[data-hveid]');if(!cand)return 'NO_AIO_EL';cand.style.outline=st+c;cand.style.outlineOffset='5px';cand.style.borderRadius='10px';const b=document.createElement('div');b.textContent=txt;b.style.cssText='display:inline-block;margin:4px 0 6px;padding:3px 10px;border-radius:6px;background:'+c+';color:#fff;font:700 12.5px/1.4 system-ui,sans-serif';cand.prepend(b);return 'AIO_BOXED';}})()",
                            if geo.aio_cited { "true" } else { "false" }
                        );
                        let _ = cdp.eval_js(&aio_box_js);
                    }
                    // Pre-scroll through page to trigger lazy-loaded thumbnails, then return to top so fixed search bar stays at top
                    let total_h: i64 = cdp
                        .eval_js("document.documentElement.scrollHeight||document.body.scrollHeight||0")
                        .and_then(|s| s.split("\"value\":").nth(1)?.split([',', '}']).next()?.trim().parse::<i64>().ok())
                        .unwrap_or(2400)
                        .min(12000);
                    let mut sy = 0i64;
                    while sy < total_h {
                        let _ = cdp.eval_js(&format!("window.scrollTo(0,{})", sy));
                        thread::sleep(Duration::from_millis(90));
                        sy += 750;
                    }
                    let _ = cdp.eval_js("window.scrollTo(0,0);document.querySelectorAll('img[loading=\"lazy\"]').forEach(i=>i.loading='eager');");
                    thread::sleep(Duration::from_millis(320));
                    full_webp_bytes = cdp.capture_webp(true);
                    thread::sleep(Duration::from_millis(700));
                    break;
                } else {
                    let tot = json_num(&val, "total").max(0) as u32;
                    // v2.9.34 P3-15: page 1 with zero organic result cards and no CAPTCHA
                    // means our selectors no longer match Google's layout: stop, don't
                    // record a false "not ranked".
                    if page == 1 && tot == 0 && !(geo.aio_cited || geo.featured_snippet || geo.paa_cited) {
                        let pf = format!("{}-{}-{}-parsefail.webp", slugify(q), gl, now_parts().0);
                        if let Some(bytes) = cdp.capture_webp(false) {
                            let _ = fs::write(out_dir.join(&pf), bytes);
                        }
                        stop_screencapture(&mut sc);
                        let _ = fs::remove_file(&tmp_mp4);
                        return Err(format!("SERP_PARSE:{}", pf));
                    }
                    abs_offset += tot;
                }
            }
        }

        if page < max_pages {
            thread::sleep(Duration::from_millis(jitter_ms(1100, 2400)));
            send_status(&format!("{} 第 {} 頁未找到，翻往第 {} 頁…", idx_label, page, page + 1));
            // v2.9.35 H1: mark the current results container before clicking, then wait
            // until the marker is gone (new page) — the old page also has h3s, so
            // "h3 exists" alone could rescan page N as page N+1.
            let next_js = "(()=>{const n=document.querySelector('a#pnnext');if(!n)return 'NONE';document.querySelectorAll('#rso,#search').forEach(e=>e.setAttribute('data-ez2-old','1'));window.__ez2OldHref=location.href;n.scrollIntoView({block:'center'});n.click();return 'CLICKED';})()";
            match cdp.eval_js(next_js).as_deref().and_then(json_extract_value_str).as_deref() {
                Some("CLICKED") => {}
                Some(_) => break, // no next link: fewer result pages than max_pages
                None => {
                    stop_screencapture(&mut sc);
                    let _ = fs::remove_file(&tmp_mp4);
                    return Err(format!("CDP_LOST:翻往第 {} 頁時 Chrome 沒有回應，這筆不記成未進榜", page + 1));
                }
            }
            thread::sleep(Duration::from_millis(700));
            let mut nav_ok = false;
            for _ in 0..48 {
                if let Some(r) = cdp.eval_js("(location.pathname.startsWith('/sorry') || (document.readyState==='complete' && !document.querySelector('[data-ez2-old]') && document.querySelectorAll('#rso h3,#search h3,#captcha-form').length>0))?'SERP_OK':'WAIT'") {
                    if json_extract_value_str(&r).as_deref() == Some("SERP_OK") {
                        nav_ok = true;
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(250));
            }
            if !nav_ok {
                stop_screencapture(&mut sc);
                let _ = fs::remove_file(&tmp_mp4);
                return Err(format!("PAGE_NAV_TIMEOUT:第 {} 頁 12 秒內沒有載入完成，這筆不記成未進榜", page + 1));
            }
        }
    }

    stop_screencapture(&mut sc);

    let (stamp, date_str, time_str, recorded_at) = started;
    let slug = slugify(q);
    let any_geo = geo.aio_cited || geo.featured_snippet || geo.paa_cited;
    let (save_page, save_rank, has_hit) = match (found_page, found_rank) {
        (Some(p), Some(r)) => (p, r, true),
        _ if any_geo => (0, 0, true),
        _ => (0, 0, false),
    };
    let mut video_warn: Option<String> = None;
    let row_meta = |warns: &[String]| -> String {
        let mut m = format!(
            "{},\"session_seq\":{},\"pages_scanned\":{},\"rank_method\":\"{}\"",
            opts.meta_json(),
            session_seq,
            pages_scanned,
            opts.rank_method()
        );
        if geo_unknown {
            m.push_str(",\"geo_unknown\":true");
        }
        if !final_url.is_empty() {
            m.push_str(&format!(",\"final_url\":\"{}\"", json_escape(&final_url)));
        }
        if !autocorrect_to.is_empty() {
            m.push_str(&format!(",\"autocorrected\":true,\"autocorrect_to\":\"{}\"", json_escape(&autocorrect_to)));
        }
        if !warns.is_empty() {
            m.push_str(&format!(",\"warn\":\"{}\"", json_escape(&warns.join("；"))));
        }
        m
    };
    if has_hit || !only_found {
        match check_recording(&tmp_mp4) {
            Ok(w) => video_warn = w,
            Err((e, keep)) => {
                log_rec(&e);
                if keep {
                    // never delete a recording we could not read: keep it for you.
                    let bad = out_dir.join(format!("{}-{}-{}-bad.mp4", slug, gl, stamp));
                    if fs::rename(&tmp_mp4, &bad).is_err() {
                        log_rec("⚠️ 壞影片改名失敗，暫存檔保留在原處");
                    }
                } else {
                    let _ = fs::remove_file(&tmp_mp4);
                }
                return Err(e.trim_start_matches("VIDEO_BAD:").to_string());
            }
        }
    }
    if has_hit {
        let base = if save_page > 0 {
            format!("{}-{}-{}-p{}r{:02}", slug, gl, stamp, save_page, save_rank)
        } else {
            format!("{}-{}-{}-geo", slug, gl, stamp)
        };
        let final_mp4 = out_dir.join(format!("{}.mp4", base));
        let final_webp = out_dir.join(format!("{}.webp", base));
        let full_name = format!("{}-full.webp", base);
        let ffmpeg_bin = find_tool("ffmpeg");
        if let Some(ff) = ffmpeg_bin {
            send_status(&format!("{} 壓縮 MP4 影片中…", idx_label));
            let run_ff = |vf: &str| -> bool {
                // v2.9.35 M15: a stuck ffmpeg can no longer hang the whole batch.
                run_with_timeout(Command::new(ff)
                    .args([
                        "-y",
                        "-i", tmp_mp4.to_str().unwrap_or(""),
                        "-c:v", "libx264",
                        "-preset", "fast",
                        "-crf", "28",
                        "-vf", vf,
                        "-pix_fmt", "yuv420p",
                        "-movflags", "+faststart",
                        "-an",
                        final_mp4.to_str().unwrap_or(""),
                    ]), 600)
                    .map(|o| o.status.success())
                    .unwrap_or(false)
                    && fs::metadata(&final_mp4).map(|m| m.len() > 0).unwrap_or(false)
            };
            // v2.9.34 P2-14c: optional burned-in caption (off by default). Falls back to
            // the plain encode if the font or ffmpeg's drawtext filter is unavailable.
            let mut ok = false;
            if opts.overlay {
                let font = "/System/Library/Fonts/Supplemental/Arial Unicode.ttf";
                let tf = std::env::temp_dir().join(format!("ez2-overlay-{}.txt", std::process::id()));
                let caption = format!(
                    "Ez2 | {} | gl={} hl={} | {} | IP {}",
                    q,
                    gl.to_uppercase(),
                    opts.hl,
                    recorded_at,
                    if opts.egress.is_empty() { "?" } else { opts.egress.as_str() }
                );
                let tf_s = tf.to_str().unwrap_or("").to_string();
                if std::path::Path::new(font).exists()
                    && !tf_s.contains('\'')
                    && !tf_s.contains(':')
                    && fs::write(&tf, caption).is_ok()
                {
                    let vf = format!(
                        "scale=1280:-2,drawtext=textfile='{}':fontfile='{}':fontsize=20:fontcolor=white:box=1:boxcolor=black@0.55:boxborderw=8:x=w-tw-16:y=16",
                        tf_s, font
                    );
                    ok = run_ff(&vf);
                    if !ok {
                        log_rec("  overlay encode failed, retrying without caption");
                    }
                }
                let _ = fs::remove_file(&tf);
            }
            if !ok {
                ok = run_ff("scale=1280:-2");
            }
            if ok {
                let _ = fs::remove_file(&tmp_mp4);
            } else {
                let _ = fs::rename(&tmp_mp4, &final_mp4);
            }
        } else {
            let _ = fs::rename(&tmp_mp4, &final_mp4);
        }
        // v2.9.36 M9: a screenshot is only listed when it was really written.
        let mut warns: Vec<String> = video_warn.iter().cloned().collect();
        let cover_ok = cover_webp_bytes
            .as_ref()
            .map(|b| !b.is_empty() && fs::write(&final_webp, b).is_ok())
            .unwrap_or(false);
        let full_ok = full_webp_bytes
            .as_ref()
            .map(|b| !b.is_empty() && fs::write(out_dir.join(&full_name), b).is_ok())
            .unwrap_or(false);
        if !cover_ok {
            warns.push("首圖截圖沒有存成功".to_string());
        }
        if !full_ok {
            warns.push("全頁截圖沒有存成功".to_string());
        }
        let cover_name = if cover_ok { format!("{}.webp", base) } else { String::new() };
        let full_field = if full_ok { full_name.clone() } else { String::new() };
        let mp4_kb = fs::metadata(&final_mp4).map(|m| m.len() / 1024).unwrap_or(0);
        let mut geo_parts = Vec::new();
        if geo.aio_cited {
            geo_parts.push(format!("AI摘要第{}引用", geo.aio_cite_rank.max(1)));
        }
        if geo.featured_snippet {
            geo_parts.push("精選摘要".to_string());
        }
        if geo.paa_cited {
            geo_parts.push("PAA引用".to_string());
        }
        let ai_str = if geo_parts.is_empty() {
            String::new()
        } else {
            format!("；{}", geo_parts.join("＋"))
        };
        let p_label = if save_page > 0 {
            format!("{} 第{}頁/{:02}名{}", gl.to_uppercase(), save_page, save_rank, ai_str)
        } else {
            format!("{} 僅GEO進榜{}", gl.to_uppercase(), ai_str)
        };
        let comp_val = if company.is_empty() { domain } else { company };
        let eff_target_url = if !found_url.is_empty() { found_url.as_str() } else { geo.geo_url.as_str() };
        let entry = format!(
            "{{\"status\":\"done\",\"f\":\"{}\",\"cover\":\"{}\",\"full\":\"{}\",\"k\":\"{}\",\"q\":\"{}\",\"gl\":\"{}\",\"city\":\"{}\",\"company\":\"{}\",\"domain\":\"{}\",\"target_url\":\"{}\",\"target_title\":\"{}\",\"top_competitors\":\"{}\",\"date\":\"{}\",\"time\":\"{}\",\"recorded_at\":\"{}\",\"p\":\"{}\",\"page\":{},\"rank\":{},\"has_aio\":{},\"aio_cited\":{},\"aio_cite_rank\":{},\"featured_snippet\":{},\"paa_cited\":{},\"ai_cited\":{},\"mp4_kb\":{},\"captcha_type\":\"\",\"captcha_status\":\"none\"}}",
            json_escape(&base),
            json_escape(&cover_name),
            json_escape(&full_field),
            json_escape(q),
            json_escape(q),
            gl,
            json_escape(city),
            json_escape(comp_val),
            json_escape(domain),
            json_escape(eff_target_url),
            json_escape(&found_title),
            json_escape(&page1_tops),
            date_str,
            time_str,
            recorded_at,
            json_escape(&p_label),
            save_page,
            save_rank,
            geo.has_aio,
            geo.aio_cited,
            geo.aio_cite_rank,
            geo.featured_snippet,
            geo.paa_cited,
            any_geo,
            mp4_kb
        );
        let sha = format!(
            "\"sha256\":{{\"mp4\":\"{}\",\"cover\":\"{}\",\"full\":\"{}\"}}",
            sha256_file(&final_mp4),
            if cover_ok { sha256_file(&final_webp) } else { String::new() },
            if full_ok { sha256_file(&out_dir.join(&full_name)) } else { String::new() }
        );
        let entry = add_json_fields(
            &entry,
            &format!("{},\"abs_rank\":{},{}", row_meta(&warns), if save_page > 0 { found_abs } else { 0 }, sha),
        );
        upsert_task_json(out_dir, q, gl, domain, &entry)?;
        send_status(&format!(
            "{} ✅ {}{}｜已存 {}.mp4 ({}KB) + 首圖.webp + 全頁-full.webp",
            idx_label, p_label, if geo.has_aio && !geo.aio_cited { " (有AIO未引用)" } else { "" }, base, mp4_kb
        ));
    } else if only_found {
        let _ = fs::remove_file(&tmp_mp4);
        let comp_val = if company.is_empty() { domain } else { company };
        let entry = format!(
            "{{\"status\":\"done\",\"f\":\"\",\"cover\":\"\",\"full\":\"\",\"k\":\"{}\",\"q\":\"{}\",\"gl\":\"{}\",\"city\":\"{}\",\"company\":\"{}\",\"domain\":\"{}\",\"top_competitors\":\"{}\",\"date\":\"{}\",\"time\":\"{}\",\"recorded_at\":\"{}\",\"p\":\"{} 前{}頁未進榜\",\"page\":0,\"rank\":0,\"has_aio\":{},\"aio_cited\":false,\"aio_cite_rank\":0,\"featured_snippet\":false,\"paa_cited\":false,\"ai_cited\":false,\"mp4_kb\":0,\"captcha_type\":\"\",\"captcha_status\":\"none\"}}",
            json_escape(q),
            json_escape(q),
            gl,
            json_escape(city),
            json_escape(comp_val),
            json_escape(domain),
            json_escape(&page1_tops),
            date_str,
            time_str,
            recorded_at,
            gl.to_uppercase(),
            pages_scanned.max(1),
            geo.has_aio
        );
        let entry = add_json_fields(&entry, &format!("{},\"abs_rank\":0", row_meta(&[])));
        upsert_task_json(out_dir, q, gl, domain, &entry)?;
        send_status(&format!("{} 前 {} 頁未找到 {}（已標記完成並略過存檔）", idx_label, pages_scanned, domain));
    } else {
        let base = format!("{}-{}-{}-notfound-p{}", slug, gl, stamp, pages_scanned);
        let final_mp4 = out_dir.join(format!("{}.mp4", base));
        let _ = fs::rename(&tmp_mp4, &final_mp4);
        let mp4_kb = fs::metadata(&final_mp4).map(|m| m.len() / 1024).unwrap_or(0);
        let comp_val = if company.is_empty() { domain } else { company };
        let entry = format!(
            "{{\"status\":\"done\",\"f\":\"{}\",\"cover\":\"\",\"full\":\"\",\"k\":\"{}\",\"q\":\"{}\",\"gl\":\"{}\",\"city\":\"{}\",\"company\":\"{}\",\"domain\":\"{}\",\"top_competitors\":\"{}\",\"date\":\"{}\",\"time\":\"{}\",\"recorded_at\":\"{}\",\"p\":\"{} 前{}頁未進榜\",\"page\":0,\"rank\":0,\"has_aio\":{},\"aio_cited\":false,\"aio_cite_rank\":0,\"featured_snippet\":false,\"paa_cited\":false,\"ai_cited\":false,\"mp4_kb\":{},\"captcha_type\":\"\",\"captcha_status\":\"none\"}}",
            json_escape(&base),
            json_escape(q),
            json_escape(q),
            gl,
            json_escape(city),
            json_escape(comp_val),
            json_escape(domain),
            json_escape(&page1_tops),
            date_str,
            time_str,
            recorded_at,
            gl.to_uppercase(),
            pages_scanned.max(1),
            geo.has_aio,
            mp4_kb
        );
        let entry = add_json_fields(
            &entry,
            &format!(
                "{},\"abs_rank\":0,\"sha256\":{{\"mp4\":\"{}\"}}",
                row_meta(&video_warn.iter().cloned().collect::<Vec<_>>()),
                sha256_file(&final_mp4)
            ),
        );
        upsert_task_json(out_dir, q, gl, domain, &entry)?;
        send_status(&format!("{} 前 {} 頁未找到 {}｜已存 {}.mp4", idx_label, pages_scanned, domain, base));
    }
    Ok(())
}

fn auto_record_inner(query_str: &str) {
    let params = parse_query(query_str);
    let q_raw = params.get("q").cloned().unwrap_or_default();
    let queries: Vec<String> = q_raw
        .lines()
        .map(clean_query_line)
        .filter(|s| !s.is_empty())
        .collect();
    let company = params.get("company").cloned().unwrap_or_default().trim().to_string();
    // v2.9.34 P2-12: no hard-coded default client domain.
    let raw_domain = params.get("domain").cloned().unwrap_or_default();
    let domain = normalize_domain(&raw_domain);
    let default_gl_raw = params.get("gl").cloned().unwrap_or_else(|| "au".to_string());
    let max_pages: u32 = params
        .get("maxPages")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3)
        .clamp(1, 5);
    let only_found = !matches!(params.get("onlyFound").map(String::as_str), Some("0" | "false" | "False"));
    let skip_mode = params.get("skipMode").cloned().unwrap_or_else(|| "today".to_string());
    let city = params.get("city").cloned().unwrap_or_default().trim().to_string();
    let uule = build_uule(&city);
    let proxy = params.get("proxy").cloned().unwrap_or_default().trim().to_string();
    let out_dir_str = expand_tilde(
        &params
            .get("outDir")
            .cloned()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_OUT_DIR.to_string()),
    );
    let hl_mode = params.get("hlMode").cloned().unwrap_or_else(|| "auto".to_string());
    let hl_manual = params.get("hl").cloned().unwrap_or_default();
    let overlay = matches!(params.get("overlay").map(String::as_str), Some("1" | "true"));
    // v2.9.36 L3 / M2: both off unless chosen in Tab 3.
    let organic_only = matches!(params.get("rankMode").map(String::as_str), Some("organic"));
    let strict = matches!(params.get("strict").map(String::as_str), Some("1" | "true"));
    let daily_cap: usize = params
        .get("dailyCap")
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_DAILY_CAP);
    // v2.9.36 M8: same folder rule as Tab 4 edits (ez2_write_index) and the HTTP
    // API, checked before anything is recorded, so a batch never lands in a folder
    // whose records can't be edited later.
    if path_in_allowed_root(&out_dir_str).is_none() {
        send_status(&format!(
            "ERR:OUTDIR_NOT_ALLOWED:錄影資料夾「{}」不在允許範圍（~/Desktop/hisstw 或 allowed-roots.txt 列出的資料夾）。請改用範圍內的資料夾，或把它加到 allowed-roots.txt 後再開始。",
            out_dir_str
        ));
        return;
    }
    if queries.is_empty() {
        send_status("ERR:請輸入至少一個關鍵字");
        return;
    }
    if domain.is_empty() || !domain.contains('.') {
        send_status("ERR:請輸入目標網域（例如 example.com），這版不再預設任何客戶網域");
        return;
    }

    let out_dir = PathBuf::from(&out_dir_str);
    if fs::create_dir_all(&out_dir).is_err() {
        send_status("ERR:無法建立存檔資料夾");
        return;
    }

    // v2.9.34 P3-17: pre-flight checks.
    if chrome_bin().is_none() {
        send_status("ERR:找不到 Google Chrome（/Applications 或 ~/Applications），請先安裝 Google Chrome");
        return;
    }
    if let Some(gb) = free_disk_gb(&out_dir) {
        if gb < MIN_FREE_DISK_GB {
            send_status(&format!("ERR:存檔磁碟只剩 {:.1} GB（低於 {} GB），為避免錄到一半寫壞檔案，已停止", gb, MIN_FREE_DISK_GB));
            return;
        }
    }
    if !["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg"].iter().any(|p| std::path::Path::new(p).exists()) {
        send_status("⚠️ 找不到 ffmpeg：影片會以未壓縮原檔保存（檔案較大），建議到 Tab 1 安裝 ffmpeg");
    }
    // v2.9.34 P1-9: exit-IP country through the same proxy Chrome will use.
    let egress = egress_country(&params.get("proxy").cloned().unwrap_or_default());
    if egress.is_empty() {
        send_status("⚠️ 查不到出口 IP 國別（Cloudflare trace 無回應），紀錄的 egress_country 會是空白");
    } else {
        send_status(&format!("🌐 出口 IP 國別：{}", egress));
    }

    let (_, today_str, time_now, recorded_now) = now_parts();
    // v2.9.35 H6: reject anything that is not a two-letter country code.
    let Some(default_gl) = normalize_gl(&default_gl_raw) else {
        send_status(&format!("ERR:預設國別「{}」不是兩個英文字母的國別代碼（例如 tw、us、gb）", default_gl_raw.trim()));
        return;
    };
    let mut parsed_tasks: Vec<(String, String)> = Vec::new();
    let mut bad_gl_lines: Vec<String> = Vec::new();
    for raw_line in &queries {
        let (q, line_gl) = if let Some((left, right)) = raw_line.split_once('|') {
            if right.trim().is_empty() {
                (left.trim().to_string(), default_gl.clone())
            } else {
                match normalize_gl(right) {
                    Some(g) => (left.trim().to_string(), g),
                    None => {
                        bad_gl_lines.push(raw_line.clone());
                        continue;
                    }
                }
            }
        } else {
            (raw_line.clone(), default_gl.clone())
        };
        if !q.is_empty() {
            parsed_tasks.push((q, line_gl));
        }
    }
    if !bad_gl_lines.is_empty() {
        send_status(&format!("ERR:以下 {} 行的國別不是兩個英文字母（例如 tw、us、gb），請修正後再開始：{}", bad_gl_lines.len(), bad_gl_lines.join("、")));
        return;
    }
    let comp_val = if company.is_empty() { domain.as_str() } else { company.as_str() };
    for (q, line_gl) in &parsed_tasks {
        if !is_already_recorded(&out_dir, q, line_gl, &domain, &skip_mode, &today_str) {
            let pend = format!(
                "{{\"status\":\"pending\",\"f\":\"\",\"cover\":\"\",\"full\":\"\",\"k\":\"{}\",\"q\":\"{}\",\"gl\":\"{}\",\"city\":\"{}\",\"company\":\"{}\",\"domain\":\"{}\",\"date\":\"{}\",\"time\":\"{}\",\"recorded_at\":\"{}\",\"p\":\"⏳ 待錄製\",\"page\":0,\"rank\":0,\"has_aio\":false,\"aio_cited\":false,\"aio_cite_rank\":0,\"featured_snippet\":false,\"paa_cited\":false,\"ai_cited\":false,\"mp4_kb\":0}}",
                json_escape(q),
                json_escape(q),
                line_gl,
                json_escape(&city),
                json_escape(comp_val),
                json_escape(&domain),
                today_str,
                time_now,
                recorded_now
            );
            let pend_meta = RecOpts { hl: hl_for_gl(line_gl, &hl_mode, &hl_manual), egress: egress.clone(), overlay, organic_only };
            let pend = add_json_fields(&pend, &pend_meta.meta_json());
            if let Err(e) = upsert_task_json(&out_dir, q, line_gl, &domain, &pend) {
                send_status(&format!("ERR:{}", e.trim_start_matches("INDEX_WRITE:")));
                return;
            }
        }
    }

    let total = parsed_tasks.len();
    let mut ok_count = 0usize;
    let mut skip_count = 0usize;
    let mut err_count = 0usize;
    let mut parse_fail_streak = 0u32;
    for (i, (q, line_gl)) in parsed_tasks.iter().enumerate() {
        if REC_CANCEL.load(Ordering::Relaxed) {
            close_live_chrome();
            send_status(&format!("ERR:已手動停止｜成功 {} / 略過 {} / 失敗 {}", ok_count, skip_count, err_count));
            return;
        }
        let hl_owned = hl_for_gl(line_gl, &hl_mode, &hl_manual);
        let hl = hl_owned.as_str();
        let opts = RecOpts { hl: hl_owned.clone(), egress: egress.clone(), overlay, organic_only };
        let idx_label = if total > 1 {
            format!("[{}/{}]", i + 1, total)
        } else {
            String::new()
        };
        if is_already_recorded(&out_dir, q, line_gl, &domain, &skip_mode, &today_str) {
            skip_count += 1;
            send_status(&format!("{} ⏭ 略過已錄：{} ({})", idx_label, q, line_gl.to_uppercase()));
            continue;
        }
        let eff_city: &str = if city == "auto" {
            match line_gl.as_str() {
                "au" => "sydney",
                "us" => "la",
                "gb" | "uk" => "london",
                "de" => "berlin",
                "tw" => "taipei",
                "ca" => "toronto",
                "sg" => "singapore",
                "nz" => "auckland",
                "jp" => "tokyo",
                "my" => "kl",
                "in" => "mumbai",
                _ => "",
            }
        } else {
            city.as_str()
        };
        let eff_uule = if city == "auto" {
            build_uule(eff_city)
        } else {
            uule.clone()
        };
        if !egress.is_empty() && !gl_matches_country(line_gl, &egress) {
            send_status(&format!("{} ⚠️ 出口 IP 在 {}，但這筆查的是 {}：結果可能不是當地實際排名", idx_label, egress, line_gl.to_uppercase()));
        }
        // v2.9.36 M10: stop before a keyword that could pass the cap (home page +
        // up to max_pages result pages), not after.
        let loads_today = google_loads_today(&now_parts().1);
        if loads_today + max_pages as usize + 1 > daily_cap {
            close_live_chrome();
            send_status(&format!("ERR:今天已載入 {} 個 Google 頁面（含首頁），再跑下一個關鍵字最多 {} 頁會超過每日上限 {} 頁（所有資料夾合計），為降低被 Google 判定異常流量已停止（可在設定調整）｜成功 {} / 略過 {} / 失敗 {}", loads_today, max_pages + 1, daily_cap, ok_count, skip_count, err_count));
            return;
        }
        // v2.9.36 M2 strict evidence mode: every keyword starts in a brand-new
        // temporary incognito profile (no cookies or history from earlier searches).
        if strict {
            close_live_chrome();
        }
        match record_one_keyword(q, &company, &domain, line_gl, hl, eff_city, eff_uule.as_deref(), &proxy, max_pages, only_found, &out_dir, &idx_label, &opts) {
            Ok(()) => {
                ok_count += 1;
                parse_fail_streak = 0;
            }
            Err(err) => {
                if let Some(m) = err.strip_prefix("INDEX_WRITE:") {
                    close_live_chrome();
                    send_status(&format!("ERR:{}｜成功 {} / 略過 {} / 失敗 {}（影片檔已存在資料夾，未寫進清單）", m, ok_count, skip_count, err_count + 1));
                    return;
                }
                if REC_CANCEL.load(Ordering::Relaxed) {
                    close_live_chrome();
                    send_status(&format!("ERR:已手動停止｜成功 {} / 略過 {} / 失敗 {}", ok_count, skip_count, err_count));
                    return;
                }
                err_count += 1;
                let (_, ed, et, er) = now_parts();
                let (cap_type, cap_status, cap_cover, disp_err) = if let Some(rest) = err.strip_prefix("CAPTCHA:") {
                    let mut sp = rest.splitn(2, '|');
                    let ct = sp.next().unwrap_or("google_sorry").to_string();
                    let cf = sp.next().unwrap_or("").to_string();
                    let msg = format!("⚠️ 遇到 Google 真人驗證（{}），已自動止損暫停", ct);
                    (ct, "blocked".to_string(), cf, msg)
                } else if let Some(pf) = err.strip_prefix("SERP_PARSE:") {
                    parse_fail_streak += 1;
                    close_live_chrome();
                    (String::new(), "none".to_string(), pf.to_string(), "SERP 結構無法解析（第 1 頁找不到任何自然結果，可能是 Google 版面改了）".to_string())
                } else {
                    parse_fail_streak = 0;
                    close_live_chrome();
                    (String::new(), "none".to_string(), String::new(), err.clone())
                };
                let p_err = if cap_status == "blocked" {
                    format!("🛡️ 真人驗證（{}）未通過", cap_type)
                } else {
                    "❌ 失敗：前次未完成".to_string()
                };
                let err_entry = format!(
                    "{{\"status\":\"error\",\"err_msg\":\"{}\",\"f\":\"\",\"cover\":\"{}\",\"full\":\"\",\"k\":\"{}\",\"q\":\"{}\",\"gl\":\"{}\",\"city\":\"{}\",\"company\":\"{}\",\"domain\":\"{}\",\"date\":\"{}\",\"time\":\"{}\",\"recorded_at\":\"{}\",\"p\":\"{}\",\"page\":0,\"rank\":0,\"has_aio\":false,\"aio_cited\":false,\"aio_cite_rank\":0,\"featured_snippet\":false,\"paa_cited\":false,\"ai_cited\":false,\"mp4_kb\":0,\"captcha_type\":\"{}\",\"captcha_status\":\"{}\"}}",
                    json_escape(&disp_err),
                    json_escape(&cap_cover),
                    json_escape(q),
                    json_escape(q),
                    line_gl,
                    json_escape(&city),
                    json_escape(comp_val),
                    json_escape(&domain),
                    ed,
                    et,
                    er,
                    json_escape(&p_err),
                    json_escape(&cap_type),
                    json_escape(&cap_status)
                );
                let err_entry = add_json_fields(&err_entry, &opts.meta_json());
                if let Err(e) = upsert_task_json(&out_dir, q, line_gl, &domain, &err_entry) {
                    close_live_chrome();
                    send_status(&format!("ERR:{}｜成功 {} / 略過 {} / 失敗 {}", e.trim_start_matches("INDEX_WRITE:"), ok_count, skip_count, err_count));
                    return;
                }
                if parse_fail_streak >= 2 {
                    send_status(&format!("ERR:連續 {} 筆「SERP 結構無法解析」，判斷是 Google 版面改變或網路異常，已停止批次（預覽圖已存在資料夾）｜成功 {} / 略過 {} / 失敗 {}", parse_fail_streak, ok_count, skip_count, err_count));
                    return;
                }
                if cap_status == "blocked" {
                    send_status(&format!("ERR:{}（已保留畫面上的無痕視窗：你可親手於該視窗完成驗證後點「▶ 續跑未完成」直接沿用，或切換網路後續跑）", disp_err));
                    return;
                }
                if total == 1 {
                    close_live_chrome();
                    send_status(&format!("ERR:{}", disp_err));
                    return;
                }
                send_status(&format!("{} ❌ 失敗（已標記待續跑，繼續下一筆）：{}", idx_label, disp_err));
            }
        }
        if i + 1 < total {
            let wait_ms = if (i + 1) % 5 == 0 {
                jitter_ms(16000, 26000)
            } else {
                jitter_ms(5500, 12500)
            };
            let wait_s = (wait_ms + 500) / 1000;
            send_status(&format!("[{}/{}] 隨機防 Bot 冷卻等待 {} 秒…", i + 1, total, wait_s));
            let steps = (wait_ms / 500).max(1);
            for _ in 0..steps {
                if REC_CANCEL.load(Ordering::Relaxed) {
                    close_live_chrome();
                    send_status(&format!("ERR:已手動停止｜成功 {} / 略過 {} / 失敗 {}", ok_count, skip_count, err_count));
                    return;
                }
                thread::sleep(Duration::from_millis(500));
            }
        }
    }
    close_live_chrome();
    send_status(&format!("DONE:全部 {} 筆執行完畢（成功 {} / 略過 {} / 失敗 {}）｜清單索引：{}/index.json", total, ok_count, skip_count, err_count, out_dir.display()));
}

struct RunningGuard;
impl Drop for RunningGuard {
    fn drop(&mut self) {
        // v2.9.35 M2: if the batch thread died (panic) before reporting DONE/ERR, tell
        // the UI so it doesn't stay on "執行中" forever, and stop leftovers.
        if !FINAL_SENT.load(Ordering::Acquire) {
            kill_orphan_screencapture();
            close_live_chrome();
            send_status("ERR:錄影程序意外中止（內部錯誤），已停止批次；詳情請看 ~/Library/Logs/Ez2Incognito.log");
        }
        REC_RUNNING.store(false, Ordering::Release);
    }
}

fn start_record_bg(query_str: String) -> bool {
    if REC_RUNNING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    // v2.9.35 H3: clear a stale/early Stop here, before the (slow) preflight, so a
    // Stop pressed during preflight is honoured instead of being reset later.
    REC_CANCEL.store(false, Ordering::Relaxed);
    FINAL_SENT.store(false, Ordering::Release);
    thread::spawn(move || {
        let _guard = RunningGuard;
        auto_record_inner(&query_str);
    });
    true
}

fn send_http(stream: TcpStream, status: &str, ctype: &str, body: &str) {
    send_http_cors(stream, status, ctype, body, None);
}

/// v2.9.34: no wildcard CORS. Only the app's own wizard page (Origin null / file://)
/// may read /health and /status from JavaScript.
fn send_http_cors(mut stream: TcpStream, status: &str, ctype: &str, body: &str, allow_origin: Option<&str>) {
    let cors = match allow_origin {
        Some(o) => format!("Access-Control-Allow-Origin: {}\r\nVary: Origin\r\n", o),
        None => String::new(),
    };
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}; charset=utf-8\r\n{}X-Content-Type-Options: nosniff\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        ctype,
        cors,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn rec_logs_json() -> String {
    let running = REC_RUNNING.load(Ordering::Acquire);
    let m = REC_LOGS.get_or_init(|| Mutex::new(Vec::new()));
    let logs_json = if let Ok(v) = m.lock() {
        v.iter().map(|s| format!("\"{}\"", json_escape(s))).collect::<Vec<_>>().join(",")
    } else {
        String::new()
    };
    format!("{{\"running\":{},\"logs\":[{}]}}", running, logs_json)
}

/// v2.9.35 M7: the wizard reads the logs through the app (message handler) instead
/// of the HTTP API. Caller frees the string with ez2_free_string.
#[no_mangle]
pub extern "C" fn ez2_rec_logs_json() -> *mut c_char {
    CString::new(rec_logs_json().replace('\0', "")).map(|c| c.into_raw()).unwrap_or(std::ptr::null_mut())
}

// v2.9.36 H1: text-level repair used when loading index.json in the app. Every
// row line that is not valid JSON but becomes valid after escaping control
// characters inside its strings is fixed; `fixed` receives how many were fixed.
fn repair_index_text(txt: &str) -> (String, i32) {
    let mut n = 0;
    let mut out = String::with_capacity(txt.len() + 16);
    for line in txt.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let t = body.trim();
        let core = t.trim_end_matches(',');
        if core.starts_with('{') && core.ends_with('}') && !json_valid(core) {
            let r = repair_json_line(core);
            if json_valid(&r) {
                n += 1;
                let lead = &body[..body.len() - body.trim_start().len()];
                let comma = if t.ends_with(',') { "," } else { "" };
                out.push_str(lead);
                out.push_str(&r);
                out.push_str(comma);
                out.push_str(nl);
                continue;
            }
        }
        out.push_str(line);
    }
    (out, n)
}

/// # Safety
/// `txt` must be a valid NUL-terminated string; `fixed` may be null. Free the
/// result with ez2_free_string.
#[no_mangle]
pub unsafe extern "C" fn ez2_repair_index(txt: *const c_char, fixed: *mut i32) -> *mut c_char {
    if txt.is_null() {
        return std::ptr::null_mut();
    }
    let s = unsafe { CStr::from_ptr(txt) }.to_string_lossy().to_string();
    let (out, n) = repair_index_text(&s);
    if !fixed.is_null() {
        unsafe { *fixed = n };
    }
    CString::new(out.replace('\0', "")).map(|c| c.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `p` must come from ez2_rec_logs_json / ez2_repair_index (or be null).
#[no_mangle]
pub unsafe extern "C" fn ez2_free_string(p: *mut c_char) {
    if !p.is_null() {
        drop(CString::from_raw(p));
    }
}

fn json_to_query(body: &str) -> String {
    let t = body.trim();
    if !t.starts_with('{') {
        return t.to_string();
    }
    let mut pairs: Vec<String> = Vec::new();
    for key in [
        "q", "domain", "gl", "company", "maxPages", "city", "proxy", "skipMode", "onlyFound", "outDir", "hlMode", "hl", "overlay",
        "dailyCap",
    ] {
        let pat_k = format!("\"{}\"", key);
        let mut search_from = 0usize;
        while let Some(pos) = t[search_from..].find(&pat_k) {
            let abs = search_from + pos + pat_k.len();
            let after_k = t[abs..].trim_start();
            if !after_k.starts_with(':') {
                search_from = abs;
                continue;
            }
            let after_colon = after_k[1..].trim_start();
            if let Some(quoted) = after_colon.strip_prefix('"') {
                let val = json_unescape_until_quote(quoted).0.replace('\r', "");
                pairs.push(format!("{}={}", key, percent_encode(&val)));
            } else {
                let end = after_colon
                    .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
                    .unwrap_or(after_colon.len());
                let num = &after_colon[..end];
                if !num.is_empty() && num != "null" {
                    pairs.push(format!("{}={}", key, percent_encode(num.trim_matches('"'))));
                }
            }
            break;
        }
    }
    pairs.join("&")
}

/// v2.9.36 L13: compare tokens without stopping at the first differing byte.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// v2.9.36 L13: only requests addressed to this machine (blocks DNS-rebinding pages
/// that resolve their own host name to 127.0.0.1). A missing Host is a local tool.
fn host_ok(host: Option<&str>) -> bool {
    match host {
        None => true,
        Some(h) => {
            let h = h.trim().to_ascii_lowercase();
            let name = h.rsplit_once(':').map(|(n, p)| if p.chars().all(|c| c.is_ascii_digit()) { n } else { h.as_str() }).unwrap_or(h.as_str());
            matches!(name, "127.0.0.1" | "localhost" | "[::1]")
        }
    }
}

fn handle_http_client(mut stream: TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut header_end = None;
    let mut content_len = 0usize;
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines() {
                            let lower = line.to_ascii_lowercase();
                            if let Some(v) = lower.strip_prefix("content-length:") {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                }
                if let Some(he) = header_end {
                    if buf.len() >= he + content_len {
                        break;
                    }
                }
                if buf.len() > 256 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let raw = String::from_utf8_lossy(&buf).to_string();
    let mut headers: HashMap<String, String> = HashMap::new();
    if let Some(he) = header_end {
        for line in String::from_utf8_lossy(&buf[..he]).lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
    }
    if !host_ok(headers.get("host").map(String::as_str)) {
        send_http(stream, "403 Forbidden", "application/json", "{\"error\":\"bad_host\"}");
        return;
    }
    let origin = headers.get("origin").cloned();
    let wizard_origin: Option<&str> = match origin.as_deref() {
        Some(o) if o == "null" || o.starts_with("file://") => Some(o),
        _ => None,
    };
    // Write endpoints: no browser requests at all (any Origin header) and a valid token.
    let token_ok = origin.is_none()
        && headers
            .get("x-ez2-token")
            .map(|t| !t.is_empty() && ct_eq(t.as_bytes(), api_token().as_bytes()))
            .unwrap_or(false);
    let first_line = raw.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let target = parts.next().unwrap_or("/");
    let (path, qs) = target.split_once('?').unwrap_or((target, ""));
    let body = header_end.map(|he| String::from_utf8_lossy(&buf[he..]).to_string()).unwrap_or_default();

    if method == "OPTIONS" {
        // No CORS preflight approval: cross-origin pages cannot send X-Ez2-Token.
        send_http(stream, "204 No Content", "text/plain", "");
        return;
    }

    match (method, path) {
        ("GET", "/health") => {
            let (mut ax, mut sc, mut ch, mut ff) = (0i32, 0i32, 0i32, 0i32);
            unsafe { ez2_get_perm_flags(&mut ax, &mut sc, &mut ch, &mut ff) };
            let running = REC_RUNNING.load(Ordering::Acquire);
            // v2.9.36 L13: any page can send "Origin: null" (sandboxed iframe), so
            // browser requests only learn that the app is up, its version and the
            // running flag; permission details need a non-browser request.
            let out = if origin.is_some() {
                format!("{{\"ok\":true,\"version\":\"{}\",\"running\":{}}}", APP_VERSION, running)
            } else {
                format!(
                    "{{\"ok\":true,\"version\":\"{}\",\"ax\":{},\"screen\":{},\"chrome\":{},\"ffmpeg\":{},\"running\":{}}}",
                    APP_VERSION, ax != 0, sc != 0, ch != 0, ff != 0, running
                )
            };
            send_http_cors(stream, "200 OK", "application/json", &out, wizard_origin);
        }
        ("GET", "/status") => {
            // v2.9.35 M7: logs (keywords, folders) only with the token; any page,
            // including Origin: null sandboxes, sees just the running flag.
            let running = REC_RUNNING.load(Ordering::Acquire);
            let out = if token_ok { rec_logs_json() } else { format!("{{\"running\":{}}}", running) };
            // v2.9.36 L13: the app's own page reads logs through the app, not here.
            send_http(stream, "200 OK", "application/json", &out);
        }
        (_, "/stop") | (_, "/record") | (_, "/results") if !matches!((method, path), ("POST", "/stop") | ("POST", "/record") | ("GET", "/results")) => {
            send_http(stream, "405 Method Not Allowed", "application/json", "{\"error\":\"method_not_allowed\",\"hint\":\"/record and /stop are POST only\"}");
        }
        (_, "/stop") | (_, "/record") | (_, "/results") if !token_ok => {
            send_http(stream, "401 Unauthorized", "application/json", "{\"error\":\"missing_or_bad_token\",\"hint\":\"send header X-Ez2-Token from ~/Library/Application Support/Ez2Incognito/api-token; browser requests are refused\"}");
        }
        ("POST", "/stop") => {
            REC_CANCEL.store(true, Ordering::Relaxed);
            send_http(stream, "200 OK", "application/json", "{\"stopping\":true}");
        }
        ("POST", "/record") => {
            let (mut _ax, mut sc, mut _ch, mut _ff) = (0i32, 0i32, 0i32, 0i32);
            unsafe { ez2_get_perm_flags(&mut _ax, &mut sc, &mut _ch, &mut _ff) };
            if sc == 0 {
                send_http(stream, "403 Forbidden", "application/json", "{\"error\":\"missing_screen_recording_permission\"}");
                return;
            }
            let effective_qs = if !body.trim().is_empty() {
                json_to_query(&body)
            } else {
                qs.to_string()
            };
            if effective_qs.trim().is_empty() {
                send_http(stream, "400 Bad Request", "application/json", "{\"error\":\"missing_query_params\"}");
                return;
            }
            let p = parse_query(&effective_qs);
            let out_dir_raw = p.get("outDir").cloned().unwrap_or_else(|| DEFAULT_OUT_DIR.to_string());
            if path_in_allowed_root(&out_dir_raw).is_none() {
                send_http(stream, "403 Forbidden", "application/json", "{\"error\":\"outDir_not_allowed\",\"hint\":\"outDir must be inside ~/Desktop/hisstw or a root listed in allowed-roots.txt\"}");
                return;
            }
            if start_record_bg(effective_qs) {
                send_http(stream, "200 OK", "application/json", "{\"started\":true}");
            } else {
                send_http(stream, "409 Conflict", "application/json", "{\"error\":\"already_running\"}");
            }
        }
        ("GET", "/results") => {
            let params = parse_query(qs);
            let dir = params.get("dir").cloned().unwrap_or_else(|| DEFAULT_OUT_DIR.to_string());
            let Some(dir_path) = path_in_allowed_root(&dir) else {
                send_http(stream, "403 Forbidden", "application/json", "{\"error\":\"dir_not_allowed\"}");
                return;
            };
            let txt = fs::read_to_string(dir_path.join("index.json")).unwrap_or_else(|_| "[]".to_string());
            send_http(stream, "200 OK", "application/json", &txt);
        }
        _ => {
            send_http(stream, "404 Not Found", "application/json", "{\"error\":\"not_found\",\"endpoints\":[\"GET /health\",\"GET /status\",\"POST /record\",\"POST /stop\",\"GET /results\"]}");
        }
    }
}

/// v2.9.35 L11
const HTTP_MAX_CONN: usize = 16;
static HTTP_ACTIVE: AtomicUsize = AtomicUsize::new(0);

#[no_mangle]
pub extern "C" fn ez2_start_http_api() {
    if API_STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _ = api_token();
    thread::spawn(|| {
        let bound = TcpListener::bind("127.0.0.1:19527");
        if let Err(e) = &bound {
            // v2.9.36 L13: say so instead of failing silently (Tab 1 shows it too).
            log_rec(&format!("⚠️ 本機 API 無法使用 127.0.0.1:19527（{}），可能已有另一個 Ez2 無痕查看在執行", e));
            HTTP_BIND_FAILED.store(true, Ordering::Release);
        }
        if let Ok(listener) = bound {
            for stream in listener.incoming().flatten() {
                // v2.9.35 L11: cap concurrent connections so a flood can't spawn
                // unbounded threads; extra ones are closed straight away.
                if HTTP_ACTIVE.fetch_add(1, Ordering::AcqRel) >= HTTP_MAX_CONN {
                    HTTP_ACTIVE.fetch_sub(1, Ordering::AcqRel);
                    drop(stream);
                    continue;
                }
                thread::spawn(move || {
                    struct Slot;
                    impl Drop for Slot {
                        fn drop(&mut self) {
                            HTTP_ACTIVE.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _slot = Slot;
                    handle_http_client(stream);
                });
            }
        }
    });
}

/// v2.9.34 P0-3: lets the Cocoa shim refuse index.json writes while a batch runs.
/// v2.9.34 P0-3/P0-4: the wizard's index.json writes go through here so they
/// share the recorder's lock, refuse while a batch is recording, and always
/// back up + write atomically. Returns 0 ok, 1 recording (refused), 2 bad args,
/// 3 write failed.
/// # Safety
/// Called only from the Obj-C shim. Each pointer must be null or a valid
/// NUL-terminated C string that stays alive for the call (v2.9.35 L12).
#[no_mangle]
pub unsafe extern "C" fn ez2_write_index(dir: *const c_char, content: *const c_char) -> i32 {
    if dir.is_null() || content.is_null() {
        return 2;
    }
    let dir_s = unsafe { CStr::from_ptr(dir) }.to_string_lossy().to_string();
    let body = unsafe { CStr::from_ptr(content) }.to_string_lossy().to_string();
    if REC_RUNNING.load(Ordering::Acquire) {
        return 1;
    }
    // v2.9.35 L8: same folder rule as the HTTP API (allowed roots, no `..`, no symlink escape).
    let Some(d) = path_in_allowed_root(dir_s.trim()) else {
        log_rec(&format!("  writeIndex refused: folder not in allowed roots: {}", dir_s.trim()));
        return 4;
    };
    let t = body.trim_start();
    if !t.starts_with('[') || !index_line_format_ok(&body) {
        return 2;
    }
    let _g = INDEX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if REC_RUNNING.load(Ordering::Acquire) {
        return 1;
    }
    let _ = fs::create_dir_all(&d);
    if write_index_atomic(&d, &body) {
        0
    } else {
        3
    }
}

#[no_mangle]
pub extern "C" fn ez2_is_recording() -> i32 {
    if REC_RUNNING.load(Ordering::Acquire) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn ez2_cleanup_session() {
    // v2.9.35 H2: app quit / window close also stops a running batch and recorder.
    REC_CANCEL.store(true, Ordering::Relaxed);
    let sc_pid = SC_PID.load(Ordering::Acquire);
    kill_orphan_screencapture();
    // v2.9.36 L10: wait (briefly) for screencapture to finish writing the file and for
    // the batch thread to save what it has, instead of quitting right after SIGINT.
    if sc_pid != 0 {
        for _ in 0..30 {
            let alive = Command::new("/bin/kill")
                .args(["-0", &sc_pid.to_string()])
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !alive {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    for _ in 0..50 {
        if !REC_RUNNING.load(Ordering::Acquire) {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    close_live_chrome();
    // leftover recorder profiles from a crash or a forced quit (never recordings)
    if let Ok(rd) = fs::read_dir("/tmp") {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy().starts_with("ez2-rec-prof-") {
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn ez2_stop_auto_record() {
    REC_CANCEL.store(true, Ordering::Relaxed);
}

/// # Safety
/// Called only from the Obj-C shim. Each pointer must be null or a valid
/// NUL-terminated C string that stays alive for the call (v2.9.35 L12).
#[no_mangle]
pub unsafe extern "C" fn ez2_handle_url(url_ptr: *const c_char) {
    if url_ptr.is_null() {
        return;
    }
    let c_str = unsafe { CStr::from_ptr(url_ptr) };
    if let Ok(s) = c_str.to_str() {
        handle_url_inner(s);
    }
}

/// # Safety
/// Called only from the Obj-C shim. Each pointer must be null or a valid
/// NUL-terminated C string that stays alive for the call (v2.9.35 L12).
#[no_mangle]
pub unsafe extern "C" fn ez2_start_auto_record(query_ptr: *const c_char) {
    if query_ptr.is_null() {
        return;
    }
    let c_str = unsafe { CStr::from_ptr(query_ptr) };
    if let Ok(s) = c_str.to_str() {
        let _ = start_record_bg(s.to_string());
    }
}

#[no_mangle]
pub extern "C" fn ez2_show_info() {
    show_dialog("Ez2 無痕查看（Rust 版）已就緒！\n\n「螢幕錄製」已允許，直接從報告 HTML 點擊無痕按鈕即可自動開無痕搜尋與錄影。");
}

#[no_mangle]
pub extern "C" fn ez2_show_setup_guide() {
    show_settings_dialog(
        "首次安裝設定流程（僅需一次）：\n\n1. 建議將「Ez2 無痕查看.app」拖進「應用程式」資料夾（若已在內可略過）。\n2. 點下方「前往系統設定」，在「螢幕與系統錄音」列表中打開「Ez2 無痕查看」的開關，然後重開 App。\n3. 回到報告 HTML 點擊無痕按鈕，即可自動開無痕搜尋並錄影。\n\n（若第一次按下按鈕時跳出「自動化」詢問，請按允許）",
        "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
    );
}

// ---------------------------------------------------------------------------
// v2.9.34 P3-16: offline tests (run on any host with `cargo test`).
// The Cocoa shim symbols are stubbed so the crate links without macOS.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod tests {
    use super::*;

    #[no_mangle]
    extern "C" fn ez2_show_incognito_red_box(_s: i32) {}
    #[no_mangle]
    extern "C" fn ez2_show_target_red_box(_x: i32, _y: i32, _w: i32, _h: i32, _l: *const c_char, _s: i32) {}
    #[no_mangle]
    extern "C" fn ez2_rec_status(_m: *const c_char) {}
    #[no_mangle]
    extern "C" fn ez2_get_chrome_bounds(_x: *mut i32, _y: *mut i32, _w: *mut i32, _h: *mut i32) -> i32 {
        0
    }
    #[no_mangle]
    extern "C" fn ez2_get_perm_flags(_ax: *mut i32, sc: *mut i32, _ch: *mut i32, _ff: *mut i32) {
        unsafe { *sc = 1 };
    }

    fn with_fake_home<F: FnOnce(&PathBuf)>(f: F) {
        let _g = TEST_HOME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let home = std::env::temp_dir().join(format!("ez2test-{}-{}", std::process::id(), random_hex(4)));
        fs::create_dir_all(home.join("Desktop/hisstw/recordings")).unwrap();
        *TEST_HOME.lock().unwrap_or_else(|e| e.into_inner()) = Some(home.to_string_lossy().to_string());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&home)));
        *TEST_HOME.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let _ = fs::remove_dir_all(&home);
        if let Err(e) = r {
            std::panic::resume_unwind(e);
        }
    }
    static TEST_HOME_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn allowed_root_rules() {
        with_fake_home(|home| {
            assert!(path_in_allowed_root("~/Desktop/hisstw/recordings").is_some());
            assert!(path_in_allowed_root("~/Desktop/hisstw/other/sub").is_some());
            assert!(path_in_allowed_root("/tmp/x").is_none());
            assert!(path_in_allowed_root("~/Desktop/hisstw/../evil").is_none());
            assert!(path_in_allowed_root("relative/dir").is_none());
            assert!(path_in_allowed_root(&format!("{}/Desktop/hisstwX", home.display())).is_none());
        });
    }

    #[test]
    fn upsert_backs_up_and_keeps_line_format() {
        with_fake_home(|home| {
            let dir = home.join("Desktop/hisstw/recordings");
            upsert_task_json(&dir, "a b", "tw", "example.com", "{\"status\":\"done\",\"q\":\"a b\",\"gl\":\"tw\",\"domain\":\"example.com\",\"recorded_at\":\"1\"}").unwrap();
            upsert_task_json(&dir, "c", "de", "example.com", "{\"status\":\"pending\",\"q\":\"c\",\"gl\":\"de\",\"domain\":\"example.com\"}").unwrap();
            upsert_task_json(&dir, "c", "de", "example.com", "{\"status\":\"done\",\"q\":\"c\",\"gl\":\"de\",\"domain\":\"example.com\"}").unwrap();
            let txt = fs::read_to_string(dir.join("index.json")).unwrap();
            let lines: Vec<&str> = txt.lines().collect();
            assert_eq!(lines[0], "[");
            assert_eq!(lines.len(), 4, "{}", txt); // [ + 2 objects + ]
            assert!(!txt.contains("pending"));
            let n_bak = fs::read_dir(dir.join("_backup")).unwrap().count();
            assert_eq!(n_bak, 2); // first write had nothing to back up
        });
    }

    #[test]
    fn upsert_keeps_error_history_and_drops_only_pending() {
        with_fake_home(|home| {
            let dir = home.join("Desktop/hisstw/recordings");
            upsert_task_json(&dir, "k", "tw", "example.com", "{\"status\":\"pending\",\"q\":\"k\",\"gl\":\"tw\",\"domain\":\"example.com\"}").unwrap();
            upsert_task_json(&dir, "k", "tw", "example.com", "{\"status\":\"error\",\"q\":\"k\",\"gl\":\"tw\",\"domain\":\"example.com\"}").unwrap();
            upsert_task_json(&dir, "k", "tw", "example.com", "{\"status\":\"pending\",\"q\":\"k\",\"gl\":\"tw\",\"domain\":\"example.com\"}").unwrap();
            upsert_task_json(&dir, "k", "tw", "example.com", "{\"status\":\"done\",\"q\":\"k\",\"gl\":\"tw\",\"domain\":\"example.com\"}").unwrap();
            let txt = fs::read_to_string(dir.join("index.json")).unwrap();
            assert!(!txt.contains("pending"), "{}", txt);
            assert!(txt.contains("\"status\":\"error\""), "{}", txt);
            assert!(txt.contains("\"status\":\"done\""), "{}", txt);
        });
    }

    #[test]
    fn upsert_refuses_unreadable_or_reformatted_index() {
        with_fake_home(|home| {
            let dir = home.join("Desktop/hisstw/recordings");
            fs::create_dir_all(&dir).unwrap();
            // pretty-printed JSON (not one object per line) must not be overwritten
            let pretty = "[\n  {\n    \"q\": \"old\",\n    \"gl\": \"tw\"\n  }\n]\n";
            fs::write(dir.join("index.json"), pretty).unwrap();
            let r = upsert_task_json(&dir, "n", "tw", "example.com", "{\"status\":\"done\",\"q\":\"n\",\"gl\":\"tw\"}");
            assert!(r.is_err());
            assert_eq!(fs::read_to_string(dir.join("index.json")).unwrap(), pretty);
            // a read error other than "missing" (here: index.json is a directory) stops too
            let dir2 = home.join("Desktop/hisstw/rec2");
            fs::create_dir_all(dir2.join("index.json")).unwrap();
            assert!(upsert_task_json(&dir2, "n", "tw", "example.com", "{\"q\":\"n\"}").is_err());
        });
    }

    #[test]
    fn cdp_rejects_oversize_frame_and_stays_broken() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            // small good frame, then a header announcing a 1 GiB payload
            c.write_all(&[0x81, 2, b'o', b'k']).unwrap();
            let mut big = vec![0x81u8, 127];
            big.extend_from_slice(&(1u64 << 30).to_be_bytes());
            c.write_all(&big).unwrap();
            c.write_all(&[0x81, 2, b'h', b'i']).unwrap();
            thread::sleep(Duration::from_millis(300));
        });
        let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut ws = CdpWs { stream, next_id: 1, broken: false };
        assert_eq!(ws.recv_text().as_deref(), Some("ok"));
        assert_eq!(ws.recv_text(), None);
        assert!(ws.broken);
        // even though bytes follow, a broken stream is never parsed again
        assert_eq!(ws.recv_text(), None);
        h.join().unwrap();
    }

    #[test]
    fn log_rotates_past_limit() {
        let dir = std::env::temp_dir().join(format!("ez2-logrot-{}", random_hex(4)));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("x.log");
        fs::write(&p, vec![b'a'; 100]).unwrap();
        rotate_log_if_big(&p, 1000);
        assert!(p.exists());
        rotate_log_if_big(&p, 50);
        assert!(!p.exists());
        assert_eq!(fs::read(dir.join("x.log.1")).unwrap().len(), 100);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn index_format_and_gl_validation() {
        assert!(index_line_format_ok("[]\n"));
        assert!(index_line_format_ok("[\n  {\"a\":1},\n  {\"b\":2}\n]\n"));
        assert!(!index_line_format_ok("[\n  {\n \"a\":1\n }\n]"));
        assert!(!index_line_format_ok("garbage"));
        assert_eq!(normalize_gl("UK").as_deref(), Some("gb"));
        assert_eq!(normalize_gl(" tw ").as_deref(), Some("tw"));
        assert_eq!(normalize_gl("t\"w"), None);
        assert_eq!(normalize_gl("usa"), None);
        assert_eq!(normalize_gl("t1"), None);
    }

    #[test]
    fn json_string_decoding_handles_all_escapes() {
        let r = "{\"result\":{\"value\":\"a\\tb\\u4e2d\\u6587\\ud83d\\ude00\\/\\\"x\\\\\"}}";
        assert_eq!(json_extract_value_str(r).as_deref(), Some("a\tb中文😀/\"x\\"));
        assert_eq!(extract_json_field_str("{\"t\":\"l1\\nl2\\t\\u00e9\"}", "t"), "l1 l2é");
        // lone surrogate → replacement char, not a panic
        assert_eq!(json_extract_value_str("\"value\":\"\\ud83dz\"").as_deref(), Some("\u{FFFD}z"));
        // unterminated string → None
        assert_eq!(json_extract_value_str("\"value\":\"abc"), None);
    }

    #[test]
    fn json_to_query_keeps_v2934_keys() {
        let q = json_to_query("{\"q\":\"a\\nb\",\"domain\":\"x.com\",\"hlMode\":\"manual\",\"hl\":\"ja\",\"overlay\":true,\"dailyCap\":50}");
        let p = parse_query(&q);
        assert_eq!(p.get("q").map(String::as_str), Some("a\nb"));
        assert_eq!(p.get("hlMode").map(String::as_str), Some("manual"));
        assert_eq!(p.get("hl").map(String::as_str), Some("ja"));
        assert_eq!(p.get("overlay").map(String::as_str), Some("true"));
        assert_eq!(p.get("dailyCap").map(String::as_str), Some("50"));
    }

    fn http(req: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle_http_client(s);
        });
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = c.read_to_string(&mut out);
        h.join().unwrap();
        out
    }

    #[test]
    fn http_api_is_locked_down() {
        with_fake_home(|_home| {
            let tok = api_token().to_string();
            // health: no wildcard CORS; wizard origin echoed
            let r = http("GET /health HTTP/1.1\r\nOrigin: https://evil.example\r\n\r\n");
            assert!(r.starts_with("HTTP/1.1 200"));
            assert!(!r.contains("Access-Control-Allow-Origin"));
            let r = http("GET /health HTTP/1.1\r\nOrigin: null\r\n\r\n");
            assert!(r.contains("Access-Control-Allow-Origin: null"));
            // v2.9.36 L13: a page learns only that the app is up, not the permissions
            assert!(!r.contains("\"screen\""), "{}", r);
            let r = http("GET /health HTTP/1.1\r\nHost: 127.0.0.1:19527\r\n\r\n");
            assert!(r.contains("\"screen\""), "{}", r);
            // DNS rebinding: a foreign Host name is refused
            let r = http("GET /health HTTP/1.1\r\nHost: rebind.evil.example:19527\r\n\r\n");
            assert!(r.starts_with("HTTP/1.1 403"), "{}", r);
            // GET /record refused
            let r = http("GET /record?q=x&domain=a.com HTTP/1.1\r\n\r\n");
            assert!(r.starts_with("HTTP/1.1 405"), "{}", r);
            // POST without token
            let r = http("POST /stop HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
            assert!(r.starts_with("HTTP/1.1 401"), "{}", r);
            // token but from a browser (Origin present)
            let r = http(&format!("POST /stop HTTP/1.1\r\nOrigin: null\r\nX-Ez2-Token: {}\r\nContent-Length: 0\r\n\r\n", tok));
            assert!(r.starts_with("HTTP/1.1 401"), "{}", r);
            // token, outDir outside root
            let body = "{\"q\":\"x\",\"domain\":\"a.com\",\"outDir\":\"/tmp/evil\"}";
            let r = http(&format!("POST /record HTTP/1.1\r\nX-Ez2-Token: {}\r\nContent-Length: {}\r\n\r\n{}", tok, body.len(), body));
            assert!(r.starts_with("HTTP/1.1 403"), "{}", r);
            // results outside root
            let r = http(&format!("GET /results?dir=/etc HTTP/1.1\r\nX-Ez2-Token: {}\r\n\r\n", tok));
            assert!(r.starts_with("HTTP/1.1 403"), "{}", r);
            let r = http(&format!("GET /results HTTP/1.1\r\nX-Ez2-Token: {}\r\n\r\n", tok));
            assert!(r.starts_with("HTTP/1.1 200"), "{}", r);
            // status: logs only with the token (M7)
            send_status("secret-keyword-log-line");
            let r = http("GET /status HTTP/1.1\r\nOrigin: null\r\n\r\n");
            assert!(r.contains("\"running\":") && !r.contains("secret-keyword"), "{}", r);
            let r = http(&format!("GET /status HTTP/1.1\r\nX-Ez2-Token: {}\r\n\r\n", tok));
            assert!(r.contains("secret-keyword"), "{}", r);
            // stop with token works
            let r = http(&format!("POST /stop HTTP/1.1\r\nX-Ez2-Token: {}\r\nContent-Length: 0\r\n\r\n", tok));
            assert!(r.starts_with("HTTP/1.1 200"), "{}", r);
            REC_CANCEL.store(false, Ordering::Relaxed);
        });
    }

    // v2.9.36 H1: every control character in a keyword / title round-trips as valid JSON.
    #[test]
    fn json_escape_control_chars_valid() {
        let nasty = "a\tb\u{8}c\u{c}d\u{1}e\u{1f}f\"g\\h\ni\rj\u{2028}k\u{7f}l";
        let row = format!("{{\"q\":\"{}\",\"page\":1}}", json_escape(nasty));
        assert!(json_valid(&row), "{}", row);
        assert!(!row.contains('\t'));
        let doc = format!("[\n  {}\n]\n", row);
        assert!(json_valid(&doc));
        assert!(!json_valid("{\"q\":\"a\tb\"}"));
        assert!(!json_valid("{\"q\":\"x\",}"));
        assert!(!json_valid("[\n  {\"a\":1},\n]"));
        assert!(json_valid("[]"));
        assert!(json_valid("{\"a\":[1,-2.5e3,true,false,null,{\"b\":\"\\u00e9\"}]}"));
    }

    #[test]
    fn clean_query_line_handles_tabs() {
        assert_eq!(clean_query_line("sliding door\tUS"), "sliding door | US");
        assert_eq!(clean_query_line("a\tb\tc"), "a b c");
        assert_eq!(clean_query_line("  x \u{1}  y | de "), "x y | de");
        assert_eq!(clean_query_line("kw | tw\tnote"), "kw | tw note");
        assert_eq!(clean_query_line("kw\tgb\t"), "kw | gb");
    }

    #[test]
    fn js_sq_is_safe() {
        let s = js_sq("a'b\\c\nd\u{2028}</script>\t");
        assert!(!s.contains('\n') && !s.contains('\t') && !s.contains("</"));
        assert!(s.contains("\\'") && s.contains("\\\\"));
    }

    // v2.9.36 H1: rows written by older versions with a raw Tab are repaired, not lost.
    #[test]
    fn repair_old_rows_with_raw_tab() {
        let old = "[\n  {\"q\":\"a\tb\",\"gl\":\"tw\"},\n  {\"q\":\"ok\",\"gl\":\"de\"}\n]\n";
        assert!(!json_valid(old));
        let (fixed, n) = repair_index_text(old);
        assert_eq!(n, 1);
        assert!(json_valid(&fixed), "{}", fixed);
        assert!(fixed.contains("\"a\\tb\""));
        with_fake_home(|home| {
            let dir = home.join("Desktop/hisstw/rec-repair");
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("index.json"), old).unwrap();
            upsert_task_json(&dir, "c\td", "us", "example.com", &format!("{{\"status\":\"done\",\"q\":\"{}\",\"gl\":\"us\"}}", json_escape("c\td"))).unwrap();
            let txt = fs::read_to_string(dir.join("index.json")).unwrap();
            assert!(json_valid(&txt), "{}", txt);
            assert_eq!(txt.matches("\"gl\":").count(), 3);
        });
    }

    // v2.9.36 H3/S1: recorder rows get a stable, unique id.
    #[test]
    fn token_compare_and_host_check() {
        assert!(ct_eq(b"abc123", b"abc123"));
        assert!(!ct_eq(b"abc123", b"abc124"));
        assert!(!ct_eq(b"abc", b"abc123"));
        assert!(host_ok(None));
        assert!(host_ok(Some("127.0.0.1:19527")));
        assert!(host_ok(Some("localhost:19527")));
        assert!(host_ok(Some("[::1]:19527")));
        assert!(!host_ok(Some("evil.example:19527")));
        assert!(!host_ok(Some("127.0.0.1.evil.example")));
    }

    #[test]
    fn page_ws_prefers_the_known_tab() {
        let json = r#"[{"type":"page","webSocketDebuggerUrl":"ws://127.0.0.1:9/devtools/page/AAA"},{"type":"page","webSocketDebuggerUrl":"ws://127.0.0.1:9/devtools/page/BBB"}]"#;
        assert_eq!(pick_page_ws(json, "/devtools/page/BBB").as_deref(), Some("/devtools/page/BBB"));
        // unknown or empty wish: first page as before
        let first = pick_page_ws(json, "").unwrap();
        assert!(first.contains("AAA"), "{}", first);
        let gone = pick_page_ws(json, "/devtools/page/ZZZ").unwrap();
        assert!(gone.contains("AAA"), "{}", gone);
    }

    #[test]
    fn now_parts_shape() {
        let (stamp, date, time, at) = now_parts();
        assert_eq!(date.len(), 10, "{}", date);
        assert_eq!(&date[4..5], "-");
        assert_eq!(time.len(), 8, "{}", time);
        assert!(stamp.chars().all(|c| c.is_ascii_digit() || c == '-' || c == '_'), "{}", stamp);
        assert!(at.starts_with(&date), "{} / {}", at, date);
    }

    #[test]
    fn backups_pruned_by_count_and_size() {
        let d = std::env::temp_dir().join(format!("ez2bk-{}-{}", std::process::id(), random_hex(4)));
        fs::create_dir_all(&d).unwrap();
        for i in 0..30 {
            fs::write(d.join(format!("index-2026{:04}.json", i)), vec![b'x'; 100]).unwrap();
        }
        fs::write(d.join("keep-me.txt"), "other file").unwrap();
        // count: keep 25, but never fewer than 5
        prune_backups(&d, 25, u64::MAX, u64::MAX, 5);
        let n = |d: &Path| fs::read_dir(d).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("index-")).count();
        assert_eq!(n(&d), 25);
        assert!(d.join("index-20260029.json").exists(), "newest kept");
        assert!(!d.join("index-20260000.json").exists(), "oldest dropped");
        // size: 100 bytes each, cap 1000 → 10 newest, min keep 12 wins
        prune_backups(&d, 300, 1000, u64::MAX, 12);
        assert_eq!(n(&d), 12);
        assert!(d.join("keep-me.txt").exists(), "only our own copies are touched");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn rows_get_stable_ids() {
        let a = with_row_id("{\"status\":\"done\"}");
        let b = with_row_id("{\"status\":\"done\"}");
        assert!(a.starts_with("{\"id\":\"r") && json_valid(&a), "{}", a);
        assert_ne!(a, b);
        assert_eq!(with_row_id(&a), a);
        assert_eq!(with_row_id("{}").matches("\"id\"").count(), 1);
    }
}
