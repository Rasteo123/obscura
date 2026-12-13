//! Small, opt-in first-party script cache for a single persistent profile.
//!
//! Only script bytes and freshness metadata are persisted. A cache hit must
//! never replay response headers (in particular Set-Cookie) or a redirect.
use crate::client::{RequestCredentials, RequestMode, ResourceRequest, ResourceType, Response};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

const NAME: &str = "script-cache-v1.json";
const MAX_ENTRIES: usize = 40;
const MAX_BODY: usize = 384 * 1024;
const MAX_FILE: u64 = (MAX_ENTRIES * (MAX_BODY / 3 * 4 + 512)) as u64;
const HOUR: u64 = 3600;
const VERSIONED: u64 = 48 * HOUR;

fn now_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

fn is_hash(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub(crate) struct ScriptKey {
    digest: String,
    versioned: bool,
}

impl ScriptKey {
    pub(crate) fn for_request(url: &Url, request: &ResourceRequest) -> Option<Self> {
        if request.resource_type != ResourceType::Script
            || request.mode != RequestMode::NoCors
            || request.credentials != RequestCredentials::Include
            || request.initiator.as_ref()?.origin() != url.origin()
            || request
                .referrer
                .as_ref()
                .is_some_and(|r| r.origin() != url.origin())
            || !url.username().is_empty()
            || url.password().is_some()
            || !url.path().ends_with(".js")
            || url.as_str().len() > 2048
        {
            return None;
        }
        // A service route ending in .js can produce a fresh, per-page
        // response. Limit this opt-in to root files and static asset trees.
        let path = url.path().strip_prefix('/')?;
        if path.contains('/')
            && !["assets/", "js/", "static/", "scripts/", "dist/"]
                .iter()
                .any(|prefix| path.starts_with(prefix))
        {
            return None;
        }
        // Never put arbitrary query strings (for instance access tokens) in the cache.
        let mut versioned = url.path().split(['/', '.', '-']).any(is_hash);
        if let Some(query) = url.query() {
            let version = match query.split_once('=') {
                Some(("v" | "ver" | "rev" | "version", value)) => value,
                Some(("ts" | "_", value)) if value.bytes().all(|b| b.is_ascii_digit()) => value,
                None if is_hash(query) || query.bytes().all(|b| b.is_ascii_digit()) => query,
                _ => return None,
            };
            if version.is_empty()
                || version.len() > 64
                || !version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                return None;
            }
            versioned = true;
        }
        let mut normalized = url.clone();
        normalized.set_fragment(None);
        Some(Self {
            digest: format!("{:x}", Sha256::digest(normalized.as_str().as_bytes())),
            versioned,
        })
    }

    fn max_age(&self) -> u64 {
        if self.versioned {
            VERSIONED
        } else {
            HOUR
        }
    }
}

fn http_date(value: &str) -> Option<u64> {
    httpdate::parse_http_date(value)
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn lifetime(response: &Response, now: u64, delay: Duration) -> Option<Duration> {
    if response.status != 200
        || !response.redirected_from.is_empty()
        || response.body.is_empty()
        || response.body.len() > MAX_BODY
        || response.header("content-range").is_some()
        || response.header("vary").is_some_and(|v| {
            v.split(',')
                .any(|h| !h.trim().eq_ignore_ascii_case("accept-encoding"))
        })
        || response
            .header("pragma")
            .is_some_and(|v| v.to_ascii_lowercase().contains("no-cache"))
    {
        return None;
    }
    let mut parts = response.content_type()?.split(';').map(str::trim);
    if !matches!(
        parts.next()?.to_ascii_lowercase().as_str(),
        "application/javascript" | "text/javascript" | "application/x-javascript"
    ) || parts.any(|p| {
        !matches!(
            p.to_ascii_lowercase().replace([' ', '"'], "").as_str(),
            "" | "charset=utf-8" | "charset=utf8"
        )
    }) || std::str::from_utf8(&response.body).is_err()
    {
        return None;
    }
    let mut max_age = None;
    for directive in response.header("cache-control").unwrap_or("").split(',') {
        let (key, value) = directive.split_once('=').unwrap_or((directive, ""));
        match key.trim().to_ascii_lowercase().as_str() {
            "no-cache" | "no-store" | "private" => return None,
            "max-age" => {
                let v = value.trim();
                let v = v
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(v);
                if max_age.is_some() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                max_age = Some(v.parse::<u64>().ok()?);
            }
            _ => {}
        }
    }
    let date = match response.header("date") {
        Some(d) => http_date(d)?,
        None => now,
    };
    let age = response.header("age").unwrap_or("0").parse::<u64>().ok()?;
    let elapsed = Duration::from_secs(age)
        .checked_add(delay)?
        .max(Duration::from_secs(now.saturating_sub(date)));
    let ttl = if let Some(seconds) = max_age {
        seconds
    } else if let Some(expires) = response.header("expires") {
        http_date(expires)?.checked_sub(date)?
    } else {
        date.checked_sub(http_date(response.header("last-modified")?)?)? / 10
    };
    Duration::from_secs(ttl)
        .checked_sub(elapsed)
        .filter(|d| !d.is_zero())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    start: u64,
    end: u64,
    #[serde(serialize_with = "encode", deserialize_with = "decode")]
    body: Vec<u8>,
    checksum: String,
}

fn encode<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&STANDARD.encode(bytes))
}

fn decode<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    let encoded = String::deserialize(d)?;
    if encoded.len() > MAX_BODY / 3 * 4 {
        return Err(serde::de::Error::custom("script too large"));
    }
    STANDARD.decode(encoded).map_err(serde::de::Error::custom)
}

impl Entry {
    fn checksum(&self, path: &Path, key: &str) -> String {
        let mut hash = Sha256::new();
        hash.update(path.as_os_str().as_encoded_bytes());
        hash.update(key.as_bytes());
        hash.update(self.start.to_le_bytes());
        hash.update(self.end.to_le_bytes());
        hash.update(&self.body);
        format!("{:x}", hash.finalize())
    }

    fn fresh(&self, now: u64) -> bool {
        self.start <= now && now < self.end && self.end - self.start <= VERSIONED * 1000
    }

    fn response(&self, url: &Url) -> Response {
        Response {
            url: url.clone(),
            status: 200,
            body: self.body.clone(),
            headers: [(
                "content-type".into(),
                "application/javascript; charset=utf-8".into(),
            )]
            .into(),
            redirected_from: Vec::new(),
        }
    }
}

#[derive(Default)]
pub(crate) struct ProfileScripts {
    file: Option<PathBuf>,
    entries: BTreeMap<String, Entry>,
    dirty: bool,
}

fn regular(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    meta.file_type().is_file()
}

impl ProfileScripts {
    pub(crate) fn load(dir: &Path) -> Self {
        // Bind entries to the resolved profile even if two processes both
        // use --storage-dir . from different working directories.
        let Ok(dir) = std::path::absolute(dir) else {
            return Self::default();
        };
        let file = dir.join(NAME);
        let mut cache = Self {
            file: Some(file.clone()),
            ..Self::default()
        };
        let Some(now) = now_ms() else { return cache };
        let Ok(meta) = file.symlink_metadata() else {
            return cache;
        };
        if !regular(&meta) || meta.len() > MAX_FILE {
            return cache;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return cache;
            }
        }
        let Ok(source) = fs::File::open(&file) else {
            return cache;
        };
        let mut data = Vec::new();
        if source.take(MAX_FILE + 1).read_to_end(&mut data).is_err() || data.len() as u64 > MAX_FILE
        {
            return cache;
        }
        let Ok(entries) = serde_json::from_slice::<BTreeMap<String, Entry>>(&data) else {
            return cache;
        };
        if entries.len() > MAX_ENTRIES {
            return cache;
        }
        for (key, entry) in entries {
            if key.len() == 64
                && entry.fresh(now)
                && !entry.body.is_empty()
                && entry.body.len() <= MAX_BODY
                && entry.checksum(&file, &key) == entry.checksum
            {
                cache.entries.insert(key, entry);
            } else {
                cache.dirty = true;
            }
        }
        cache
    }

    pub(crate) fn get(&mut self, key: &ScriptKey, url: &Url, limit: usize) -> Option<Response> {
        let now = now_ms()?;
        let entry = self.entries.get(&key.digest)?;
        if !entry.fresh(now) || entry.end - entry.start > key.max_age() * 1000 {
            self.entries.remove(&key.digest);
            self.dirty = true;
            return None;
        }
        (entry.body.len() <= limit).then(|| entry.response(url))
    }

    pub(crate) fn insert(
        &mut self,
        key: &ScriptKey,
        response: &Response,
        delay: Duration,
    ) -> Option<Response> {
        let file = self.file.as_ref()?;
        let now = now_ms()?;
        let ttl = lifetime(response, now / 1000, delay)?.min(Duration::from_secs(key.max_age()));
        let end = now.checked_add(ttl.as_millis().try_into().ok()?)?;
        if end <= now {
            return None;
        }
        let mut entry = Entry {
            start: now,
            end,
            body: response.body.clone(),
            checksum: String::new(),
        };
        entry.checksum = entry.checksum(file, &key.digest);
        self.entries.retain(|_, e| e.fresh(now));
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&key.digest) {
            let evict = self.entries.iter().min_by_key(|(_, e)| e.end)?.0.clone();
            self.entries.remove(&evict);
        }
        self.entries.insert(key.digest.clone(), entry);
        self.dirty = true;
        self.get(key, &response.url, MAX_BODY)
    }

    pub(crate) fn save(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        let Some(path) = &self.file else {
            return Ok(());
        };
        if let Ok(meta) = path.symlink_metadata() {
            if !regular(&meta) {
                return Err(io::Error::other("unsafe script cache file"));
            }
        }
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::other("missing profile directory"))?;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir)?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        {
            let mut writer = io::BufWriter::new(tmp.as_file_mut());
            serde_json::to_writer(&mut writer, &self.entries)?;
            writer.flush()?;
        }
        tmp.as_file().sync_all()?;
        tmp.persist(path).map_err(|e| e.error)?;
        self.dirty = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn sample(path: &str) -> (ScriptKey, Response) {
        let page = Url::parse("https://example.test/page").unwrap();
        let url = page.join(path).unwrap();
        let request = ResourceRequest::subresource(ResourceType::Script, &page);
        let key = ScriptKey::for_request(&url, &request).unwrap();
        let response = Response {
            url,
            status: 200,
            body: b"window.example=true".to_vec(),
            headers: HashMap::from([
                (
                    "content-type".into(),
                    "text/javascript; charset=utf-8".into(),
                ),
                ("cache-control".into(), "max-age=604800".into()),
            ]),
            redirected_from: vec![],
        };
        (key, response)
    }

    #[test]
    fn ambiguous_query_parameters_do_not_extend_script_lifetime() {
        let page = Url::parse("https://example.test/book").unwrap();
        let req = ResourceRequest::subresource(ResourceType::Script, &page);
        for query in ["debug", "=debug", "v=1&debug", "ts=debug", "_=debug"] {
            let url = page.join(&format!("/js/app.js?{query}")).unwrap();
            assert!(ScriptKey::for_request(&url, &req).is_none(), "{query}");
        }
        for query in [
            "17000000",
            "deadbeef",
            "v=release-1",
            "rev=1.2",
            "ts=1234",
            "_=1234",
        ] {
            let (key, _) = sample(&format!("/js/app.js?{query}"));
            assert_eq!(key.max_age(), VERSIONED, "{query}");
        }
    }

    #[test]
    fn a_relative_profile_resolves_to_its_absolute_directory() {
        let root = std::env::current_dir().unwrap();
        let temp = tempfile::tempdir_in(&root).unwrap();
        let relative = temp.path().strip_prefix(&root).unwrap();
        let mut writer = ProfileScripts::load(relative);
        let (key, response) = sample("/script.js");
        writer.insert(&key, &response, Duration::ZERO).unwrap();
        writer.save().unwrap();
        let mut reader = ProfileScripts::load(temp.path());
        assert_eq!(
            reader.get(&key, &response.url, MAX_BODY).unwrap().body,
            response.body
        );
    }

    #[test]
    fn original_deadlines_are_capped_by_version_and_server_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let mut scripts = ProfileScripts::load(dir.path());
        for (path, limit) in [
            ("/app.js", 3600),
            ("/app.js?v=2", 172800),
            ("/static/0123abcd/app.js", 172800),
            ("/store.js?17000000", 172800),
        ] {
            let (key, mut response) = sample(path);
            scripts.insert(&key, &response, Duration::ZERO).unwrap();
            let entry = &scripts.entries[&key.digest];
            assert_eq!(entry.end - entry.start, limit * 1000);
            response
                .headers
                .insert("cache-control".into(), "max-age=30".into());
            response.headers.insert("age".into(), "12".into());
            scripts.insert(&key, &response, Duration::ZERO).unwrap();
            let entry = &scripts.entries[&key.digest];
            assert_eq!(entry.end - entry.start, 18000);
            assert!(!entry.fresh(entry.end));
            assert!(!entry.fresh(entry.start - 1));
            let original = entry.end;
            scripts.save().unwrap();
            let restored = ProfileScripts::load(dir.path());
            assert_eq!(restored.entries[&key.digest].end, original);
        }
    }

    #[test]
    fn invalid_bodies_metadata_and_redirects_do_not_enter_a_profile() {
        let dir = tempfile::tempdir().unwrap();
        let mut scripts = ProfileScripts::load(dir.path());
        let (key, mut response) = sample("/app.js");
        let body = response.body.clone();
        response.body = vec![b'a'; MAX_BODY + 1];
        assert!(scripts.insert(&key, &response, Duration::ZERO).is_none());
        response.body = body;
        response.status = 429;
        assert!(scripts.insert(&key, &response, Duration::ZERO).is_none());
        response.status = 200;
        response.redirected_from.push(response.url.clone());
        assert!(scripts.insert(&key, &response, Duration::ZERO).is_none());
        response.redirected_from.clear();
        response
            .headers
            .insert("content-type".into(), "text/html".into());
        assert!(scripts.insert(&key, &response, Duration::ZERO).is_none());
        let page = Url::parse("https://example.test/page").unwrap();
        for path in [
            "/app.js?token=sample",
            "/file.json",
            "/site/challenge.js",
            "/api/status.js",
            "https://other.test/library.js",
        ] {
            let req = ResourceRequest::subresource(ResourceType::Script, &page);
            assert!(ScriptKey::for_request(&page.join(path).unwrap(), &req).is_none());
        }
    }

    #[test]
    fn snapshot_is_bounded_and_damage_is_an_individual_miss() {
        let dir = tempfile::tempdir().unwrap();
        let mut cache = ProfileScripts::load(dir.path());
        for n in 0..45 {
            let (key, response) = sample(&format!("/file-{n}.js"));
            cache.insert(&key, &response, Duration::ZERO).unwrap();
        }
        assert_eq!(cache.entries.len(), 40);
        let first = cache.entries.values_mut().next().unwrap();
        first.body[0] = b'!';
        cache.save().unwrap();
        assert_eq!(ProfileScripts::load(dir.path()).entries.len(), 39);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(dir.path().join(NAME))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o077,
                0
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn does_not_read_or_write_through_a_cache_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("unrelated");
        fs::write(&target, "other").unwrap();
        std::os::unix::fs::symlink(&target, dir.path().join(NAME)).unwrap();
        let mut cache = ProfileScripts::load(dir.path());
        let (key, response) = sample("/file.js");
        cache.insert(&key, &response, Duration::ZERO).unwrap();
        assert!(cache.save().is_err());
        assert_eq!(fs::read_to_string(target).unwrap(), "other");
    }
}
