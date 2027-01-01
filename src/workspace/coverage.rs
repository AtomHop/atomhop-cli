//! Data-only releases. The trusted manifest selects four immutable blobs.
//! No list can inject policy, code, upstream URLs or a partial revision.
use crate::{
    config::Decision,
    state::{State, epoch},
    target::Target,
};
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    net::IpAddr,
    path::Path,
    sync::{Arc, RwLock},
};
const NAMES: [&str; 4] = ["gfw", "proxy", "telegramcidr", "tld-not-cn"];
const CACHE: &str = "verified-coverage.json";
const MANIFEST: &str =
    "https://raw.githubusercontent.com/AtomHop/atomhop-cli/main/src/workspace/manifest.json";
#[derive(Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Minimal,
    #[default]
    Balanced,
    Extended,
    Full,
}

#[derive(Default)]
struct Domains {
    suffix: HashSet<String>,
    exact: HashSet<String>,
}
impl Domains {
    fn covers(&self, mut h: &str) -> bool {
        loop {
            if self.suffix.contains(h) {
                return true;
            }
            let Some((_, tail)) = h.split_once('.') else {
                return false;
            };
            h = tail;
        }
    }
    fn matches(&self, h: &str) -> bool {
        self.exact.contains(h) || self.covers(h)
    }
    fn parse(list: &[String]) -> Result<Self> {
        let mut d = Self::default();
        for line in list {
            let x = line.strip_prefix("+.").unwrap_or(line);
            ensure!(
                x.len() <= 253
                    && x.split('.').all(|part| !part.is_empty()
                        && part.len() <= 63
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))),
                "Malformed domain"
            );
            if x != line {
                d.suffix.insert(x.to_ascii_lowercase());
            } else {
                d.exact.insert(x.to_ascii_lowercase());
            }
        }
        Ok(d)
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u64,
    commit: String,
    sha256: [String; 4],
}
#[derive(Serialize, Deserialize)]
struct Bundle {
    manifest: Manifest,
    files: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    payload: Vec<String>,
}
pub struct Policy {
    version: u64,
    min: Domains,
    base: Domains,
    extended: Domains,
    telegram: Vec<IpNet>,
}
pub type Live = Arc<RwLock<Arc<Policy>>>;
pub(crate) fn local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(x) => {
            x.is_private()
                || x.is_link_local()
                || x.is_loopback()
                || x.is_unspecified()
                || x.is_multicast()
                || x.is_broadcast()
        }
        IpAddr::V6(x) => {
            x.is_loopback()
                || x.is_unicast_link_local()
                || x.is_unique_local()
                || x.is_unspecified()
                || x.is_multicast()
        }
    }
}
impl Policy {
    fn validate(bundle: &Bundle) -> Result<Self> {
        let m = &bundle.manifest;
        ensure!(bundle.files.len() == 4, "Incomplete coverage");
        let mut rows = vec![];
        for (text, hash) in bundle.files.iter().zip(&m.sha256) {
            ensure!(
                text.len() <= 4 * 1024 * 1024 && format!("{:x}", Sha256::digest(text)) == *hash,
                "Invalid coverage checksum"
            );
            let list: List = serde_yaml_ng::from_str(text)?;
            ensure!(!list.payload.is_empty(), "Empty coverage list");
            rows.push(list.payload);
        }
        let min = Domains::parse(&rows[0])?;
        let base = Domains::parse(&rows[1])?;
        ensure!(
            min.suffix.iter().all(|h| base.covers(h)) && min.exact.iter().all(|h| base.matches(h)),
            "Non-monotonic coverage"
        );
        let telegram = rows[2]
            .iter()
            .map(|r| r.parse::<IpNet>())
            .collect::<Result<Vec<_>, _>>()?;
        ensure!(
            telegram
                .iter()
                .all(|n| n.prefix_len() >= 8 && !local(n.addr()) && n.addr() == n.network()),
            "Invalid network"
        );
        let extended = Domains::parse(&rows[3])?;
        ensure!(
            extended.exact.is_empty() && extended.suffix.iter().all(|s| !s.contains('.')),
            "Invalid TLD list"
        );
        Ok(Self {
            version: m.version,
            min,
            base,
            telegram,
            extended,
        })
    }
    pub fn decide(&self, level: Level, dedicated: bool, target: &Target) -> Decision {
        let h = target.host.trim_end_matches('.');
        let ip = h.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        if ip.is_some_and(local)
            || h == "localhost"
            || h.ends_with(".localhost")
            || h.ends_with(".local")
        {
            return Decision::Direct;
        }
        let proxy = dedicated
            || level == Level::Full
            || match ip {
                Some(ip) => {
                    level != Level::Minimal && self.telegram.iter().any(|n| n.contains(&ip))
                }
                None if level == Level::Minimal => self.min.matches(h),
                None => {
                    self.base.matches(h) || (level == Level::Extended && self.extended.matches(h))
                }
            };
        if proxy {
            Decision::Group
        } else {
            Decision::Direct
        }
    }
    pub fn matches(&self, level: Level, host: &str) -> Result<bool> {
        Ok(self.decide(level, false, &Target::new(host, 443)?) == Decision::Group)
    }
    pub fn open(state: &State, root: &Path) -> Result<Live> {
        let manifest: Manifest = serde_json::from_str(include_str!("manifest.json"))?;
        if let Ok(Some(cache)) = state.load_limit::<Bundle>(CACHE, 24 * 1024 * 1024)
            && cache.manifest.version > manifest.version
            && let Ok(r) = Self::validate(&cache)
        {
            return Ok(Arc::new(RwLock::new(Arc::new(r))));
        }
        let files = NAMES
            .iter()
            .map(|n| std::fs::read_to_string(root.join(format!("{n}.txt"))))
            .collect::<Result<_, _>>()
            .context("Offline coverage data missing")?;
        Ok(Arc::new(RwLock::new(Arc::new(Self::validate(&Bundle {
            manifest,
            files,
        })?))))
    }
    pub async fn refresh(state: &State, live: &Live) -> Result<()> {
        async fn get(url: &str) -> Result<String> {
            let bytes =
                crate::config::import::request(url.as_bytes(), reqwest::Client::builder(), false)
                    .await?;
            Ok(String::from_utf8(bytes)?)
        }
        let manifest: Manifest = serde_json::from_str(&get(MANIFEST).await?)?;
        if manifest.version > live.read().unwrap().version {
            let id = &manifest.commit;
            ensure!(
                id.len() == 40 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "Invalid revision"
            );
            let mut files = Vec::new();
            for n in NAMES {
                files.push(
                    get(&format!(
                        "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/{id}/{n}.txt"
                    ))
                    .await?,
                );
            }
            let b = Bundle { manifest, files };
            let next = Self::validate(&b)?;
            state.save(CACHE, &b)?;
            *live.write().unwrap() = Arc::new(next);
        }
        state.save("coverage-check.json", &epoch())
    }
    pub async fn updates(state: State, live: Live) {
        use tokio::time::{Duration, sleep};
        loop {
            let last = state
                .load::<u64>("coverage-check.json")
                .ok()
                .flatten()
                .unwrap_or(0);
            let wait = 86400u64.saturating_sub(epoch().saturating_sub(last));
            sleep(Duration::from_secs(wait)).await;
            if Self::refresh(&state, &live).await.is_err() {
                sleep(Duration::from_secs(3600)).await
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn fixture() -> Live {
    let files = [
        "+.github.com",
        "+.github.com, '+.npmjs.org', 'exact.test'",
        "149.154.160.0/20",
        "+.io",
    ]
    .map(|s| format!("payload: [{s}]\n"));
    let sha256 = files.clone().map(|s| format!("{:x}", Sha256::digest(s)));
    let bundle = Bundle {
        files: files.into(),
        manifest: Manifest {
            version: 1,
            commit: String::new(),
            sha256,
        },
    };
    Arc::new(RwLock::new(Arc::new(Policy::validate(&bundle).unwrap())))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires the desktop resource directory"]
    fn offline_release_matrix() {
        let dir = std::env::var("ATOMHOP_COVERAGE_DIR").unwrap();
        let state = crate::state::tests::Scratch::new();
        let data = Policy::open(&state.0, Path::new(&dir)).unwrap();
        let p = data.read().unwrap();
        for (i, l) in [
            Level::Minimal,
            Level::Balanced,
            Level::Extended,
            Level::Full,
        ]
        .into_iter()
        .enumerate()
        {
            for (host, start) in [
                ("github.com", 0),
                ("registry.npmjs.org", 1),
                ("149.154.167.51", 1),
                ("atomhop.io", 2),
                ("example.com", 3),
                ("192.168.0.1", 4),
                ("fe80::1", 4),
            ] {
                assert_eq!(p.matches(l, host).unwrap(), i >= start, "{host} at {l:?}")
            }
        }
        println!("Verified the four offline lists and coverage boundaries");
    }
    #[test]
    fn four_levels_and_local_exceptions() {
        let live = fixture();
        let p = live.read().unwrap();
        for (i, l) in [
            Level::Minimal,
            Level::Balanced,
            Level::Extended,
            Level::Full,
        ]
        .into_iter()
        .enumerate()
        {
            for (host, first) in [
                ("GitHub.Com.", 0),
                ("www.github.com", 0),
                ("registry.npmjs.org", 1),
                ("149.154.167.51", 1),
                ("::ffff:149.154.167.51", 1),
                ("exact.test", 1),
                ("atomhop.io", 2),
                ("example.com", 3),
                ("badgithub.com", 3),
                ("child.exact.test", 3),
                ("8.8.8.8", 3),
                ("::1", 4),
                ("::ffff:10.2.3.4", 4),
                ("fe80::80", 4),
                ("fd00::1234", 4),
                ("169.254.169.254", 4),
                ("127.0.0.3", 4),
                ("printer.local", 4),
            ] {
                assert_eq!(p.matches(l, host).unwrap(), i >= first, "{host} at {l:?}");
                assert_eq!(
                    p.decide(l, true, &Target::new(host, 22).unwrap()) == Decision::Group,
                    first < 4
                );
            }
        }
    }
    #[test]
    fn incomplete_corrupt_and_narrower_updates_are_rejected() {
        let files = ["+.example.org", "example.org", "149.154.160.0/20", "+.io"]
            .map(|s| format!("payload: [{s}]\n"));
        let sha256 = files.clone().map(|s| format!("{:x}", Sha256::digest(s)));
        let mut b = Bundle {
            files: files.into(),
            manifest: Manifest {
                version: 2,
                commit: String::new(),
                sha256,
            },
        };
        assert!(Policy::validate(&b).is_err());
        b.files[1] = b.files[0].clone();
        assert!(Policy::validate(&b).is_err());
        b.manifest.sha256[1] = b.manifest.sha256[0].clone();
        assert!(Policy::validate(&b).is_ok());
        b.files.pop();
        assert!(Policy::validate(&b).is_err());
    }
}
