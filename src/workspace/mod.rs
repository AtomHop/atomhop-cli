//! Shared server library and route membership. Only the sanitized snapshot
//! crosses the desktop boundary. The original URL is never stored.
pub mod coverage;
use crate::{
    config::{Node, Skipped, import},
    state::State,
};
use anyhow::{Context, Result, bail, ensure};
pub use coverage::Level;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

const FILE: &str = "workspace.json";
const LIMIT: u64 = 32 * 1024 * 1024;
pub const SYSTEM: &str = "system";

#[derive(Clone, Serialize, Deserialize)]
struct Server {
    id: String,
    key: String,
    sources: BTreeMap<String, String>,
    raw: Value,
}
impl Server {
    fn node(&self) -> Result<Node> {
        let mut n = Node::parse(1, &serde_yaml_ng::to_value(&self.raw)?)
            .map_err(|_| anyhow::anyhow!("Invalid saved server"))?;
        n.name = self.id.clone();
        Ok(n)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Library {
    version: u8,
    salt: String,
    servers: Vec<Server>,
    removed: BTreeSet<(String, String)>,
    // A removed server has no raw fields from which to rebuild its old hash.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    removed_v1: BTreeSet<(String, String)>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    removed_v2: BTreeSet<(String, String)>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    removed_v3: BTreeSet<(String, String)>,
    // An absent agent inherits. A present empty group is deliberately blocked.
    groups: BTreeMap<String, Vec<String>>,
    pub level: Level,
    #[serde(skip)]
    pub warp: bool,
}
impl Default for Library {
    fn default() -> Self {
        Self {
            version: 4,
            salt: Uuid::new_v4().to_string(),
            servers: vec![],
            removed: BTreeSet::new(),
            removed_v1: BTreeSet::new(),
            removed_v2: BTreeSet::new(),
            removed_v3: BTreeSet::new(),
            groups: BTreeMap::from([(SYSTEM.into(), vec![])]),
            level: Level::Balanced,
            warp: false,
        }
    }
}
#[derive(Serialize, Default)]
pub struct Report {
    pub skip_cert_verify: usize,
    pub added: usize,
    pub duplicate: usize,
    pub changed: usize,
    pub deleted: usize,
    pub skipped: usize,
    pub skip_reasons: Vec<Skipped>,
}
fn label(name: &str) -> bool {
    !name.trim().is_empty()
        && name.len() <= 240
        && !name.chars().any(char::is_control)
        && !name.contains("://")
        && !name.contains('?')
}
fn key(n: &Node, salt: &str) -> String {
    // Use the parsed values so default flags, host case, port notation,
    // field order and YAML quoting do not change identity.
    let mut v = json!([
        salt,
        n.kind,
        n.addr.host.trim_end_matches('.'),
        n.addr.port,
        n.family,
        n.password,
        n.uuid,
        n.tls,
        n.sni.to_ascii_lowercase(),
        n.pin,
        n.alpn,
        n.udp,
        n.ws.as_ref().map(|w| (&w.path, &w.headers)),
        n.reality.as_ref().map(|r| (r.public, r.short)),
        n.vision,
        n.xudp,
        n.salamander,
        n.ports,
        n.hop_interval,
        n.cipher,
        n.client_hello
    ]);
    if n.tuning != Default::default() {
        v.as_array_mut().unwrap().push(json!(n.tuning));
    }
    if n.skip_cert_verify {
        v.as_array_mut().unwrap().push(json!("skip-cert-verify"));
    }
    format!("{:x}", Sha256::digest(v.to_string()))
}
impl Library {
    pub fn open(state: &State) -> Result<Self> {
        if let Some(mut lib) = state.load_limit::<Self>(FILE, LIMIT)? {
            ensure!(
                matches!(lib.version, 1..=4) && lib.groups.contains_key(SYSTEM),
                "Unsupported workspace"
            );
            lib.validate()?;
            if lib.version < 4 {
                lib.migrate()?;
                lib.validate()?;
            }
            return Ok(lib);
        }
        let mut lib = Self::default();
        if state.path(import::PROFILE).try_exists()? {
            lib.merge(&state.read_profile()?, "Previous import", false)?;
            // A legacy per-process profile is never silently promoted to system-wide access.
            lib.save(state)?;
        }
        Ok(lib)
    }
    fn validate(&self) -> Result<()> {
        ensure!(self.servers.len() <= 4096, "Too many saved servers");
        let mut identities = BTreeSet::new();
        for server in &self.servers {
            ensure!(
                Uuid::parse_str(&server.id).is_ok()
                    && identities.insert(&server.id)
                    && !server.sources.is_empty()
                    && server.sources.iter().all(|(s, n)| label(s) && label(n)),
                "Invalid saved server"
            );
        }
        for (id, ids) in &self.groups {
            ensure!(
                !id.is_empty()
                    && id.len() <= 150
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                    && ids.iter().all(|k| identities.contains(k))
                    && ids.iter().collect::<BTreeSet<_>>().len() == ids.len(),
                "Invalid saved group"
            );
        }
        if self.version < 4 {
            for s in &self.servers {
                let n = Node::previous(&serde_yaml_ng::to_value(&s.raw)?, self.version)?;
                ensure!(s.key == key(&n, &self.salt), "Server identity mismatch");
            }
        } else {
            self.nodes()?;
        }
        Ok(())
    }
    // Validate the old file first. Persist migration only on the next normal save.
    fn migrate(&mut self) -> Result<()> {
        if self.version == 1 {
            self.removed_v1.append(&mut self.removed);
        } else if self.version == 2 {
            self.removed_v2.append(&mut self.removed);
        } else {
            self.removed_v3.append(&mut self.removed);
        }
        let mut known = HashMap::<String, usize>::new();
        let mut redirects = HashMap::new();
        for mut s in std::mem::take(&mut self.servers) {
            s.key = key(&s.node()?, &self.salt);
            if let Some(&idx) = known.get(&s.key) {
                let first = &mut self.servers[idx];
                redirects.insert(s.id, first.id.clone());
                for (source, label) in s.sources {
                    first.sources.entry(source).or_insert(label);
                }
            } else {
                known.insert(s.key.clone(), self.servers.len());
                self.servers.push(s);
            }
        }
        for members in self.groups.values_mut() {
            let mut seen = BTreeSet::new();
            members.retain_mut(|id| {
                if let Some(new) = redirects.get(id) {
                    id.clone_from(new);
                }
                seen.insert(id.clone())
            });
        }
        self.version = 4;
        Ok(())
    }
    pub fn save(&self, state: &State) -> Result<()> {
        ensure!(
            serde_json::to_vec(self)?.len() <= LIMIT as usize,
            "Server library is full"
        );
        state.save(FILE, self)
    }
    pub fn nodes(&self) -> Result<Vec<Node>> {
        self.servers
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let mut n = s.node()?;
                n.index = i + 1;
                ensure!(s.key == key(&n, &self.salt), "Server identity mismatch");
                Ok(n)
            })
            .collect()
    }
    pub fn groups(&self) -> &BTreeMap<String, Vec<String>> {
        &self.groups
    }
    pub fn empty(&self) -> Vec<&str> {
        self.groups
            .iter()
            .filter(|(_, m)| m.is_empty())
            .map(|(g, _)| g.as_str())
            .collect()
    }
    pub fn snapshot(&self) -> Value {
        let servers:Vec<_>=self.servers.iter().map(|s|{
            let (source,name)=s.sources.first_key_value().expect("server origin");
            json!({"id":s.id,"name":name,"source":source,"sources":s.sources.keys().collect::<Vec<_>>(),"kind":s.raw["type"]})
        }).collect();
        json!({"servers":servers,"groups":self.groups,"level":self.level,"warp":self.warp})
    }
    pub fn merge(&mut self, input: &[u8], source: &str, restore: bool) -> Result<Report> {
        self.merge_source(input, source, restore, false)
    }
    fn merge_source(
        &mut self,
        input: &[u8],
        source: &str,
        restore: bool,
        remote: bool,
    ) -> Result<Report> {
        let source = source.trim();
        ensure!(label(source), "Use a short group name without a URL");
        let mut next = self.clone();
        let mut known: HashMap<_, _> = next
            .servers
            .iter()
            .enumerate()
            .map(|(i, s)| (s.key.clone(), i))
            .collect();
        let import::Rows { valid, skipped } = import::rows(input, remote)?;
        let mut r = Report {
            skip_reasons: skipped,
            ..Report::default()
        };
        for (n, row) in valid {
            if !label(&n.name) {
                r.skip_reasons.push(Skipped {
                    index: n.index,
                    field: "name".into(),
                });
                continue;
            }
            let prior_key = |version| {
                Node::previous(&row, version)
                    .ok()
                    .map(|old| (source.to_owned(), key(&old, &self.salt)))
            };
            let v1 = (!next.removed_v1.is_empty())
                .then(|| prior_key(1))
                .flatten();
            let v2 = (!next.removed_v2.is_empty())
                .then(|| prior_key(2))
                .flatten();
            let v3 = (!next.removed_v3.is_empty())
                .then(|| prior_key(3))
                .flatten();
            let key = key(&n, &self.salt);
            let tomb = (source.to_owned(), key.clone());
            if !restore
                && (next.removed.contains(&tomb)
                    || v1.as_ref().is_some_and(|k| next.removed_v1.contains(k))
                    || v2.as_ref().is_some_and(|k| next.removed_v2.contains(k))
                    || v3.as_ref().is_some_and(|k| next.removed_v3.contains(k)))
            {
                r.deleted += 1;
                continue;
            }
            if let Some(old) = v1 {
                next.removed_v1.remove(&old);
            }
            if let Some(old) = v2 {
                next.removed_v2.remove(&old);
            }
            if let Some(old) = v3 {
                next.removed_v3.remove(&old);
            }
            next.removed.remove(&tomb);
            r.skip_cert_verify += usize::from(n.skip_cert_verify);
            if let Some(idx) = known.get(&key) {
                next.servers[*idx].sources.insert(source.into(), n.name);
                r.duplicate += 1;
                continue;
            }
            if self
                .servers
                .iter()
                .any(|s| s.sources.get(source) == Some(&n.name))
            {
                r.changed += 1
            }
            ensure!(next.servers.len() < 4096, "Server limit reached");
            let raw =
                serde_json::to_value(row).map_err(|_| anyhow::anyhow!("Invalid server details"))?;
            known.insert(key.clone(), next.servers.len());
            next.servers.push(Server {
                id: Uuid::new_v4().to_string(),
                key,
                sources: BTreeMap::from([(source.into(), n.name)]),
                raw,
            });
            r.added += 1;
        }
        r.skip_reasons.sort_by_key(|s| s.index);
        r.skipped = r.skip_reasons.len();
        ensure!(
            r.added + r.duplicate + r.deleted > 0,
            "No supported servers ({})",
            Skipped::summary(&r.skip_reasons)
        );
        next.nodes()?;
        *self = next;
        Ok(r)
    }
    pub fn set_group(&mut self, group: &str, ids: Option<Vec<String>>) -> Result<()> {
        ensure!(
            !group.is_empty()
                && group.len() <= 150
                && group
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "Invalid route"
        );
        if let Some(ids) = ids {
            let known: BTreeSet<_> = self.servers.iter().map(|s| &s.id).collect();
            ensure!(
                ids.len() <= known.len()
                    && ids.iter().all(|id| known.contains(id))
                    && ids.iter().collect::<BTreeSet<_>>().len() == ids.len(),
                "Invalid server selection"
            );
            self.groups.insert(group.into(), ids);
        } else {
            ensure!(group != SYSTEM, "System Route cannot inherit");
            self.groups.remove(group);
        }
        Ok(())
    }
    pub fn remove(&mut self, id: &str) -> Result<()> {
        let i = self
            .servers
            .iter()
            .position(|s| s.id == id)
            .context("Unknown server")?;
        let server = self.servers.remove(i);
        for source in server.sources.into_keys() {
            self.removed.insert((source, server.key.clone()));
        }
        for members in self.groups.values_mut() {
            members.retain(|x| x != id);
        }
        Ok(())
    }
    pub async fn edit(&mut self, cmd: &Value, input: &[u8]) -> Result<Value> {
        let group = || cmd["group"].as_str().context("Missing group");
        match cmd["op"].as_str() {
            Some("import") => {
                let from_url = cmd["remote"].as_bool() == Some(true);
                let data;
                let bytes = if from_url {
                    ensure!(input.len() <= 16384, "URL too long");
                    data = import::request(
                        input,
                        reqwest::Client::builder(),
                        cmd["allowHTTP"] == true,
                    )
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("Could not download YAML. Check the URL and network.")
                    })?;
                    &data[..]
                } else {
                    input
                };
                return Ok(json!(self.merge_source(
                    bytes,
                    group()?,
                    cmd["restore"] == true,
                    from_url
                )?));
            }
            Some("group") => self.set_group(
                group()?,
                serde_json::from_value(cmd.get("members").context("Missing selection")?.clone())?,
            )?,
            Some("remove") => self.remove(cmd["id"].as_str().context("Missing server")?)?,
            Some("coverage") => self.level = serde_json::from_value(cmd["level"].clone())?,
            _ => bail!("Unknown workspace action"),
        }
        Ok(Value::Null)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::tests::Scratch;
    fn rows() -> Vec<u8> {
        b"proxies:\n - {name: Tokyo, type: trojan, server: node.test, port: 443, password: secret1}\n - {name: Tokyo, type: trojan, server: node.test, port: 444, password: secret1}\n - {name: Broken, type: ufo}\nrules: [MATCH,DIRECT]\nmixed-port: 9090\n".to_vec()
    }
    #[test]
    fn remote_notices_are_excluded_without_replacing_a_valid_library() {
        let mut lib = Library::default();
        let notice = b"proxies: [{name: notice, type: trojan, server: 127.0.0.1, port: 443, password: test}]";
        let rows = b"proxies: [{name: real, type: anytls, server: a.test, port: 443, password: test, client-fingerprint: chrome, skip-cert-verify: true}, {name: notice, type: trojan, server: '::1', port: 443, password: test}]";
        let report = lib.merge_source(rows, "One", false, true).unwrap();
        assert_eq!(
            (report.added, report.skipped, report.skip_cert_verify),
            (1, 1, 1)
        );
        let before = lib.snapshot();
        assert!(lib.merge_source(notice, "One", false, true).is_err());
        assert_eq!(lib.snapshot(), before);
        assert_eq!(lib.merge(notice, "Local", false).unwrap().added, 1);
    }
    #[test]
    fn stable_identity_and_explicit_empty_membership() {
        let mut lib = Library::default();
        let r = lib.merge(&rows(), "One", false).unwrap();
        assert_eq!((r.added, r.skipped), (2, 1));
        assert_eq!(lib.empty(), vec!["system"]);
        let a = lib.servers[0].id.clone();
        lib.set_group("system", Some(vec![a.clone()])).unwrap();
        lib.set_group("codex", Some(vec![a.clone()])).unwrap();
        assert!(
            lib.set_group("bad", Some(vec![a.clone(), a.clone()]))
                .is_err()
        );
        let mut source = String::from_utf8(rows())
            .unwrap()
            .replace("Tokyo", "Renamed")
            .replace("port: 443", "port: '443'");
        let r = lib.merge(source.as_bytes(), "Two", false).unwrap();
        assert_eq!((r.duplicate, r.added), (2, 0));
        source = source.replace("secret1", "secret2");
        let r = lib.merge(source.as_bytes(), "Two", false).unwrap();
        assert_eq!((r.changed, r.added), (2, 2));
        assert_eq!(lib.groups["codex"], vec![a.clone()]);
        assert!(!lib.snapshot().to_string().contains("secret"));
        lib.remove(&a).unwrap();
        assert_eq!(lib.empty(), vec!["codex", "system"]);
        assert_eq!(lib.merge(&rows(), "One", false).unwrap().deleted, 1);
        assert_eq!(lib.merge(&rows(), "One", true).unwrap().added, 1);
        assert_eq!(lib.empty().len(), 2);
        lib.set_group("codex", None).unwrap();
        assert!(!lib.groups.contains_key("codex"));
        let Scratch(ref state) = Scratch::new();
        lib.level = Level::Extended;
        lib.save(state).unwrap();
        let saved = Library::open(state).unwrap();
        assert_eq!(lib.snapshot(), saved.snapshot());
        assert!(lib.merge(b"proxies: [", "name", false).is_err());
        assert!(lib.merge(b"proxies: []", "name", false).is_err());
        assert!(
            lib.merge(&rows(), "https://example.test/secret", false)
                .is_err()
        );
        assert_eq!(lib.snapshot(), saved.snapshot());
    }
    #[tokio::test]
    async fn cleartext_is_explicit_and_never_saved() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/file?token=private",
            listener.local_addr().unwrap()
        );
        let mut lib = Library::default();
        let mut cmd = json!({"op":"import","group":"Loopback","remote":true});
        assert!(lib.edit(&cmd, url.as_bytes()).await.is_err());
        tokio::spawn(async move {
            let (mut io, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            assert!(io.read(&mut buf).await.unwrap() > 0);
            let content = rows();
            io.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    content.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            io.write_all(&content).await.unwrap();
        });
        cmd["allowHTTP"] = true.into();
        assert_eq!(lib.edit(&cmd, url.as_bytes()).await.unwrap()["added"], 2);
        assert!(!serde_json::to_string(&lib).unwrap().contains("private"));
    }

    #[test]
    fn previous_library_migrates_without_losing_groups_or_removals() {
        let Scratch(ref state) = Scratch::new();
        let mut old = Library {
            version: 1,
            ..Default::default()
        };
        let mut row = json!({"name":"demo","type":"vless","server":"example.test","port":443,
            "uuid":"8c02caa2-bcd4-49bc-9e00-f0b939c65c2c","tls":true,"network":"ws",
            "ws-opts":{"headers":{"host":"ws.example.test"}}});
        let yaml = |value: &Value| serde_json::to_vec(&json!({"proxies":[value]})).unwrap();
        let mut ids = vec![];
        for i in 0..3 {
            let mut value = row.clone();
            if i == 1 {
                value["udp"] = false.into();
            }
            if i == 2 {
                value["port"] = 444.into();
            }
            let id = Uuid::new_v4().to_string();
            let parsed = Node::previous(&serde_yaml_ng::to_value(&value).unwrap(), 1).unwrap();
            old.servers.push(Server {
                id: id.clone(),
                key: key(&parsed, &old.salt),
                raw: value,
                sources: BTreeMap::from([(format!("Source{i}"), "demo".into())]),
            });
            ids.push(id);
        }
        old.set_group(SYSTEM, Some(ids.clone())).unwrap();
        old.set_group("codex", Some(vec![ids[1].clone()])).unwrap();
        old.set_group("dedicated", Some(vec![ids[2].clone()]))
            .unwrap();
        old.remove(&ids[2]).unwrap();
        old.save(state).unwrap();
        let mut lib = Library::open(state).unwrap();
        assert_eq!(lib.version, 4);
        assert_eq!(lib.servers.len(), 1);
        assert_eq!(lib.servers[0].sources.len(), 2);
        assert_eq!(lib.groups[SYSTEM], [ids[0].clone()]);
        assert_eq!(lib.groups["codex"], lib.groups[SYSTEM]);
        assert!(lib.groups["dedicated"].is_empty());
        let n = lib.nodes().unwrap().pop().unwrap();
        assert!(!n.udp && n.xudp && n.sni == "ws.example.test");
        assert_eq!(
            lib.merge(&yaml(&row), "Source0", false).unwrap().duplicate,
            1
        );
        row["port"] = 444.into();
        lib.save(state).unwrap();
        let mut lib = Library::open(state).unwrap();
        assert_eq!(lib.merge(&yaml(&row), "Source2", false).unwrap().deleted, 1);
        assert_eq!(lib.merge(&yaml(&row), "Source2", true).unwrap().added, 1);
        assert!(lib.groups["dedicated"].is_empty());
        old.servers[0].key = "corrupt".into();
        old.save(state).unwrap();
        assert!(Library::open(state).is_err());
    }

    #[test]
    fn v3_library_migrates_skip_cert_verify_identity_cleanly() {
        let Scratch(ref state) = Scratch::new();
        let mut old = Library {
            version: 3,
            ..Default::default()
        };
        let row = json!({"name":"demo","type":"trojan","server":"example.test","port":443,
            "password":"secret","skip-cert-verify":true});
        let id = Uuid::new_v4().to_string();
        let parsed = Node::previous(&serde_yaml_ng::to_value(&row).unwrap(), 3).unwrap();
        assert!(!parsed.skip_cert_verify);
        old.servers.push(Server {
            id: id.clone(),
            key: key(&parsed, &old.salt),
            raw: row.clone(),
            sources: BTreeMap::from([("Source".into(), "demo".into())]),
        });
        old.set_group(SYSTEM, Some(vec![id.clone()])).unwrap();
        old.save(state).unwrap();

        let mut lib = Library::open(state).unwrap();
        assert_eq!(lib.version, 4);
        assert_eq!(lib.groups[SYSTEM], [id]);
        let n = lib.nodes().unwrap().pop().unwrap();
        assert!(n.skip_cert_verify);

        let same = serde_json::to_vec(&json!({"proxies":[row]})).unwrap();
        let dup = lib.merge(&same, "Source", false).unwrap();
        assert_eq!((dup.duplicate, dup.skip_cert_verify), (1, 1));

        let mut strict = row;
        strict["skip-cert-verify"] = false.into();
        let changed = lib
            .merge(
                &serde_json::to_vec(&json!({"proxies":[strict]})).unwrap(),
                "Source",
                false,
            )
            .unwrap();
        assert_eq!(
            (changed.changed, changed.added, changed.skip_cert_verify),
            (1, 1, 0)
        );
    }

    #[test]
    fn display_fields_and_skips_are_shared_by_desktop_imports() {
        let mut lib = Library::default();
        let input = br#"proxies:
  - {name: demo, type: trojan, server: example.test, password: example, port: 443, icon: private}
  - {name: bad, type: trojan, private-unknown: secret}
  - {name: notice, type: trojan, server: localhost, port: 443, password: test}
  - {name: bad2, type: anytls, grpc-opts: {}}
"#;
        let r = lib.merge_source(input, "demo", false, true).unwrap();
        assert_eq!((r.added, r.skipped), (1, 3));
        assert_eq!(
            json!(r)["skip_reasons"],
            json!([
            {"index":2,"field":"unknown-option"},{"index":3,"field":"local-address"},
            {"index":4,"field":"grpc-opts"}])
        );
        assert!(!json!(lib).to_string().contains("private"));
        assert!(!json!(r).to_string().contains("secret"));
        let before = lib.snapshot();
        let err = lib
            .merge(
                b"proxies: [{name: bad, type: trojan, private-opt: secret}]",
                "demo",
                false,
            )
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("1 unknown-option") && !err.contains("private"));
        assert_eq!(lib.snapshot(), before);
    }
}
