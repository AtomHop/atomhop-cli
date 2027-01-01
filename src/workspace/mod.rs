//! Shared server library and route membership. Only the sanitized snapshot
//! crosses the desktop boundary. The original URL is never stored.
pub mod coverage;
use crate::{
    config::{Node, import},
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
    // An absent agent inherits. A present empty group is deliberately blocked.
    groups: BTreeMap<String, Vec<String>>,
    pub level: Level,
    #[serde(skip)]
    pub warp: bool,
}
impl Default for Library {
    fn default() -> Self {
        Self {
            version: 1,
            salt: Uuid::new_v4().to_string(),
            servers: vec![],
            removed: BTreeSet::new(),
            groups: BTreeMap::from([(SYSTEM.into(), vec![])]),
            level: Level::Balanced,
            warp: false,
        }
    }
}
#[derive(Serialize, Default)]
pub struct Report {
    pub added: usize,
    pub duplicate: usize,
    pub changed: usize,
    pub deleted: usize,
    pub skipped: usize,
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
    let v = json!([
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
    format!("{:x}", Sha256::digest(v.to_string()))
}
impl Library {
    pub fn open(state: &State) -> Result<Self> {
        if let Some(lib) = state.load_limit::<Self>(FILE, LIMIT)? {
            ensure!(
                lib.version == 1 && lib.groups.contains_key(SYSTEM),
                "Unsupported workspace"
            );
            lib.validate()?;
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
        self.nodes()?;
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
        let source = source.trim();
        ensure!(label(source), "Use a short group name without a URL");
        let mut next = self.clone();
        let mut known: HashMap<_, _> = next
            .servers
            .iter()
            .enumerate()
            .map(|(i, s)| (s.key.clone(), i))
            .collect();
        let mut r = Report::default();
        for (i, row) in import::rows(input)?.iter().enumerate() {
            let Ok(n) = Node::parse(i + 1, row) else {
                r.skipped += 1;
                continue;
            };
            if !label(&n.name) {
                r.skipped += 1;
                continue;
            }
            let key = key(&n, &self.salt);
            let tomb = (source.to_owned(), key.clone());
            if next.removed.contains(&tomb) && !restore {
                r.deleted += 1;
                continue;
            }
            next.removed.remove(&tomb);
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
        ensure!(
            r.added + r.duplicate + r.deleted > 0,
            "No supported servers"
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
                return Ok(json!(self.merge(
                    bytes,
                    group()?,
                    cmd["restore"] == true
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
}
