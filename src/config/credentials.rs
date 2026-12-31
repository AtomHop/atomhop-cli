//! YAML implicit typing is useful for ports and flags. For credential
//! scalars, request the original spelling from the YAML decoder instead of
//! round-tripping booleans or numbers through their display representation.
use anyhow::Result;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_yaml_ng::Value;
use std::fmt;

const FIELDS: [&str; 2] = ["password", "obfs-password"];

pub(super) fn preserve(doc: &mut Value, input: &[u8]) -> Result<()> {
    let Some(nodes) = doc["proxies"].as_sequence() else {
        return Ok(());
    };
    if nodes.iter().any(|row| {
        FIELDS
            .iter()
            .any(|k| matches!(row[*k], Value::Number(_) | Value::Bool(_)))
    }) {
        Raw(doc)
            .deserialize(serde_yaml_ng::Deserializer::from_slice(input))
            .map_err(|_| anyhow::anyhow!("invalid credential scalar"))?;
    }
    Ok(())
}

struct Raw<'a>(&'a mut Value);
impl<'de> DeserializeSeed<'de> for Raw<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Raw<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("validated YAML structure")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut access: M) -> Result<(), M::Error> {
        while let Some(key) = access.next_key::<Value>()? {
            if let Some(field) = key.as_str() {
                if field == "proxies" && self.0[field].is_sequence() {
                    access.next_value_seed(Raw(&mut self.0[field]))?;
                    continue;
                }
                if FIELDS.contains(&field)
                    && matches!(self.0[field], Value::Number(_) | Value::Bool(_))
                {
                    self.0[field] = Value::String(access.next_value::<String>()?);
                    continue;
                }
            }
            access.next_value::<IgnoredAny>()?;
        }
        Ok(())
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut access: S) -> Result<(), S::Error> {
        if let Value::Sequence(nodes) = self.0 {
            for row in nodes {
                if row.is_mapping() {
                    access.next_element_seed(Raw(row))?;
                } else {
                    access.next_element::<IgnoredAny>()?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Config;
    #[test]
    fn scalar_spelling_and_invalid_neighbors() {
        let cfg=Config::parse(br#"
proxies:
 - {name: A, type: trojan, server: node.test, port: "443", password: True, udp: OFF}
 - not-a-proxy
 - {name: B, type: anytls, server: node.test, port: 443, password: 00045}
 - {name: C, type: hy2, server: node.test, port: 443, password: 0x1234, obfs: salamander, obfs-password: FALSE}
 - {name: D, type: trojan, server: node.test, port: 443, password: []}
 - {name: E, type: trojan, server: node.test, port: 443, password: null}
"#).unwrap();
        let values = cfg
            .nodes
            .iter()
            .map(|n| n.password.as_str())
            .collect::<Vec<_>>();
        assert_eq!(values, ["True", "00045", "0x1234"]);
        assert_eq!(cfg.nodes[2].salamander.as_deref(), Some(&b"FALSE"[..]));
        assert!(!cfg.nodes[0].udp);
        assert_eq!(cfg.skipped.len(), 3);
    }
}
