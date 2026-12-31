//! This CLI has no entitlement, extension or host routing hooks. A request
//! for transparent mode must fail before any registration or traffic.
use crate::{config::Capture, error, service::App};
use anyhow::Result;
use std::sync::Arc;
use tokio::sync::watch;

pub const BACKEND: &str = "explicit-only";
pub const FEATURES: &str = "network_extension=absent";

pub fn doctor(config: &Capture) -> Result<()> {
    if config.transparent() {
        return Err(error::message(
            error::UNSUPPORTED,
            "this build has no macOS transparent capture component",
        ));
    }
    Ok(())
}

pub struct Controller;
impl Controller {
    pub async fn prepare(config: &Capture) -> Result<Self> {
        doctor(config)?;
        Ok(Self)
    }
    pub async fn attach(&mut self, _: Arc<App>, _: watch::Receiver<bool>) -> Result<()> {
        Ok(())
    }
    pub fn detach(&mut self) {}
    pub async fn drain(&mut self) {}
}
