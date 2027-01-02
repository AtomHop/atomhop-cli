//! Hysteria 2 bandwidth negotiation. Use BBR until authentication negotiates
//! a positive fixed send rate. Quinn reports lost bytes per batch, so count
//! lost MTUs for the five-second delivery estimate.
use quinn_proto::{
    RttEstimator,
    congestion::{BbrConfig, Controller, ControllerFactory},
};
use std::{
    any::Any,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

#[derive(Debug, Default)]
pub(super) struct Rate {
    base: AtomicU64,
    adjusted: AtomicU64,
    next: Mutex<Option<tokio::time::Instant>>,
}
impl Rate {
    pub fn negotiate(&self, up: u64, peer: Option<&str>) {
        let cap = peer.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let bps = if peer == Some("auto") {
            0
        } else if cap > 0 {
            cap.min(up)
        } else {
            up
        };
        self.adjusted.store(bps, Relaxed);
        self.base.store(bps, Relaxed);
    }
    pub fn deadline(&self) -> Option<tokio::time::Instant> {
        *self.next.lock().unwrap()
    }
    pub fn permit(&self, len: usize) -> bool {
        let rate = self.adjusted.load(Relaxed);
        if rate == 0 {
            return true;
        }
        let now = tokio::time::Instant::now();
        let mut slot = self.next.lock().unwrap();
        let next = slot.unwrap_or(now);
        if next > now {
            return false;
        }
        let gap = Duration::from_secs_f64(len as f64 / rate as f64);
        *slot = Some(next.max(now - Duration::from_millis(2)) + gap);
        true
    }
}
impl ControllerFactory for Rate {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        Box::new(Sender {
            rate: self,
            mtu,
            origin: now,
            rtt: Duration::ZERO,
            slots: Default::default(),
            bbr: Arc::new(BbrConfig::default()).build(now, mtu),
        })
    }
}
#[derive(Clone, Copy, Default)]
struct Sample {
    second: u64,
    acks: u64,
    lost: u64,
}
struct Sender {
    rate: Arc<Rate>,
    mtu: u16,
    origin: Instant,
    rtt: Duration,
    slots: [Sample; 5],
    bbr: Box<dyn Controller>,
}
impl Sender {
    fn observe(&mut self, now: Instant, ack: u64, loss: u64) {
        let second = now.duration_since(self.origin).as_secs();
        let slot = &mut self.slots[second as usize % 5];
        if slot.second != second {
            *slot = Sample {
                second,
                ..Sample::default()
            }
        }
        slot.acks += ack;
        slot.lost += loss;
        let (ok, bad) = self
            .slots
            .iter()
            .filter(|s| second.saturating_sub(s.second) < 5)
            .fold((0, 0), |(a, b), s| (a + s.acks, b + s.lost));
        let fraction = if ok + bad < 50 {
            1.0
        } else {
            (ok as f64 / (ok + bad) as f64).max(0.8)
        };
        self.rate.adjusted.store(
            (self.rate.base.load(Relaxed) as f64 / fraction) as u64,
            Relaxed,
        );
    }
    fn auto(&self) -> bool {
        self.rate.base.load(Relaxed) == 0
    }
}
impl Controller for Sender {
    fn on_sent(&mut self, now: Instant, bytes: u64, last: u64) {
        if self.auto() {
            self.bbr.on_sent(now, bytes, last)
        }
    }
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = rtt.get();
        if self.auto() {
            self.bbr.on_ack(now, sent, bytes, limited, rtt)
        } else {
            self.observe(now, 1, 0)
        }
    }
    fn on_end_acks(&mut self, now: Instant, flight: u64, limited: bool, largest: Option<u64>) {
        if self.auto() {
            self.bbr.on_end_acks(now, flight, limited, largest)
        }
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if self.auto() {
            self.bbr.on_congestion_event(now, sent, persistent, lost)
        } else {
            self.observe(now, 0, lost.div_ceil(self.mtu as u64))
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu;
        self.bbr.on_mtu_update(mtu)
    }
    fn window(&self) -> u64 {
        if self.auto() {
            self.bbr.window()
        } else if self.rtt.is_zero() {
            10240
        } else {
            (2. * self.rate.adjusted.load(Relaxed) as f64 * self.rtt.as_secs_f64())
                .clamp(self.mtu as f64, 256. * 1024. * 1024.) as u64
        }
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: self.rate.clone(),
            mtu: self.mtu,
            origin: self.origin,
            rtt: self.rtt,
            slots: self.slots,
            bbr: self.bbr.clone_box(),
        })
    }
    fn initial_window(&self) -> u64 {
        self.bbr.initial_window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn negotiated_caps_and_loss_window() {
        let rate = Arc::new(Rate::default());
        let now = Instant::now();
        let mut s = rate
            .clone()
            .build(now, 1200)
            .into_any()
            .downcast::<Sender>()
            .unwrap();
        for (up, peer, want) in [
            (0, "400", 0),
            (3200, "auto", 0),
            (1000, "1300", 1000),
            (3000, "0", 3000),
            (5000, "4000", 4000),
        ] {
            rate.negotiate(up, Some(peer));
            assert_eq!(rate.base.load(Relaxed), want);
        }
        s.observe(now, 30, 19);
        assert_eq!(rate.adjusted.load(Relaxed), 4000);
        s.observe(now, 0, 1);
        assert_eq!(rate.adjusted.load(Relaxed), 5000);
        s.observe(now + Duration::from_secs(5), 1, 0);
        assert_eq!(rate.adjusted.load(Relaxed), 4000);
        assert!(rate.permit(1000));
        assert!(!rate.permit(1000));
    }
}
