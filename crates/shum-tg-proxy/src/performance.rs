//! Adaptive limits affect admission only. A change never cancels an active transfer.
use serde::{Deserialize, Serialize};
use shum_core::{MediaBoostMode, MediaBoostProfile, TgProxyConfig};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

use crate::metrics::TgProxyMetrics;
use crate::mtproto::MAX_H2_PACKET_LEN;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Performance {
    pub mode: String,
    pub cpu_percent: Option<u8>,
    pub available_mib: Option<usize>,
    pub reserve_mib: usize,
    pub pipeline: usize,
    pub ceiling: usize,
    pub reply_slots: usize,
    pub reason: String,
    pub changes: Vec<Change>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub timestamp: u64,
    pub pipeline: usize,
    pub reason: String,
}

#[derive(Default, Debug, Clone, Copy)]
struct Sample {
    total: usize,
    available: Option<usize>,
    cpu: Option<u8>,
}

fn memory(input: &str) -> Sample {
    let mib = |name| {
        input.lines().find_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != name {
                return None;
            }
            Some(words.next()?.parse::<usize>().ok()? / 1024)
        })
    };
    Sample {
        total: mib("MemTotal:").unwrap_or(0),
        available: mib("MemAvailable:"),
        cpu: None,
    }
}

fn cpu_ticks(input: &str) -> Option<(u64, u64)> {
    let mut fields = input.lines().next()?.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    // guest time is already included in user/nice.
    let mut total = 0;
    let mut idle = 0;
    for i in 0..8 {
        let n = fields.next()?.parse::<u64>().ok()?;
        total += n;
        if i == 3 || i == 4 {
            idle += n;
        }
    }
    Some((total, idle))
}

fn sample(prev: &mut Option<(u64, u64)>) -> Sample {
    let mut s = memory(&std::fs::read_to_string("/proc/meminfo").unwrap_or_default());
    let now = cpu_ticks(&std::fs::read_to_string("/proc/stat").unwrap_or_default());
    if let (Some((total, idle)), Some((t, i))) = (now, *prev) {
        let dt = total.saturating_sub(t);
        if dt > 0 {
            s.cpu = Some((100 * dt.saturating_sub(idle.saturating_sub(i)) / dt) as u8);
        }
    }
    *prev = now;
    s
}

#[derive(Debug)]
pub struct Governor {
    auto: bool,
    base: MediaBoostMode,
    ceiling: usize,
    reserve: usize,
    depth: AtomicUsize,
    pub slots: Arc<Semaphore>,
    slot_count: usize,
}

impl Governor {
    pub fn new(cfg: &TgProxyConfig) -> Self {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        Self::with_sample(cfg, sample(&mut None), cores)
    }

    fn with_sample(cfg: &TgProxyConfig, s: Sample, cores: usize) -> Self {
        let auto = cfg.media_boost_mode == MediaBoostMode::Auto;
        let reserve = if auto && cfg.auto_reserve_mib != 0 {
            cfg.auto_reserve_mib
        } else {
            (s.total / 8).clamp(16, 64)
        };
        let free = s.available.unwrap_or(0).saturating_sub(reserve);
        let base = if !auto {
            cfg.media_boost_mode
        } else if s.total < 192 || cores < 2 {
            MediaBoostMode::Economy
        } else if s.total >= 448 && cores >= 4 {
            MediaBoostMode::Extreme
        } else {
            MediaBoostMode::Balanced
        };
        // One permit covers the largest legal reply, including a queued out-of-order reply.
        // Reserving headroom before dispatch avoids waiting for memory mid-response.
        let budget_mib = if s.total == 0 && !auto {
            128
        } else {
            (s.total / 4).min(128)
        };
        let slot_count = (budget_mib / (MAX_H2_PACKET_LEN >> 20)).clamp(1, 32);
        let mut ceiling = base.profile().h2_pipeline_depth.min(slot_count);
        if auto && cfg.auto_max_requests != 0 {
            ceiling = ceiling.min(cfg.auto_max_requests);
        }
        let start = if auto {
            ceiling.min(Self::safe_slots(free))
        } else {
            ceiling
        };
        Self {
            auto,
            base,
            ceiling,
            reserve,
            depth: AtomicUsize::new(start),
            slots: Arc::new(Semaphore::new(slot_count)),
            slot_count,
        }
    }

    fn safe_slots(free_mib: usize) -> usize {
        // Leave half the headroom for incoming data, socket buffers and other services.
        (free_mib / (2 * (MAX_H2_PACKET_LEN >> 20))).max(1)
    }

    pub fn pool_size(&self, configured: usize) -> usize {
        if self.auto {
            configured.min(self.depth().div_ceil(2))
        } else {
            configured
        }
    }

    pub fn depth(&self) -> usize {
        self.depth.load(Ordering::Relaxed)
    }
    pub fn profile(&self) -> MediaBoostProfile {
        let mut p = self.base.profile();
        if self.auto {
            let depth = self.depth();
            if depth <= 3 {
                p = MediaBoostMode::Economy.profile();
            } else if depth <= 8 && self.base == MediaBoostMode::Extreme {
                p = MediaBoostMode::Balanced.profile();
            }
            p.h2_lanes_per_dc = p.h2_lanes_per_dc.min(depth);
        }
        p.h2_pipeline_depth = self.depth();
        p
    }
    /// None leaves both TCP windows under kernel control. On Linux an
    /// explicit SO_RCVBUF/SO_SNDBUF disables automatic growth for that socket.
    pub(crate) fn socket_buffer(&self) -> Option<usize> {
        if self.auto && self.base != MediaBoostMode::Economy && self.depth() >= 4 {
            None
        } else {
            Some(self.profile().socket_buffer_size)
        }
    }

    pub(crate) fn ws_chunk(&self, bulk: bool) -> usize {
        if !self.auto {
            return self.chunk();
        }
        match (bulk, self.depth()) {
            (false, _) => 8 * 1024,
            (true, 0..=3) => 16 * 1024,
            (true, 4..=6) => 32 * 1024,
            (true, 7..=9) => 64 * 1024,
            (true, _) => 128 * 1024,
        }
    }

    pub fn chunk(&self) -> usize {
        if self.auto && self.depth() <= 3 {
            16 * 1024
        } else if self.auto && self.depth() <= 6 {
            32 * 1024
        } else {
            64 * 1024
        }
    }

    fn status(&self) -> Performance {
        Performance {
            mode: if self.auto {
                "auto".into()
            } else {
                self.base.to_string()
            },
            reserve_mib: self.reserve,
            pipeline: self.depth(),
            ceiling: self.ceiling,
            reply_slots: self.slot_count,
            reason: if !self.auto {
                "manual"
            } else if self.depth() < self.ceiling {
                "memory"
            } else {
                "normal"
            }
            .into(),
            ..Performance::default()
        }
    }

    fn update(&self, status: &mut Performance, s: Sample, busy: &mut u8, idle: &mut u8) {
        status.available_mib = s.available;
        status.cpu_percent = s.cpu;
        if !self.auto {
            return;
        }
        let current = self.depth();
        let free = s.available.unwrap_or(0).saturating_sub(self.reserve);
        let safe = Self::safe_slots(free).min(self.ceiling);
        let low = s.available.is_none_or(|v| v < self.reserve) || safe < current;
        let high = s.cpu.is_some_and(|v| v >= 90);
        let recovered =
            s.cpu.is_some_and(|v| v < 75) && s.available.is_some_and(|v| v >= self.reserve + 8);
        *busy = if high { busy.saturating_add(1) } else { 0 };
        *idle = if recovered { idle.saturating_add(1) } else { 0 };
        let (next, reason) = if low {
            *idle = 0;
            (
                current.min(safe),
                if s.available.is_some() {
                    "memory"
                } else {
                    "unknown"
                },
            )
        } else if *busy >= 2 {
            *busy = 0;
            (current.div_ceil(2), "cpu")
        } else if *idle >= 3 {
            *idle = 0;
            let n = (current + 1).min(safe);
            if n == current && current < self.ceiling {
                status.reason = "memory".into();
                return;
            }
            (
                n,
                if n == self.ceiling {
                    "normal"
                } else {
                    "recovering"
                },
            )
        } else {
            return;
        };
        if current == next && status.reason == reason {
            return;
        }
        self.depth.store(next, Ordering::Relaxed);
        status.pipeline = next;
        status.reason = reason.into();
        if status.changes.len() >= 10 {
            status.changes.remove(0);
        }
        status.changes.push(Change {
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            pipeline: next,
            reason: reason.into(),
        });
    }

    pub async fn monitor(
        &self,
        metrics: Arc<TgProxyMetrics>,
        cancel: tokio_util::sync::CancellationToken,
    ) {
        let mut ticks = None;
        let mut held = Vec::new();
        let mut status = self.status();
        let (mut busy, mut idle) = (0, 0);
        loop {
            let s = sample(&mut ticks);
            self.update(&mut status, s, &mut busy, &mut idle);
            if self.auto {
                // Never wait on permits held by live sessions. Reclaim spare slots only.
                let free = s.available.unwrap_or(0).saturating_sub(self.reserve);
                let limit = Self::safe_slots(free).min(self.slot_count);
                held.truncate(self.slot_count - limit);
                while held.len() < self.slot_count - limit {
                    let Ok(permit) = self.slots.clone().try_acquire_owned() else {
                        break;
                    };
                    held.push(permit);
                }
                status.reply_slots = self.slot_count - held.len();
            }
            metrics.set_performance(&status);
            tokio::select! {
                _=cancel.cancelled()=>break,
                _=tokio::time::sleep(Duration::from_secs(if self.auto {2} else {5}))=>{}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resources_and_hysteresis() {
        assert_eq!(cpu_ticks("cpu  10 5 10 40 5 10 10 10 3 2"), Some((100, 45)));
        let mut s = memory("MemTotal: 245760 kB\nMemAvailable: 92160 kB");
        assert_eq!(s.available, Some(90));
        let cfg = TgProxyConfig {
            media_boost_mode: MediaBoostMode::Auto,
            auto_max_requests: 6,
            ..Default::default()
        };
        let g = Governor::with_sample(&cfg, s, 2);
        let (mut b, mut i) = (0, 0);
        let mut st = g.status();
        assert_eq!(g.depth(), 6);
        assert_eq!(g.socket_buffer(), None);
        assert_eq!(g.ws_chunk(false), 8192);
        assert_eq!(g.ws_chunk(true), 32768);
        s.cpu = Some(95);
        g.update(&mut st, s, &mut b, &mut i);
        assert_eq!(g.depth(), 6);
        g.update(&mut st, s, &mut b, &mut i);
        assert_eq!(g.depth(), 3);
        assert_eq!(g.socket_buffer(), Some(128 * 1024));
        s.available = Some(8);
        g.update(&mut st, s, &mut b, &mut i);
        assert_eq!(g.depth(), 1);
        assert_eq!(st.reason, "memory");
        s.cpu = Some(40);
        s.available = Some(80);
        for _ in 0..3 {
            g.update(&mut st, s, &mut b, &mut i);
        }
        assert_eq!(g.depth(), 2);
        for k in 0..60 {
            s.available = Some(if k % 4 == 0 { 4 } else { 80 });
            g.update(&mut st, s, &mut b, &mut i);
        }
        assert_eq!(st.changes.len(), 10);
    }

    #[tokio::test]
    async fn monitor_limits_new_work_and_releases_slots_on_stop() {
        let cfg = TgProxyConfig {
            media_boost_mode: MediaBoostMode::Auto,
            auto_max_requests: 3,
            ..Default::default()
        };
        let governor = Arc::new(Governor::with_sample(
            &cfg,
            Sample {
                total: 128,
                available: Some(64),
                cpu: None,
            },
            2,
        ));
        let metrics = Arc::new(TgProxyMetrics::new(8));
        let stop = tokio_util::sync::CancellationToken::new();
        let in_use = governor.slots.clone().try_acquire_owned().unwrap();
        let monitor = governor.monitor(metrics.clone(), stop.clone());
        tokio::pin!(monitor);
        tokio::select! {
            biased;
            _ = &mut monitor => panic!("monitor stopped before cancellation"),
            _ = tokio::task::yield_now() => {}
        }
        let status = metrics.snapshot().performance;
        assert_eq!(status.mode, "auto");
        assert!((1..=3).contains(&status.pipeline));
        assert_eq!(status.reply_slots, governor.slots.available_permits() + 1);
        stop.cancel();
        monitor.await;
        assert_eq!(governor.slots.available_permits(), governor.slot_count - 1);
        drop(in_use);
        assert_eq!(governor.slots.available_permits(), governor.slot_count);
    }

    #[test]
    fn small_device_and_manual() {
        let cfg = TgProxyConfig {
            media_boost_mode: MediaBoostMode::Auto,
            ..Default::default()
        };
        let s = Sample {
            total: 120,
            available: Some(32),
            cpu: Some(97),
        };
        let g = Governor::with_sample(&cfg, s, 1);
        assert_eq!(g.depth(), 2);
        assert_eq!(g.chunk(), 16384);
        assert_eq!(g.socket_buffer(), Some(128 * 1024));
        assert_eq!(g.ws_chunk(true), 16384);
        assert_eq!(g.pool_size(4), 1);
        assert_eq!(Governor::with_sample(&cfg, Sample::default(), 1).depth(), 1);
        let g = Governor::with_sample(&TgProxyConfig::default(), s, 1);
        let mut st = g.status();
        g.update(&mut st, s, &mut 2, &mut 0);
        assert_eq!(st.reason, "manual");
    }
}
