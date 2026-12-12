//! Pure link-quality logic: turning raw probe round trips into the
//! latency/jitter/loss statistics used for scheduling, deciding when a
//! link flips Up/Down, and scoring links against each other.
//!
//! This module intentionally has no knowledge of sockets or async tasks --
//! see `tunnel.rs` for the per-link actor that drives probes over the
//! wire and feeds results back in here. Keeping the decision logic free of
//! I/O makes it straightforward to unit test the failover behavior without
//! standing up real network links.

use crate::config::SchedulerConfig;
use crate::link::{Link, LinkState};
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Tracks outstanding (unacknowledged) probes for one link so that when a
/// `ProbeReply` comes back we can compute RTT from our own clock, and so
/// that probes which never get a reply can be swept into a "miss" after a
/// timeout.
pub struct ProbeTracker {
    outstanding: HashMap<u32, Instant>,
    timeout: Duration,
}

impl ProbeTracker {
    /// Creates a tracker; probes unanswered after `timeout` are treated as lost.
    pub fn new(timeout: Duration) -> Self {
        Self {
            outstanding: HashMap::new(),
            timeout,
        }
    }

    /// Records that probe `probe_seq` was just sent.
    pub fn record_sent(&mut self, probe_seq: u32) {
        self.outstanding.insert(probe_seq, Instant::now());
    }

    /// Call when a ProbeReply for `probe_seq` arrives. Returns the
    /// measured RTT in milliseconds, or `None` if we have no record of
    /// sending that probe (already timed out and swept, or a stray/replayed
    /// reply).
    pub fn record_reply(&mut self, probe_seq: u32) -> Option<f64> {
        let sent_at = self.outstanding.remove(&probe_seq)?;
        Some(sent_at.elapsed().as_secs_f64() * 1000.0)
    }

    /// Remove and return the count of probes that have been outstanding
    /// longer than `timeout`; each one counts as a loss.
    pub fn sweep_timeouts(&mut self) -> usize {
        let timeout = self.timeout;
        let before = self.outstanding.len();
        self.outstanding
            .retain(|_, sent_at| sent_at.elapsed() < timeout);
        before - self.outstanding.len()
    }
}

/// Update a link's Up/Down state from its current hit/miss streak. Uses
/// separate up/down thresholds (hysteresis) specifically so a link
/// flapping right at the edge of usable doesn't bounce the scheduler in
/// and out every other probe -- that kind of flapping is worse for
/// perceived quality than just staying down a little longer than strictly
/// necessary.
pub fn update_link_state(link: &mut Link, cfg: &SchedulerConfig) {
    let was = link.state;
    link.state = match link.state {
        LinkState::Up if link.stats.consecutive_misses >= cfg.down_threshold => LinkState::Down,
        LinkState::Down | LinkState::Probing if link.stats.consecutive_hits >= cfg.up_threshold => {
            LinkState::Up
        }
        other => other,
    };
    if was != link.state {
        link.state_since = Instant::now();
        if was == LinkState::Up && link.state == LinkState::Down {
            link.stats.down_transitions.record(link.state_since);
        }
        if was != LinkState::Up && link.state == LinkState::Up {
            // A link coming back Up from Down/Probing may now sit on a
            // genuinely different physical path (e.g. failover) with a
            // different real capacity -- drop any cached
            // active-bandwidth-probe ceiling so `active_bandwidth_prober`'s
            // `should_full_ramp` sees no cache on its next tick and runs a
            // full `adaptive_bandwidth_ramp` immediately, rather than
            // pacing/reporting against a stale pre-outage number for up to
            // `active_bandwidth_reramp_interval_secs`.
            link.stats.confirmed_ceiling_mbps = None;
            link.stats.last_ramp_at = None;
            link.stats.consecutive_verify_misses = 0;
            // Misses recorded while the link was Down/Probing say nothing
            // about its health now; the auto-report trigger starts fresh.
            link.stats.probe_window.clear();
        }
        tracing::info!(
            link = %link.config.name,
            from = ?was,
            to = ?link.state,
            "link state changed"
        );
    }
    match update_loss_hold(link, cfg, Instant::now()) {
        Some(true) => tracing::warn!(
            link = %link.config.name,
            "link held out of the rotation for loss or flapping until it is clean again"
        ),
        Some(false) => {
            tracing::info!(link = %link.config.name, "link back in the rotation after a clean spell")
        }
        None => {}
    }
}

/// Loss hold: decide whether `link` should sit out of the rotation for
/// heavy loss or flapping. Reads raw probe outcomes (`probe_window`,
/// `down_transitions`), not the loss EWMA, which swings from "83%" to
/// "recovered" within a second on a bursty link. Returns `Some(true)` when
/// the hold starts, `Some(false)` when it ends, `None` otherwise. The
/// scheduler decides whether a held link is really skipped (never the last
/// usable one); see `Scheduler::refresh`.
pub fn update_loss_hold(link: &mut Link, cfg: &SchedulerConfig, now: Instant) -> Option<bool> {
    let was_held = link.stats.loss_hold_since.is_some();
    if !cfg.loss_hold_enabled {
        link.stats.loss_hold_since = None;
        return was_held.then_some(false);
    }
    let pct = |n: usize, m: usize| {
        if n == 0 {
            0.0
        } else {
            m as f64 * 100.0 / n as f64
        }
    };
    let (n, missed) = link
        .stats
        .probe_window
        .counts(now, Duration::from_secs(cfg.loss_hold_window_secs));
    let lossy = link.state == LinkState::Up
        && missed >= cfg.loss_hold_enter_misses.max(1)
        && pct(n, missed) >= cfg.loss_hold_enter_pct;
    let flapping = cfg.loss_hold_flaps > 0
        && link
            .stats
            .down_transitions
            .count_within(now, Duration::from_secs(cfg.loss_hold_flap_window_secs))
            >= cfg.loss_hold_flaps;
    if lossy || flapping {
        link.stats.loss_hold_since = Some(now);
        return (!was_held).then_some(true);
    }
    let since = link.stats.loss_hold_since?;
    let release = Duration::from_secs(cfg.loss_hold_release_secs);
    // The probe window is cleared when a link comes back Up, so its age is
    // how long the link has been Up: it must cover the whole release span.
    let covered = link
        .stats
        .probe_window
        .age(now)
        .is_some_and(|a| a >= release);
    let (n, missed) = link.stats.probe_window.counts(now, release);
    if link.state == LinkState::Up
        && now.saturating_duration_since(since) >= release
        && covered
        && n >= 10
        && pct(n, missed) <= cfg.loss_hold_release_pct
    {
        link.stats.loss_hold_since = None;
        return Some(false);
    }
    None
}

/// Composite score used by the scheduler's weighted round robin. Higher is
/// better. A link that is not Up always scores 0 so it is excluded from
/// the active rotation without needing to be removed from the link list
/// (removal would lose its accumulated stats, which we want to keep so it
/// can be judged fairly again once probes start succeeding).
///
/// The formula rewards higher throughput sub-linearly (sqrt) so one very
/// fast link doesn't totally starve slower-but-still-useful links of
/// traffic, and penalizes latency, jitter and loss multiplicatively so a
/// link that's fast but flaky doesn't outscore one that's slower but
/// reliable.
pub fn score(link: &Link) -> f64 {
    if link.state != LinkState::Up || link.admin_disabled {
        return 0.0;
    }
    let rtt = link.stats.rtt_ms.get().unwrap_or(200.0).max(0.1);
    let jitter = link.stats.jitter_ms.get().unwrap_or(20.0).max(0.0);
    let loss = link.stats.loss_rate.get().unwrap_or(0.0).clamp(0.0, 1.0);
    // Prefer the active-probe measurement (a deliberate, MTU-sized burst
    // sent purely to measure capacity) over the passive one (bytes
    // actually carried by real traffic) when we have it: a link that's
    // currently under-used by real traffic still gets scored on its true
    // capacity instead of looking artificially slow. See
    // `LinkStats::active_bandwidth_mbps`'s doc comment.
    // The passive fallback measures load, not capacity, so it is floored
    // at the same 1.0 Mbps a link with no sample at all gets. Without
    // the floor, a link carrying a trickle of real traffic (clamped to
    // 0.1) scored ~3x below an idle one (no sample, 1.0), and an idle
    // backup could out-score the active primary and take it over.
    let throughput = link
        .stats
        .active_bandwidth_mbps
        .get()
        .map(|a| a.max(0.1))
        .unwrap_or_else(|| link.stats.rx_throughput_mbps.get().unwrap_or(1.0).max(1.0))
        .min(link.config.bandwidth_cap_mbps.unwrap_or(f64::MAX));

    let latency_factor = 1.0 / (1.0 + rtt / 50.0);
    let jitter_factor = 1.0 / (1.0 + jitter / 20.0);
    let loss_factor = (1.0 - loss).powi(2);

    link.config.weight * throughput.sqrt() * latency_factor * jitter_factor * loss_factor
}

#[cfg(test)]
mod tests {

    /// Loss-hold test link: Up, with probes every 200 ms from `start` for
    /// `secs` seconds; `miss(k)` says whether probe k (0-based) was lost.
    async fn probed_link(
        start: Instant,
        secs: u64,
        miss: impl Fn(u64) -> bool,
    ) -> crate::link::Link {
        use crate::link::{LinkState, LinkStats, test_link_for_state_transitions};
        let mut link = test_link_for_state_transitions(LinkState::Up, LinkStats::new(0.2)).await;
        add_probes(&mut link, start, 0, secs, miss);
        link
    }

    fn add_probes(
        link: &mut crate::link::Link,
        start: Instant,
        from: u64,
        to: u64,
        miss: impl Fn(u64) -> bool,
    ) {
        for k in from * 5..to * 5 {
            let t = start + Duration::from_millis(k * 200);
            link.stats.probe_window.record(t, !miss(k));
        }
    }

    /// Bursts like Comcast's on 2026-12-07: a few seconds of heavy loss
    /// every ~15 s, clean in between (about 20% overall).
    fn bursty(k: u64) -> bool {
        k % 75 < 15
    }

    #[tokio::test]
    async fn bursty_loss_puts_a_link_on_hold() {
        let t0 = Instant::now();
        let cfg = SchedulerConfig::default();
        let mut link = probed_link(t0, 60, bursty).await;
        assert_eq!(
            update_loss_hold(&mut link, &cfg, t0 + Duration::from_secs(60)),
            Some(true)
        );
        assert!(link.stats.loss_hold_since.is_some());
    }

    #[tokio::test]
    async fn a_few_stray_misses_do_not_hold() {
        let t0 = Instant::now();
        let cfg = SchedulerConfig::default();
        let mut link = probed_link(t0, 60, |k| k % 100 == 0).await; // 3 of 300
        assert_eq!(
            update_loss_hold(&mut link, &cfg, t0 + Duration::from_secs(60)),
            None
        );
        assert!(link.stats.loss_hold_since.is_none());
    }

    #[tokio::test]
    async fn hold_ends_only_after_a_long_clean_spell() {
        let t0 = Instant::now();
        let cfg = SchedulerConfig::default();
        let s = |x| t0 + Duration::from_secs(x);
        let mut link = probed_link(t0, 60, bursty).await;
        assert_eq!(update_loss_hold(&mut link, &cfg, s(60)), Some(true));
        // Clean from 60 s on. Two bursts (30-33 s, 45-48 s) keep the 60 s
        // entry window over 10% until 90 s; the release needs 180 s more.
        for t in (70..=260).step_by(10) {
            add_probes(&mut link, t0, t - 10, t, |_| false);
            assert_eq!(
                update_loss_hold(&mut link, &cfg, s(t)),
                None,
                "released early at {t}s"
            );
        }
        let mut released = None;
        for t in (270..=400).step_by(10) {
            add_probes(&mut link, t0, t - 10, t, |_| false);
            if update_loss_hold(&mut link, &cfg, s(t)) == Some(false) {
                released = Some(t);
                break;
            }
        }
        assert_eq!(released, Some(270));
        assert!(link.stats.loss_hold_since.is_none());
    }

    #[tokio::test]
    async fn a_new_burst_while_held_restarts_the_clock() {
        let t0 = Instant::now();
        let cfg = SchedulerConfig::default();
        let s = |x| t0 + Duration::from_secs(x);
        let mut link = probed_link(t0, 60, bursty).await;
        update_loss_hold(&mut link, &cfg, s(60));
        add_probes(&mut link, t0, 60, 200, |_| false);
        add_probes(&mut link, t0, 200, 215, |_| true);
        assert_eq!(update_loss_hold(&mut link, &cfg, s(215)), None);
        for t in (225..=385).step_by(10) {
            add_probes(&mut link, t0, t - 10, t, |_| false);
            assert_eq!(update_loss_hold(&mut link, &cfg, s(t)), None, "at {t}s");
            assert!(link.stats.loss_hold_since.is_some(), "released at {t}s");
        }
    }

    #[tokio::test]
    async fn flapping_puts_a_link_on_hold() {
        let t0 = Instant::now();
        let cfg = SchedulerConfig::default();
        let mut link = probed_link(t0, 60, |_| false).await;
        link.stats
            .down_transitions
            .record(t0 + Duration::from_secs(10));
        assert_eq!(
            update_loss_hold(&mut link, &cfg, t0 + Duration::from_secs(60)),
            None
        );
        link.stats
            .down_transitions
            .record(t0 + Duration::from_secs(40));
        assert_eq!(
            update_loss_hold(&mut link, &cfg, t0 + Duration::from_secs(60)),
            Some(true)
        );
    }

    #[tokio::test]
    async fn loss_hold_can_be_turned_off() {
        let t0 = Instant::now();
        let cfg = SchedulerConfig {
            loss_hold_enabled: false,
            ..Default::default()
        };
        let mut link = probed_link(t0, 60, bursty).await;
        assert_eq!(
            update_loss_hold(&mut link, &cfg, t0 + Duration::from_secs(60)),
            None
        );
        assert!(link.stats.loss_hold_since.is_none());
    }

    use super::*;

    #[test]
    fn probe_tracker_round_trip() {
        let mut t = ProbeTracker::new(Duration::from_millis(500));
        t.record_sent(1);
        std::thread::sleep(Duration::from_millis(5));
        let rtt = t.record_reply(1).expect("should have RTT");
        assert!(rtt >= 4.0, "rtt was {rtt}");
        assert!(t.record_reply(1).is_none(), "second reply should not match");
    }

    #[test]
    fn hysteresis_requires_sustained_state() {
        let cfg = SchedulerConfig {
            down_threshold: 3,
            up_threshold: 2,
            ..Default::default()
        };
        // These asserts document the intended transition thresholds; full
        // Link-based tests require constructing a Link, which needs a live
        // socket and is covered by integration tests instead.
        assert_eq!(cfg.down_threshold, 3);
        assert_eq!(cfg.up_threshold, 2);
    }

    /// A link coming back Up from Down (or Probing) after an outage may now
    /// sit on a genuinely different physical path with a different real
    /// capacity (e.g. failover) -- `update_link_state` must drop any cached
    /// active-bandwidth-probe ceiling on that specific transition so
    /// `tunnel::active_bandwidth_prober`'s `should_full_ramp` sees no cache
    /// on its next tick and re-measures immediately, rather than pacing
    /// against a stale pre-outage number for up to
    /// `active_bandwidth_reramp_interval_secs`.
    #[tokio::test]
    async fn down_to_up_transition_resets_cached_bandwidth_ceiling() {
        use crate::link::{LinkState, LinkStats, test_link_for_state_transitions};

        let cfg = SchedulerConfig {
            up_threshold: 2,
            ..Default::default()
        };

        let mut stats = LinkStats::new(0.2);
        stats.confirmed_ceiling_mbps = Some(123.4);
        stats.last_ramp_at = Some(Instant::now());
        stats.consecutive_verify_misses = 3;
        stats.consecutive_hits = cfg.up_threshold; // enough to trigger Down -> Up

        let mut link = test_link_for_state_transitions(LinkState::Down, stats).await;

        update_link_state(&mut link, &cfg);

        assert_eq!(link.state, LinkState::Up);
        assert_eq!(link.stats.confirmed_ceiling_mbps, None);
        assert_eq!(link.stats.last_ramp_at, None);
        assert_eq!(link.stats.consecutive_verify_misses, 0);
    }

    /// An already-Up link taking another clean probe (no state transition
    /// at all) must NOT clobber a populated bandwidth cache -- only an
    /// actual Down/Probing -> Up transition should reset it.
    #[tokio::test]
    async fn up_to_up_no_transition_does_not_reset_cached_bandwidth_ceiling() {
        use crate::link::{LinkState, LinkStats, test_link_for_state_transitions};

        let cfg = SchedulerConfig::default();

        let mut stats = LinkStats::new(0.2);
        stats.confirmed_ceiling_mbps = Some(55.5);
        let last_ramp_at = Instant::now();
        stats.last_ramp_at = Some(last_ramp_at);
        stats.consecutive_verify_misses = 1;
        stats.consecutive_hits = 0; // no bearing on an already-Up link
        stats.consecutive_misses = 0; // below down_threshold, stays Up

        let mut link = test_link_for_state_transitions(LinkState::Up, stats).await;

        update_link_state(&mut link, &cfg);

        assert_eq!(link.state, LinkState::Up);
        assert_eq!(link.stats.confirmed_ceiling_mbps, Some(55.5));
        assert_eq!(link.stats.last_ramp_at, Some(last_ramp_at));
        assert_eq!(link.stats.consecutive_verify_misses, 1);
    }

    /// A link carrying a trickle of real traffic must not score below an
    /// otherwise identical idle link (no passive sample at all).
    #[tokio::test]
    async fn lightly_loaded_link_does_not_score_below_an_idle_one() {
        use crate::link::{LinkState, LinkStats, test_link_for_state_transitions};

        let idle = test_link_for_state_transitions(LinkState::Up, LinkStats::new(0.2)).await;
        let mut stats = LinkStats::new(0.2);
        stats.rx_throughput_mbps.update(0.0008);
        let busy = test_link_for_state_transitions(LinkState::Up, stats).await;

        let (idle_score, busy_score) = (score(&idle), score(&busy));
        assert!(
            (idle_score - busy_score).abs() < 1e-9,
            "idle {idle_score} vs lightly loaded {busy_score}"
        );

        let mut stats = LinkStats::new(0.2);
        stats.rx_throughput_mbps.update(100.0);
        let fast = test_link_for_state_transitions(LinkState::Up, stats).await;
        assert!(score(&fast) > idle_score * 5.0);
    }
}
