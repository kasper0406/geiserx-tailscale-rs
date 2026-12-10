//! Host tests of S2b-2 (`docs/S2B-SCOPE.md` §8): one per transition row H1-H8 and per behaviour
//! change C1-C4, the three Go ports, and the disco cases, all through the running `PeerTracker`
//! actor. A test drives it with `Install` / `Reset` exactly as the control runner does (the
//! differential test's `Branch` driver) and reads what an outside observer sees: the `PeerState`s
//! published on the bus, the peer watch, the netmap cache on disk, the parked queries and the
//! installed rows (`Obs`).
//!
//! Through the runner's own code: every replay goes through `replay_netmap_cache`
//! (`control_runner::s2b2_support::replay`), and a logout through the driver's copy of
//! `ControlRunner::enter_epoch` (epoch cell, then `Reset`). The `Status` handler's `Install`
//! construction needs a live control client, so `Branch::map` builds it the same way from the same
//! projection.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use kameo::{
    actor::{ActorRef, Spawn as _},
    message::{Context, Message},
};
use ts_control::{ControlTimeSample, Epoch, FoldedMap, SessionOpen, StateUpdate};
use ts_transport::PeerId;

use super::{
    Branch,
    script::{
        Harness, Lock, Obs, P, Step, after, changed, other_trusted, scripts, self_json, trusted,
        whole,
    },
};
use crate::{
    control_runner::map_messages,
    peer_tracker::{Install, PeerState, PeerTracker, Reset},
};

/// What a test reads off the tracker besides the bus: whether it has an expiry timer armed (and
/// whether that task has run to its end), the self node, the installed rows' tags and the profiles.
struct Probe;

#[derive(Debug, kameo::Reply)]
struct Probed {
    timer: Option<bool>,
    self_id: Option<i64>,
    peers: Vec<(i64, Vec<String>, i64)>,
    profiles: Vec<(i64, String)>,
    /// How many peers the host holds disco state for.
    overlay: usize,
}

impl Message<Probe> for PeerTracker {
    type Reply = Probed;

    async fn handle(&mut self, _: Probe, _: &mut Context<Self, Self::Reply>) -> Probed {
        let mut peers = self
            .node
            .peers()
            .peers()
            .values()
            .map(|n| (n.id, n.tags.clone(), n.user_id))
            .collect::<Vec<_>>();
        peers.sort();
        let mut profiles = self
            .user_profiles
            .values()
            .map(|p| (p.id, p.login_name.clone()))
            .collect::<Vec<_>>();
        profiles.sort();
        Probed {
            timer: self.expiry_timer.as_ref().map(|t| t.is_finished()),
            overlay: self.endpoint_disco.len(),
            self_id: self.self_node.as_ref().map(|n| n.id),
            peers,
            profiles,
        }
    }
}

/// A harness with the branch's driver and one-call steps.
struct Rig(Harness);

impl Rig {
    async fn new(name: &str) -> Self {
        Self(Harness::new(&format!("host-{name}")).await)
    }

    /// Run one step and observe what it did.
    async fn step(&mut self, step: Step) -> Obs {
        self.0.step::<Branch>(&step).await;
        self.0.observe().await
    }

    async fn map(&mut self, open: SessionOpen, frame: String, ack: bool) -> Obs {
        self.step(Step::Map { open, frame, ack }).await
    }

    async fn fresh(&mut self, frame: String) -> Obs {
        self.map(SessionOpen::Fresh, frame, true).await
    }

    async fn cont(&mut self, frame: String) -> Obs {
        self.map(SessionOpen::Continuing, frame, true).await
    }

    async fn probe(&self) -> Probed {
        self.0.settle().await;
        self.0
            .tracker
            .ask(Probe)
            .await
            .expect("the tracker is alive")
    }

    /// Run the named script of the differential test and keep every step's observation.
    async fn script(name: &str) -> (Self, Vec<Obs>) {
        let script = scripts()
            .into_iter()
            .find(|s| s.name == name)
            .unwrap_or_else(|| panic!("no script {name}"));
        let mut rig = Self::new(name).await;
        let mut all = Vec::new();
        for (_, step) in &script.steps {
            all.push(rig.step(step.clone()).await);
        }
        (rig, all)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0.cache_dir).ok();
    }
}

fn up(o: &Obs) -> Vec<String> {
    o.states.iter().flat_map(|s| s.up.clone()).collect()
}

fn del(o: &Obs) -> Vec<String> {
    o.states.iter().flat_map(|s| s.del.clone()).collect()
}

/// What the three parked queries answer when the installed peers are `ids`: the status with each
/// peer's stable ID, name and addresses, the lookup of 192.0.2.12 (peer 2's address) and the
/// `WhoIs` of the same address.
fn replies(ids: &[i64]) -> Vec<(String, String)> {
    let nodes = ids
        .iter()
        .map(|id| {
            format!(
                "n{id}|n{id}.example.ts.net|[192.0.2.{}, 2001:db8::{id:x}]",
                10 + id
            )
        })
        .collect::<Vec<_>>();
    let hit = ids.contains(&2);
    vec![
        (
            "status".into(),
            format!("answered with {} peer(s) {nodes:?}", ids.len()),
        ),
        (
            "by-ip".into(),
            if hit {
                "answered, found=Some((2, \"n2\"))".into()
            } else {
                "answered, found=None".into()
            },
        ),
        (
            "whois".into(),
            if hit {
                "answered, Some((2, None))".into()
            } else {
                "answered, None".into()
            },
        ),
    ]
}

/// The installed row of control peer `id`, as the observation's token.
fn row(o: &Obs, id: i64) -> &str {
    o.installed
        .iter()
        .find(|r| r.starts_with(&format!("{id}:")))
        .unwrap_or_else(|| panic!("control peer {id} is not installed: {:?}", o.installed))
}

// ---- C1-C4 -----------------------------------------------------------------------------------

/// C1, `local.go:2255-2270` (`handleNetmapExpiry`), `node_backend.go:646` (`SetNetMap` installs the
/// filtered peers), `tailnet-lock.go:207-213` (an expired key fails the lock). Under a lock B (the
/// rotation successor of A, expiring) is installed and A, its predecessor, is filtered. When B's key
/// expires the pass re-judges the installed rows only: B leaves (its broken key fails the lock), A
/// is not brought back, and the cache holds the installed set (none). A timer fire changes nothing
/// more. The next `Install` judges control's rows again and admits A.
#[tokio::test]
async fn c1_a_tick_under_a_lock_keeps_the_filtered_predecessor_out_until_the_next_install() {
    let (_rig, o) =
        Rig::script("c1_tick_under_a_lock_does_not_bring_the_filtered_predecessor_back").await;
    // The map: only B is installed, A is filtered; the cache holds the installed set.
    assert_eq!(up(&o[1]), ["3"]);
    assert_eq!(o[1].cache, "peers=[3] dns=None");
    // B's expiry under the lock: B is deleted, A does not come back, the cache follows.
    assert_eq!(up(&o[2]), Vec::<String>::new());
    assert_eq!(del(&o[2]), ["3"]);
    assert!(o[2].installed.is_empty());
    assert_eq!(o[2].cache, "no peers dns=None");
    assert!(o[2].watched.is_empty() && o[2].watch_changed);
    // The timer: nothing.
    assert!(o[3].states.is_empty() && o[3].installed.is_empty());
    // The next map admits A.
    assert_eq!(up(&o[4]), ["2"]);
    assert!(row(&o[4], 2).contains(",x=0,"));
    assert_eq!(o[4].cache, "peers=[2] dns=Some([\"d5.example.ts.net\"])");
}

/// C2, `expiry.go:64-75` (`onControlTime` only stores the offset), `expiry.go:100-109` and `local.go:2268-2270` (the
/// timer re-judges the installed netmap). After an unlocked expiry, control's clock stepping back
/// does not restore the peer: it stays expired, through the step and a timer fire, until the next
/// `Install` judges control's row again.
#[tokio::test]
async fn c2_a_backward_clock_step_leaves_an_expired_peer_expired_until_the_next_install() {
    let (_rig, o) = Rig::script("c2_a_backward_clock_step_does_not_restore_an_expired_peer").await;
    assert!(
        row(&o[1], 2).contains(",x=1,"),
        "A expired: {:?}",
        o[1].installed
    );
    assert_eq!(up(&o[1]), ["2"]);
    for step in [2, 3] {
        assert!(
            row(&o[step], 2).contains(",x=1,"),
            "step {step}: A stays expired"
        );
        assert!(
            o[step].states.is_empty(),
            "step {step}: nothing is published"
        );
        assert_eq!(o[step].watched, ["n2!", "n3"]);
    }
    assert_eq!(up(&o[4]), ["2"]);
    assert!(
        row(&o[4], 2).contains(",x=0,"),
        "the next map judges A again"
    );
    assert_eq!(o[4].watched, ["n2", "n3"]);
}

/// C3, `expiry.go:104,161` (`nodeKeyExpired`: a zero `KeyExpiry` is "no expiry"). A row with an
/// explicit Go-zero `KeyExpiry` never expires through the host, however far control's clock moves;
/// the peer with a real expiry does. (`tagged_node_explicit_zero` in `node_backend.rs` is the
/// oracle at the `NodeBackend` level.)
#[tokio::test]
async fn c3_an_explicit_zero_key_expiry_never_expires_through_the_host() {
    let (_rig, o) = Rig::script("c3_an_explicit_zero_key_expiry_is_no_expiry").await;
    assert_eq!(o[0].watched, ["n2", "n3"]);
    // Two hours on: B (expiring in one) expires, A (zero) does not.
    assert_eq!(up(&o[1]), ["3"]);
    assert!(row(&o[1], 2).contains(",x=0,"));
    assert!(row(&o[1], 3).contains(",x=1,"));
    assert_eq!(o[1].watched, ["n2", "n3!"]);
    // And a later map restating both does not change that.
    assert!(row(&o[2], 2).contains(",x=0,"));
    assert_eq!(o[2].watched, ["n2", "n3!"]);
}

/// C4, `local.go:8836,8864` (`resetForProfileChangeLocked` -> `setNetMapLocked(nil)`). A logout
/// publishes every installed peer as a deletion and empties the watch, and does not rewrite the
/// cache; a lock turned on afterwards installs nothing of the old map, the timer after it does
/// nothing, and a republish carries no peer.
#[tokio::test]
async fn c4_a_logout_deletes_every_installed_peer_and_nothing_of_the_old_map_comes_back() {
    let (_rig, o) = Rig::script("c4_a_logout_deletes_every_installed_peer").await;
    assert_eq!(up(&o[0]), ["2", "3"]);
    assert_eq!(up(&o[1]), Vec::<String>::new());
    assert_eq!(del(&o[1]), ["2", "3"]);
    assert!(o[1].installed.is_empty() && o[1].watched.is_empty() && o[1].watch_changed);
    assert_eq!(
        o[1].cache, "peers=[2, 3] dns=None",
        "the reset map is not written to the cache"
    );
    // The lock turning on after the logout, and the timer: nothing is installed or published.
    for step in [2, 3] {
        assert!(o[step].states.is_empty() && o[step].installed.is_empty());
        assert!(!o[step].watch_changed);
    }
    // A republish: the empty set, no deltas.
    assert_eq!(o[4].states.len(), 1);
    assert!(up(&o[4]).is_empty() && del(&o[4]).is_empty() && o[4].states[0].rows.is_empty());
    // The new session's first map is judged under the lock afresh (C is unsigned: kept out).
    assert!(o[5].installed.is_empty());
}

// ---- H1: an accepted map ---------------------------------------------------------------------

/// H1: the first map answers the queries parked before it, updates the watch, publishes the
/// peers it installed, and acknowledges to the cache with the installed set.
#[tokio::test]
async fn h1_a_first_map_releases_the_queries_and_the_watch_publishes_the_peers_and_acks() {
    let mut rig = Rig::new("h1-first").await;
    let parked = rig.step(Step::Query).await;
    assert!(parked.queries.iter().all(|(_, s)| s == "pending"));
    assert!(!parked.watch_changed);

    let o = rig.fresh(whole(&[P::new(2, 2), P::new(3, 3)])).await;
    assert_eq!(
        o.queries,
        replies(&[2, 3]),
        "the parked queries are answered with the installed peers"
    );
    assert_eq!(up(&o), ["2", "3"]);
    assert!(del(&o).is_empty());
    assert!(o.watch_changed);
    assert_eq!(o.watched, ["n2", "n3"]);
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
}

/// H1: under a lock the cache acknowledgement carries the installed set, not the offered one.
#[tokio::test]
async fn h1_a_locked_map_publishes_and_acknowledges_the_installed_set() {
    let mut rig = Rig::new("h1-locked").await;
    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig
        .fresh(whole(&[
            P::new(2, 2).signed(&trusted()),
            P::new(3, 3), // unsigned: kept out
        ]))
        .await;
    assert_eq!(up(&o), ["2"]);
    assert_eq!(o.watched, ["n2"]);
    assert_eq!(o.cache, "peers=[2] dns=None");
}

/// H1: a quiet continuing map (nothing changed, no self restated) updates the watch and
/// acknowledges the cache, and publishes no `PeerState`.
#[tokio::test]
async fn h1_a_quiet_continuing_map_updates_the_watch_and_publishes_nothing() {
    let mut rig = Rig::new("h1-quiet").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    for (frame, what) in [
        (changed(&[P::new(2, 2)]), "A restated unchanged"),
        ("{}".to_string(), "nothing at all"),
    ] {
        let o = rig.cont(frame).await;
        assert!(o.states.is_empty(), "{what}: no PeerState");
        assert!(o.watch_changed, "{what}: the watch is refreshed");
        assert_eq!(o.watched, ["n2"]);
        assert_eq!(o.cache, "peers=[2] dns=None", "{what}: acknowledged");
    }
}

/// H1: a map the runner did not acknowledge to the cache (no live acknowledgement) leaves the cache
/// as it was, while the peers it carries are installed and published.
#[tokio::test]
async fn h1_a_map_without_an_acknowledgement_does_not_touch_the_cache() {
    let mut rig = Rig::new("h1-noack").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    let o = rig
        .map(SessionOpen::Continuing, changed(&[P::new(3, 3)]), false)
        .await;
    assert_eq!(up(&o), ["3"]);
    assert_eq!(o.cache, "peers=[2] dns=None");
}

/// H1: a `Fresh` (or `Resumed`) open restates the self node, so the map is published even when no
/// peer changed: the snapshot carries the self node's attributes. A map that restates nothing is
/// not (the quiet test above).
#[tokio::test]
async fn h1_a_fresh_open_restating_self_publishes_with_empty_deltas() {
    let mut rig = Rig::new("h1-fresh-self").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    let o = rig.fresh(whole(&[P::new(2, 2)])).await;
    assert_eq!(o.states.len(), 1, "published once");
    assert!(up(&o).is_empty() && del(&o).is_empty());
    assert_eq!(o.peer_ids, ["2=same"]);

    let o = rig
        .map(
            SessionOpen::Resumed,
            format!(r#"{{"Node": {}}}"#, self_json()),
            true,
        )
        .await;
    assert_eq!(o.states.len(), 1, "a resumed open restating self publishes");
    assert!(up(&o).is_empty() && del(&o).is_empty());
}

/// H1: a self-only first map (control omits `Peers` when there are none) releases the parked queries
/// and the watch, and publishes the (empty) first state.
#[tokio::test]
async fn h1_a_self_only_first_map_releases_the_parked_queries() {
    let (_rig, o) = Rig::script("pending_queries_are_released_by_a_self_only_first_map").await;
    assert!(o[0].queries.iter().all(|(_, s)| s == "pending"));
    assert_eq!(o[1].queries, replies(&[]));
    assert!(o[1].watch_changed && o[1].watched.is_empty());
    assert_eq!(o[1].states.len(), 1);
    assert_eq!(up(&o[2]), ["2"]);
}

/// H1, "clock sample of another epoch used": the map's clock is the sample of its own epoch. A
/// sample of the epoch before a logout, still in the cell, is not this map's: nothing expires.
#[tokio::test]
async fn h1_an_install_ignores_a_clock_sample_of_another_epoch() {
    let mut rig = Rig::new("h1-other-epoch").await;
    rig.step(Step::Logout).await; // the epoch moves on
    let stale = ControlTimeSample {
        epoch: Epoch::initial(),
        control: after(7200),
        local_at_receive: after(0),
    };
    rig.0.time_tx.send_replace(Some(stale));
    let o = rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    assert!(
        row(&o, 2).contains(",x=0,"),
        "judged on the local clock: {:?}",
        o.installed
    );
    assert_eq!(o.watched, ["n2"]);
}

/// H1, "arm after ack": the timer is aimed before the cache acknowledgement, so a slow cache
/// (the removal of a withdrawn grant waits for the worker) does not delay the expiry. The first map
/// has no expiry; the second withdraws the cache grant and has A expiring in a second or two. The
/// acknowledgement blocks on the held I/O, the wall clock crosses A's expiry and the virtual clock
/// the timer's deadline; when the I/O is released the timer's fire is in the mailbox, and A is
/// flagged. Armed after the acknowledgement, the timer would only start then.
#[tokio::test]
async fn h1_the_timer_is_armed_before_the_cache_acknowledgement() {
    let mut rig = Rig::new("h1-arm-before-ack").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    assert_eq!(rig.probe().await.timer, None, "no expiry, no timer");

    let withdrawn = format!(
        r#"{{"Node": {}, "Peers": [{}]}}"#,
        self_json().replace(
            r#""CapMap": {"cache-network-maps": null}"#,
            r#""CapMap": {}"#
        ),
        P::new(2, 2).expiring(2).json()
    );
    let held = rig.0.writer.hold_io().await;
    let step = Step::Map {
        open: SessionOpen::Continuing,
        frame: withdrawn,
        ack: true,
    };
    let install = rig.0.step::<Branch>(&step);
    let release = async {
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        // The wall clock crosses A's expiry, then the timer's deadline passes on the virtual one.
        std::thread::sleep(Duration::from_millis(2300));
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(
            ts_control::EXPIRY_TIMER_SLACK_SECS as u64 + 5,
        ))
        .await;
        for _ in 0..200 {
            tokio::task::yield_now().await;
        }
        drop(held);
    };
    tokio::join!(install, release);
    rig.0.settle().await;
    let db = rig.0.snapshot().await;
    tokio::time::resume();
    let rows = Harness::rows(&db);
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].contains(",x=1,"),
        "the timer armed before the acknowledgement flagged A: {rows:?}"
    );
}

// ---- H2: cold-start replay -------------------------------------------------------------------

/// H2: a replay with peers installs them, publishes them, releases the parked queries and the
/// watch; the first live map then adds to them keeping the `PeerId` of the replayed peer.
#[tokio::test]
async fn h2_a_replay_with_peers_installs_publishes_and_releases() {
    let (_rig, o) = Rig::script("replay_with_peers_then_the_first_live_map").await;
    assert_eq!(up(&o[1]), ["2"]);
    assert_eq!(o[1].queries, replies(&[2]));
    assert_eq!(o[1].watched, ["n2"]);
    assert_eq!(up(&o[2]), ["3"]);
    assert_eq!(o[2].peer_ids, ["2=same", "3=new"]);
}

/// H2: a replay that carries no peers (metadata only: no `Peers` key; empty; or the peers withheld
/// by the lock check) publishes no `PeerState`, but releases the parked queries and the watch.
#[tokio::test]
async fn h2_a_replay_without_peers_releases_the_queries_and_publishes_nothing() {
    for name in [
        "replay_metadata_only_then_the_first_live_map",
        "replay_empty_peer_set_then_the_first_live_map",
        "replay_withheld_peers_then_the_first_live_map",
    ] {
        let (_rig, o) = Rig::script(name).await;
        assert!(o[1].states.is_empty(), "{name}: no PeerState");
        assert!(o[1].installed.is_empty());
        assert!(o[1].watch_changed, "{name}: the watch is released");
        assert_eq!(o[1].queries, replies(&[]), "{name}");
        assert_eq!(up(&o[2]), ["2"], "{name}: the first live map installs A");
    }
}

/// Go `TestLoadCachedNetMap` (`ipn/ipnlocal/local_test.go:555`, v1.106.0): a small netmap is written
/// to the cache (a self node granted `cache-network-maps`, one user profile, a peer and a tagged
/// peer), and a backend started over it holds it. Here the netmap is written as a live node writes
/// it and replayed by the runner's own `replay_netmap_cache`; the tracker must hold the self node,
/// the profile and both peers with their tags and users. (Go's `ControlKnobs` half has no host
/// analogue: the cache grant is the writer's, pinned by the netmap cache's own tests.)
#[tokio::test]
async fn go_load_cached_net_map_through_install() {
    let node_key = |b: u8| format!("nodekey:{}", format!("{b:02x}").repeat(32));
    let frame = format!(
        r#"{{"Node": {{"ID": 1, "StableID": "n1", "Name": "example.ts.net.", "User": 1,
                "Key": "{}", "Addresses": ["192.0.2.4/32"],
                "CapMap": {{"cache-network-maps": null}}}},
            "UserProfiles": [{{"ID": 1, "LoginName": "amelie@example.com",
                               "DisplayName": "Amelie du Pangoline"}}],
            "Peers": [
              {{"ID": 601, "StableID": "n601FAKE", "Name": "some-peer.example.ts.net.", "User": 1,
                "Key": "{}", "Addresses": ["192.0.2.5/32"]}},
              {{"ID": 602, "StableID": "n602FAKE", "Name": "some-tagged-peer.example.ts.net.",
                "User": 1, "Tags": ["tag:server", "tag:test"],
                "Key": "{}", "Addresses": ["192.0.2.6/32"]}}]}}"#,
        node_key(0xee),
        node_key(0x59),
        node_key(0x5a)
    );
    let mut rig = Rig::new("go-load-cached").await;
    let o = rig.step(Step::Replay { frame }).await;
    assert_eq!(up(&o), ["601", "602"]);
    let probed = rig.probe().await;
    assert_eq!(probed.self_id, Some(1));
    assert_eq!(
        probed.peers,
        vec![
            (601, vec![], 1),
            (
                602,
                vec!["tag:server".to_string(), "tag:test".to_string()],
                1
            )
        ]
    );
    assert_eq!(probed.profiles, vec![(1, "amelie@example.com".to_string())]);
}

/// The metadata-only case of the same port: the cache holds a self node and a DERP map and no
/// `Peers` key at all. The tracker learns the self node and installs no peer, and
/// publishes nothing.
#[tokio::test]
async fn go_load_cached_net_map_metadata_only() {
    let frame = format!(
        r#"{{"Node": {}, "DERPMap": {{"Regions": {{"3": {{"RegionID": 3, "RegionCode": "tst",
                "RegionName": "Test", "Nodes": []}}}}}}}}"#,
        self_json()
    );
    let mut rig = Rig::new("go-load-cached-meta").await;
    let o = rig.step(Step::Replay { frame }).await;
    assert!(o.states.is_empty() && o.installed.is_empty());
    let probed = rig.probe().await;
    assert_eq!(probed.self_id, Some(1));
    assert!(probed.peers.is_empty());
}

// ---- H3: the expiry timer --------------------------------------------------------------------

/// H3: the timer's fire re-judges the installed rows: the row whose key expired is flagged,
/// published, watched and (the installed set being the same) the cache is as it was; a second fire
/// is idempotent. A timer is still armed once the script has run (the probe follows all its
/// steps, so it does not pin which pass armed it: the deadline test does that).
#[tokio::test]
async fn h3_the_timer_flags_the_expired_row_once_and_a_second_fire_changes_nothing() {
    let (rig, o) = Rig::script("expiry_by_the_timer_and_by_a_clock_sample_unlocked").await;
    assert_eq!(o[0].cache, "peers=[2, 3, 4] dns=None");
    // The wall clock crosses A's expiry (step 1); the timer fires (step 2).
    assert_eq!(up(&o[2]), ["2"]);
    assert!(row(&o[2], 2).contains(",x=1,"));
    assert!(row(&o[2], 3).contains(",x=0,"));
    assert_eq!(o[2].watched, ["n2!", "n3", "n4"]);
    assert_eq!(o[2].cache, "peers=[2, 3, 4] dns=None");
    // A second fire: nothing.
    assert!(o[3].states.is_empty() && !o[3].watch_changed);
    // B's expiry (an hour) is the next one, so a timer is armed (and has not run).
    assert_eq!(rig.probe().await.timer, Some(false));
}

/// H3: a stale wake before any map (a notification queued past an abort) is harmless: nothing
/// published, nothing armed.
#[tokio::test]
async fn h3_a_stale_wake_before_any_map_changes_nothing() {
    let mut rig = Rig::new("h3-stale").await;
    let o = rig.step(Step::Timer).await;
    assert!(o.states.is_empty() && o.installed.is_empty() && !o.watch_changed);
    assert_eq!(rig.probe().await.timer, None);
}

/// H3: the timer's deadline is the soonest expiry plus the slack, and after a wake it is the next
/// installed expiry plus the slack. Wall time moves only with tokio's paused clock
/// (`test_clock`), so every margin below is exact. A expires 100 s after the map and B 50 s after
/// the first fire. The clock moves to 5 s short of A's expiry plus the slack (A's expiry is past, no
/// fire, A not flagged) and 10 s on (the timer fires and flags A). B is then the next installed
/// expiry: the clock moves to 5 s short of B's expiry plus the slack (B not flagged: the new
/// deadline has the slack) and 10 s on (B flagged: it is B's, not a later one). A map without an
/// expiry then stops the timer.
#[tokio::test]
async fn h3_the_timer_fires_at_the_expiry_plus_the_slack_and_a_map_without_expiry_stops_it() {
    let slack = ts_control::EXPIRY_TIMER_SLACK_SECS;
    tokio::time::pause();
    let base = chrono::DateTime::from_timestamp(1_800_000_000, 0).expect("a valid time");
    let clock = crate::peer_tracker::test_clock::install(base);
    let (a_expiry, b_expiry) = (100, 100 + slack + 50);
    let mut rig = Rig::new("h3-deadline").await;
    rig.fresh(whole(&[
        P::new(2, 2).expiring(a_expiry),
        P::new(3, 3).expiring(b_expiry),
    ]))
    .await;
    assert_eq!(rig.probe().await.timer, Some(false));
    let advance = |secs: i64| tokio::time::advance(Duration::from_secs(secs as u64));
    // A's expiry has passed; the timer is aimed at it plus the slack.
    advance(a_expiry + slack - 5).await;
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[0].contains(",x=0,"),
        "not before the expiry plus the slack"
    );
    advance(10).await;
    let db = rig.0.snapshot().await;
    let armed = rig.probe().await.timer;
    let rows = Harness::rows(&db);
    assert!(rows[0].contains(",x=1,"), "A flagged by the timer");
    assert!(rows[1].contains(",x=0,"), "B is not yet due");
    assert_eq!(
        armed,
        Some(false),
        "the fire aimed the timer at the next expiry (B's)"
    );

    // B's expiry passes; the timer the wake armed is aimed at B's expiry plus the slack.
    // At A's expiry plus the slack plus 5 s; B's deadline is its expiry plus the slack.
    advance(b_expiry - a_expiry - 10).await;
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[1].contains(",x=0,"),
        "B is not flagged before its expiry plus the slack"
    );
    advance(10).await;
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[1].contains(",x=1,"),
        "B flagged by the timer the first wake armed"
    );
    drop(clock);
    tokio::time::resume();

    let mut rig = Rig::new("h3-deadline-stop").await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    assert_eq!(rig.probe().await.timer, Some(false));
    rig.fresh(whole(&[P::new(2, 2)])).await;
    assert_eq!(
        rig.probe().await.timer,
        None,
        "no expiry left: the old timer is stopped"
    );
}

// ---- H4: control's clock ---------------------------------------------------------------------

/// H4: a sample of the installed map's epoch moves the clock and re-judges the rows: the expired
/// row is published once and watched, the timer stays armed for the later expiry, and the same sample
/// again changes nothing.
#[tokio::test]
async fn h4_a_sample_of_the_maps_epoch_refilters_and_publishes_once() {
    let mut rig = Rig::new("h4-matching").await;
    rig.fresh(whole(&[
        P::new(2, 2).expiring(3600),
        P::new(3, 3).expiring(30 * 86400),
    ]))
    .await;
    let o = rig.step(Step::Sample { ahead: 7200 }).await;
    assert_eq!(up(&o), ["2"]);
    assert!(row(&o, 2).contains(",x=1,"));
    assert_eq!(o.watched, ["n2!", "n3"]);
    assert_eq!(
        rig.probe().await.timer,
        Some(false),
        "B's expiry is still ahead"
    );
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
    let again = rig.step(Step::Sample { ahead: 7200 }).await;
    assert!(again.states.is_empty(), "the row is already flagged");
}

/// H4: a sample of the map's epoch re-aims the timer at the next installed expiry. A's key expires
/// in 30 s and B's in 104 s; control's clock is 100 s ahead (the manager ignores a skew under a
/// minute), so the sample flags A at once and B is the next expiry. The timer armed for A (at 40 s)
/// must not be left running: the wall clock is let past B's expiry by control's clock, and the
/// virtual clock moves 100 s (past A's old deadline and short of B's plus the slack: B not flagged)
/// and then 15 more (past B's: the timer the sample armed fires and flags B).
#[tokio::test]
async fn h4_a_sample_aims_the_timer_at_the_next_expiry_by_the_new_clock() {
    let mut rig = Rig::new("h4-deadline").await;
    rig.fresh(whole(&[
        P::new(2, 2).expiring(30),
        P::new(3, 3).expiring(104),
    ]))
    .await;
    let o = rig.step(Step::Sample { ahead: 100 }).await;
    assert_eq!(up(&o), ["2"], "A is expired by control's clock");
    assert_eq!(rig.probe().await.timer, Some(false));
    std::thread::sleep(Duration::from_millis(4500));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(100)).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[1].contains(",x=0,"),
        "B is not flagged by the timer armed for A: {:?}",
        Harness::rows(&db)
    );
    tokio::time::advance(Duration::from_secs(15)).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    let db = rig.0.snapshot().await;
    tokio::time::resume();
    assert!(
        Harness::rows(&db)[1].contains(",x=1,"),
        "the timer the sample armed flagged B"
    );
}

/// H4, "clock sample of another epoch used": a sample of an earlier epoch arriving after the new
/// epoch's map was installed is not applied, so nothing expires.
#[tokio::test]
async fn h4_a_sample_of_another_epoch_is_ignored() {
    let mut rig = Rig::new("h4-other-epoch").await;
    rig.step(Step::Logout).await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    rig.0.time_tx.send_replace(Some(ControlTimeSample {
        epoch: Epoch::initial(),
        control: after(7200),
        local_at_receive: after(0),
    }));
    let o = rig.step(Step::Republish).await;
    assert!(row(&o, 2).contains(",x=0,"), "{:?}", o.installed);
    assert_eq!(o.watched, ["n2"]);
    // A sample of the map's own epoch does apply.
    let o = rig.step(Step::Sample { ahead: 7200 }).await;
    assert_eq!(up(&o), ["2"]);
    assert!(row(&o, 2).contains(",x=1,"));
}

// ---- H5: the authority -----------------------------------------------------------------------

/// H5: an authority that does not trust a row evicts it within the epoch: the deletion is published,
/// the watch and the cache (the installed set) follow.
#[tokio::test]
async fn h5_an_authority_change_readmits_within_the_epoch_and_rewrites_the_cache() {
    let mut rig = Rig::new("h5-evict").await;
    let o = rig
        .fresh(whole(&[P::new(2, 2).signed(&trusted()), P::new(3, 3)]))
        .await;
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
    let o = rig.step(Step::Authority(Lock::Trusting)).await;
    assert_eq!(del(&o), ["3"]);
    assert!(up(&o).is_empty());
    assert_eq!(o.watched, ["n2"]);
    assert_eq!(
        o.cache, "peers=[2] dns=None",
        "the cache holds the kept peers"
    );
    // Turning it off again admits the row from the retained map.
    let o = rig.step(Step::Authority(Lock::Off)).await;
    assert_eq!(up(&o), ["3"]);
    assert_eq!(o.watched, ["n2", "n3"]);
}

/// H5: a row the new authority admits, whose expiry control's clock had passed, is judged again
/// from the retained map and the timer is aimed at its expiry plus the slack. A (expiring in 3 s) is
/// flagged by control's clock two hours ahead (no timer is left: nothing else expires), the clock
/// steps back (C2: A stays flagged) and the authority change judges control's row afresh: A is
/// live and a timer is armed. The wall clock then crosses A's expiry; the virtual one moves 6
/// seconds (short of the deadline: A kept) and 8 more (past it: the timer fires and the lock, which
/// drops an expired row, deletes A).
#[tokio::test]
async fn h5_a_readmitted_row_arms_the_timer_for_its_expiry_plus_the_slack() {
    let mut rig = Rig::new("h5-arm").await;
    rig.fresh(whole(&[
        P::new(2, 2).signed(&trusted()).expiring(3),
        P::new(3, 3).expiring(30 * 86_400),
    ]))
    .await;
    assert_eq!(rig.probe().await.timer, Some(false));
    rig.step(Step::Sample { ahead: 7200 }).await;
    let o = rig.step(Step::Sample { ahead: 0 }).await;
    assert!(row(&o, 2).contains(",x=1,"));
    assert_eq!(rig.probe().await.timer, Some(false), "B still expires");
    let o = rig.step(Step::Authority(Lock::Trusting)).await;
    assert_eq!(up(&o), ["2"]);
    assert!(row(&o, 2).contains(",x=0,"));
    assert_eq!(rig.probe().await.timer, Some(false));

    std::thread::sleep(Duration::from_millis(3300));
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(6)).await;
    let db = rig.0.snapshot().await;
    assert!(
        Harness::rows(&db)[0].contains(",x=0,"),
        "not before the deadline"
    );
    tokio::time::advance(Duration::from_secs(8)).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    let db = rig.0.snapshot().await;
    tokio::time::resume();
    assert!(
        db.peers().is_empty(),
        "the timer fired: A is expired and the lock drops it: {:?}",
        Harness::rows(&db)
    );
}

/// H5, "without the epoch guard": once the runner's epoch cell has moved (a logout has begun) and
/// before `Reset` arrives, an authority change does not re-judge the old map.
#[tokio::test]
async fn h5_an_authority_change_after_the_epoch_moved_judges_nothing() {
    let mut rig = Rig::new("h5-guard").await;
    rig.fresh(whole(&[P::new(2, 2).signed(&trusted()), P::new(3, 3)]))
        .await;
    let moved = rig.0.epoch.next();
    rig.0.epoch_tx.send_replace(moved); // only the cell, as `Backend::logout` does first
    let o = rig.step(Step::Authority(Lock::Trusting)).await;
    assert!(o.states.is_empty(), "no deletion: {:?}", o.states);
    assert_eq!(o.installed.len(), 2);
    assert_eq!(o.watched, ["n2", "n3"]);
}

// ---- H6: the epoch changes -------------------------------------------------------------------

/// H6: `Reset` publishes every installed peer as a deletion, stops the timer, leaves the cache
/// alone, and a timer's late fire does nothing.
#[tokio::test]
async fn h6_a_reset_deletes_stops_the_timer_and_leaves_the_cache() {
    let mut rig = Rig::new("h6-reset").await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600), P::new(3, 3)]))
        .await;
    assert_eq!(rig.probe().await.timer, Some(false));
    let o = rig.step(Step::Logout).await;
    assert_eq!(del(&o), ["2", "3"]);
    assert!(o.installed.is_empty() && o.watched.is_empty());
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
    assert_eq!(rig.probe().await.timer, None);
    let o = rig.step(Step::Timer).await;
    assert!(o.states.is_empty() && o.installed.is_empty());
}

/// H6: the disco state does not outlive the session: the host holds none after a logout, and a
/// peer of the same control ID comes back with control's key only, not the TSMP key the old session
/// learned.
#[tokio::test]
async fn h6_a_reset_clears_the_disco_state() {
    let mut rig = Rig::new("h6-disco").await;
    rig.fresh(whole(&[P::new(2, 2).disco(0x10)])).await;
    let o = rig.step(Step::Tsmp { peer: 2, key: 0x11 }).await;
    assert!(row(&o, 2).contains(",d=11,i=10,"));
    assert_eq!(rig.probe().await.overlay, 1);
    rig.step(Step::Logout).await;
    assert_eq!(
        rig.probe().await.overlay,
        0,
        "the host's disco state is gone"
    );
    let o = rig.fresh(whole(&[P::new(2, 2).disco(0x10)])).await;
    assert!(row(&o, 2).contains(",d=10,i=-,"), "{:?}", o.installed);
    assert_eq!(o.peer_ids, ["2=new"]);
}

/// H6/H4: after a `Reset` the host holds no map and so no epoch: a clock sample of the epoch that
/// just ended (one the runner had not yet cleared) is not applied, and does not leave a clock offset
/// behind for the next session's map.
#[tokio::test]
async fn h6_a_sample_of_the_ended_epoch_is_not_applied_after_a_reset() {
    let mut rig = Rig::new("h6-stale-sample").await;
    rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    rig.step(Step::Logout).await;
    rig.0.time_tx.send_replace(Some(ControlTimeSample {
        epoch: Epoch::initial(),
        control: after(7200),
        local_at_receive: after(0),
    }));
    rig.0.settle().await;
    let o = rig.fresh(whole(&[P::new(2, 2).expiring(3600)])).await;
    assert!(row(&o, 2).contains(",x=0,"), "{:?}", o.installed);
}

// ---- H7: disco -------------------------------------------------------------------------------

/// H7 (scope §8, "inactive-only change counted"; "masked control-key change quiet only if the
/// inactive mapping is equal too"). A holds TSMP key 0x11 over control's 0x10 (inactive). Control
/// restating 0x10 is quiet (nothing changes); control moving to 0x12 changes only the inactive
/// mapping, which is a change: published, the active key still 0x11.
#[tokio::test]
async fn h7_an_inactive_only_change_is_published_and_a_masked_restatement_is_quiet() {
    let (_rig, o) =
        Rig::script("masked_control_key_changes_and_quiet_refilters_keep_the_inactive_key").await;
    assert!(row(&o[1], 2).contains(",d=11,i=10,"));
    assert!(o[2].states.is_empty(), "control restates 0x10: quiet");
    assert!(row(&o[2], 2).contains(",d=11,i=10,"));
    assert_eq!(up(&o[5]), ["2"], "the inactive mapping changed");
    assert!(row(&o[5], 2).contains(",d=11,i=12,"));
    assert!(o[7].states.is_empty(), "control restates 0x12: quiet");
    // TSMP advertising control's key makes it active and leaves no inactive one.
    assert!(row(&o[8], 2).contains(",d=12,i=-,"));
}

/// H7: control key C (0x10) with TSMP key X (0x11): quiet refilters (a clock sample that changes
/// nothing, the timer) keep the inactive C.
#[tokio::test]
async fn h7_a_quiet_refilter_keeps_the_inactive_control_key() {
    let (_rig, o) =
        Rig::script("masked_control_key_changes_and_quiet_refilters_keep_the_inactive_key").await;
    for step in [3, 4] {
        assert!(o[step].states.is_empty(), "step {step}");
        assert!(
            row(&o[step], 2).contains(",d=11,i=10,"),
            "step {step}: {:?}",
            o[step].installed
        );
    }
    assert!(row(&o[6], 2).contains(",d=11,i=12,"));
}

/// H7: A holds TSMP key X; control then gives B the same key X: B keeps it (last writer, as main),
/// and A keeps X too until disco says otherwise.
#[tokio::test]
async fn h7_a_key_control_gives_another_peer_is_kept_by_that_peer() {
    let (_rig, o) = Rig::script("tsmp_key_that_control_gives_to_another_peer").await;
    assert!(row(&o[2], 2).contains(",d=11,i=10,"));
    assert!(
        row(&o[2], 3).contains(",d=11,i=-,"),
        "B keeps the key control gave it"
    );
    assert!(row(&o[3], 3).contains(",d=11,"));
    // Disco observed from A under its inactive control key makes that active.
    assert!(row(&o[4], 2).contains(",d=10,i=-,"));
    assert!(row(&o[4], 3).contains(",d=11,"));
}

/// H7: control's key is the wire row's, never the installed effective key: a map restating control's
/// key 0x10 after TSMP advertised 0x11 does not make 0x11 control's, and observed disco under 0x10
/// switches back to it.
#[tokio::test]
async fn h7_control_restating_its_key_does_not_displace_the_tsmp_key() {
    let (_rig, o) = Rig::script("tsmp_advert_then_a_restating_map").await;
    assert!(row(&o[1], 2).contains(",d=11,i=10,"));
    assert!(o[2].states.is_empty());
    assert!(row(&o[2], 2).contains(",d=11,i=10,"));
    assert!(
        row(&o[3], 2).contains(",d=10,i=11,"),
        "observed under the inactive key"
    );
    assert!(o[4].states.is_empty());
    assert!(
        row(&o[5], 2).contains(",d=12,i=11,"),
        "control's new key is active again"
    );
    assert!(row(&o[6], 3).contains(",d=12,i=13,"));
}

/// H7: an expiry that breaks the node key starts the endpoint afresh: the TSMP key is not kept as
/// control's key (A is back to control's 0x10 only). One that leaves the key bytes as they were
/// (B's key is already in the broken shape) keeps the state.
#[tokio::test]
async fn h7_an_expiry_that_breaks_the_key_resets_the_disco_state_and_one_that_does_not_keeps_it() {
    let (_rig, o) = Rig::script("expiry_breaks_the_key_and_the_disco_state_or_leaves_both").await;
    assert!(row(&o[2], 2).contains(",d=11,i=10,"));
    assert!(row(&o[2], 3).contains(",d=14,i=13,"));
    // Both expire.
    assert!(
        row(&o[3], 2).contains(",x=1,d=10,i=-,"),
        "{:?}",
        o[3].installed
    );
    assert!(
        row(&o[3], 3).contains(",x=1,d=14,i=13,"),
        "{:?}",
        o[3].installed
    );
    // Extended again: A is a live endpoint with control's key only.
    assert!(row(&o[6], 2).contains(",x=0,d=10,i=-,"));
}

// ---- H8: republish ---------------------------------------------------------------------------

/// H8: `RepublishState` republishes the installed rows with empty deltas, and changes neither the
/// watch nor the cache.
#[tokio::test]
async fn h8_a_republish_carries_every_row_and_no_delta() {
    let mut rig = Rig::new("h8").await;
    let before = rig.fresh(whole(&[P::new(2, 2), P::new(3, 3)])).await;
    let o = rig.step(Step::Republish).await;
    assert_eq!(o.states.len(), 1);
    assert!(up(&o).is_empty() && del(&o).is_empty());
    assert_eq!(o.states[0].rows, before.installed);
    assert!(!o.watch_changed);
    assert_eq!(o.cache, "peers=[2, 3] dns=None");
}

// ---- Go ports --------------------------------------------------------------------------------

/// Go `TestSetControlClientStatusFullNetmapReportsRemovedPeers` (`ipn/ipnlocal/local_test.go:2960`,
/// v1.106.0): peers missing from a full netmap reach the watchers as removed (Go's
/// `Notify.PeersRemoved`; here the `PeerState` deletions). Peers 10 and 20 arrive in a full netmap
/// and 30 by a delta (`PeersChanged`), so 30 is in the live set but not in the previous full map.
#[tokio::test]
async fn go_full_netmap_reports_removed_peers() {
    let cases: [(&str, Vec<P>, &[&str]); 3] = [
        ("some-peers-dropped", vec![P::new(10, 10)], &["20", "30"]),
        ("last-peer-dropped", vec![], &["10", "20", "30"]),
        (
            "no-peer-dropped",
            vec![P::new(10, 10), P::new(20, 20), P::new(30, 30)],
            &[],
        ),
    ];
    for (name, next, want_removed) in cases {
        let mut rig = Rig::new(&format!("go-removed-{name}")).await;
        rig.fresh(whole(&[P::new(10, 10), P::new(20, 20)])).await;
        let o = rig.cont(changed(&[P::new(30, 30)])).await;
        assert_eq!(up(&o), ["30"], "{name}");
        // The next full netmap: a map that opens a session restates everything, the self node
        // too (Go's `SelfChange`), so the peers it lacks are gone.
        let o = rig.fresh(whole(&next)).await;
        assert_eq!(o.states.len(), 1, "{name}: published once");
        assert_eq!(del(&o), want_removed, "{name}");
        assert_eq!(o.installed.len(), next.len(), "{name}");
    }
}

/// Go `TestTKAFilterNetmap` (`ipn/ipnlocal/tailnet-lock_test.go:587`, v1.106.0), through the host:
/// a lock trusting one key; rows 1 (good signature), 2 (missing), 3 (someone else's), 4 (messed-up
/// signature), 50/51 (a rotation: only the successor is kept), then two rows re-signed from one
/// chain (7 and 8: both filtered, and so the chain's tail), then a chain re-signed a hundred times.
/// Rows 60 and 61 (two nodes under one wrapped auth key) need a credential signer `ts_tka` does not
/// have; `tka_wire_tests` covers them with Go's own signatures.
#[tokio::test]
async fn go_tka_filter_netmap_through_the_host() {
    use ed25519_dalek::SigningKey;
    use ts_tka::{NodeKeySignature, resign_nks};

    let nl = trusted();
    let n5_nl = SigningKey::from_bytes(&[0x25; 32]);
    let signed = |id: i64, key: u8, sig: Vec<u8>| {
        let mut p = P::new(id, key);
        p.sig = Some(sig);
        p
    };
    let n1_sig = NodeKeySignature::sign_direct(&[1; 32], &nl).serialize();
    let mut n4_sig = NodeKeySignature::sign_direct(&[4; 32], &nl);
    n4_sig.signature[3] = 42;
    n4_sig.signature[4] = 42;
    let n4_sig = n4_sig.serialize();
    let n5_initial =
        crate::peer_tracker::tka_tests::sign_with_rotation_pubkey(&[5; 32], &nl, &n5_nl);
    let mut next_key = 0x50u8;
    let mut resign = |sig: &[u8]| {
        next_key += 1;
        (next_key, resign_nks(&n5_nl, &[next_key; 32], sig).unwrap())
    };
    let (n5_rotated, n5_rotated_sig) = resign(&n5_initial);
    let base = vec![
        signed(1, 1, n1_sig.clone()),
        signed(2, 2, vec![]),
        signed(3, 3, n1_sig.clone()),
        signed(4, 4, n4_sig),
        signed(50, 5, n5_initial),
        signed(51, n5_rotated, n5_rotated_sig.clone()),
    ];

    let mut rig = Rig::new("go-tka-filter").await;
    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig.fresh(whole(&base)).await;
    assert_eq!(up(&o), ["1", "51"]);
    assert_eq!(o.cache, "peers=[1, 51] dns=None");

    // Two more nodes re-signed from one chain: both filtered, and so is the one they extend.
    let (n7, n7_sig) = resign(&n5_rotated_sig);
    let (n8, n8_sig) = resign(&n5_rotated_sig);
    let mut rows = base.clone();
    rows.extend([signed(7, n7, n7_sig), signed(8, n8, n8_sig)]);
    let o = rig.fresh(whole(&rows)).await;
    assert_eq!(del(&o), ["51"]);
    assert_eq!(o.watched, ["n1"]);
    assert_eq!(o.cache, "peers=[1] dns=None");

    // A chain re-signed a hundred times still obsoletes the key it rotated away.
    let (mut key, mut sig) = (n5_rotated, n5_rotated_sig);
    for _ in 0..100 {
        (key, sig) = resign(&sig);
    }
    let (n51, n51_sig) = resign(&sig);
    let rows = vec![
        signed(1, 1, n1_sig),
        signed(5, key, sig),
        signed(51, n51, n51_sig),
    ];
    let o = rig.fresh(whole(&rows)).await;
    assert_eq!(up(&o), ["51"]);
    assert_eq!(o.watched, ["n1", "n51"]);
    assert_eq!(o.cache, "peers=[1, 51] dns=None");
}

// ---- the runner's dispatch (B-SF2) ----------------------------------------------------------

/// Records, in the order the bus delivers them, what the runner publishes for a map and what the
/// tracker publishes for it.
struct OrderTap(Arc<Mutex<Vec<&'static str>>>);

impl kameo::Actor for OrderTap {
    type Args = Arc<Mutex<Vec<&'static str>>>;
    type Error = crate::Error;
    async fn on_start(seen: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self(seen))
    }
}

impl Message<Arc<StateUpdate>> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, _: Arc<StateUpdate>, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().push("update");
    }
}

impl Message<Install> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, _: Install, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().push("install");
    }
}

impl Message<Reset> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, _: Reset, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().push("reset");
    }
}

impl Message<crate::direct::DiscoKeyObserved> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, _: crate::direct::DiscoKeyObserved, _: &mut Context<Self, ()>) {
        self.0.lock().unwrap().push("observed");
    }
}

impl Message<crate::dataplane::PeerDiscoKeyAdvertisement> for OrderTap {
    type Reply = ();
    async fn handle(
        &mut self,
        _: crate::dataplane::PeerDiscoKeyAdvertisement,
        _: &mut Context<Self, ()>,
    ) {
        self.0.lock().unwrap().push("advert");
    }
}

impl Message<Arc<PeerState>> for OrderTap {
    type Reply = ();
    async fn handle(&mut self, m: Arc<PeerState>, _: &mut Context<Self, ()>) {
        // The harness's own flush marker is not the tracker's.
        if !m.deletions.contains(&PeerId(u32::MAX)) {
            self.0.lock().unwrap().push("peer-state");
        }
    }
}

async fn order_tap(rig: &Rig) -> (ActorRef<OrderTap>, Arc<Mutex<Vec<&'static str>>>) {
    let seen: Arc<Mutex<Vec<&'static str>>> = Default::default();
    let tap = OrderTap::spawn(seen.clone());
    rig.0.env.subscribe::<Arc<StateUpdate>>(&tap).await.unwrap();
    rig.0.env.subscribe::<Install>(&tap).await.unwrap();
    rig.0.env.subscribe::<Reset>(&tap).await.unwrap();
    rig.0.env.subscribe::<Arc<PeerState>>(&tap).await.unwrap();
    rig.0
        .env
        .subscribe::<crate::direct::DiscoKeyObserved>(&tap)
        .await
        .unwrap();
    rig.0
        .env
        .subscribe::<crate::dataplane::PeerDiscoKeyAdvertisement>(&tap)
        .await
        .unwrap();
    (tap, seen)
}

/// What the runner hands the bus for an accepted map (`publish_map`): the legacy `StateUpdate`
/// first, then the `Install` the same map projects to, and only then the `PeerState` the tracker
/// publishes for it. A subscriber of both values sees the update before the state it causes.
/// (`Message<Status>` itself needs a live control client; the driver calls the runner's own
/// `map_messages` and `publish_map`, which `Status`, `on_map_frame` and the replay call.)
#[tokio::test]
async fn the_runner_publishes_the_update_then_the_install_then_the_tracker_publishes_the_state() {
    let mut rig = Rig::new("runner-order").await;
    let (_tap, seen) = order_tap(&rig).await;
    rig.0
        .step::<Branch>(&Step::Map {
            open: SessionOpen::Fresh,
            frame: whole(&[P::new(2, 2)]),
            ack: true,
        })
        .await;
    rig.0.settle().await;
    rig.0.drain().await;
    assert_eq!(*seen.lock().unwrap(), ["update", "install", "peer-state"]);
}

/// A map, a logout and a second session's map queued back to back (nothing waits for the
/// tracker between them): the bus carries them in the runner's order, the tracker installs the
/// first, deletes it at the `Reset`, and installs the second.
#[tokio::test]
async fn a_queued_map_reset_map_sequence_is_installed_in_the_runners_order() {
    let mut rig = Rig::new("runner-queued").await;
    let (_tap, seen) = order_tap(&rig).await;
    let frame = |peer: P| Step::Map {
        open: SessionOpen::Fresh,
        frame: whole(&[peer]),
        ack: true,
    };
    rig.0.step::<Branch>(&frame(P::new(2, 2))).await;
    rig.0.step::<Branch>(&Step::Logout).await;
    rig.0.step::<Branch>(&frame(P::new(3, 3))).await;
    rig.0.settle().await;
    let states = rig.0.drain().await;
    // Each state's ids are read against the snapshots seen so far.
    let mut seen_ids = Vec::new();
    for state in &states {
        rig.0.learn(&state.peers);
        seen_ids.push((
            rig.0.control_ids(&state.upserts),
            rig.0.control_ids(&state.deletions),
        ));
    }
    assert_eq!(
        seen_ids,
        vec![
            (vec!["2".to_string()], vec![]),
            (vec![], vec!["2".to_string()]),
            (vec!["3".to_string()], vec![]),
        ]
    );
    let order = seen.lock().unwrap().clone();
    let bus_only = order
        .iter()
        .copied()
        .filter(|t| *t != "peer-state")
        .collect::<Vec<_>>();
    assert_eq!(
        bus_only,
        ["update", "install", "reset", "update", "install"]
    );
    assert_eq!(order.iter().filter(|t| **t == "peer-state").count(), 3);
    let db = rig.0.snapshot().await;
    assert_eq!(
        db.peers().values().map(|n| n.id).collect::<Vec<_>>(),
        [3],
        "only the second session's peer is installed"
    );
}

/// `map_messages`: the `Install` carries the map's epoch, the open and the legacy projection's own
/// bits (every call here passes no cache acknowledgement: the acknowledgement's path is the
/// quiet-map and held-I/O tests below), which decide what the tracker publishes: a whole map restates
/// peers and self; a peers-only change restates peers but not self; a map with neither restates
/// nothing.
#[test]
fn map_messages_carry_the_projections_bits_the_epoch_and_the_open() {
    let mut legacy = crate::compat::LegacyProjection::default();
    let epoch = Epoch::initial().next();
    let fold = |base: &Arc<FoldedMap>, frame: String| {
        Arc::new(base.with_response(frame.as_bytes()).expect("a frame"))
    };
    let whole_map = fold(&Arc::default(), whole(&[P::new(2, 2)]));
    let (update, install) = map_messages(
        &mut legacy,
        SessionOpen::Fresh,
        whole_map.clone(),
        None,
        epoch,
    );
    assert!(update.peer_update.is_some() && update.node.is_some());
    assert_eq!(
        (install.legacy.peers, install.legacy.node, install.epoch),
        (true, true, epoch)
    );
    assert!(matches!(install.open, SessionOpen::Fresh));
    assert!(Arc::ptr_eq(&install.map, &whole_map));

    let peers_only = fold(&whole_map, ts_script_changed(P::new(3, 3)));
    let (_, install) = map_messages(
        &mut legacy,
        SessionOpen::Continuing,
        peers_only,
        None,
        epoch,
    );
    assert_eq!(
        (install.legacy.peers, install.legacy.node),
        (true, false),
        "a peers-only change restates peers, not self"
    );

    let dns = fold(&whole_map, super::script::dns_only(1));
    let (update, install) = map_messages(&mut legacy, SessionOpen::Continuing, dns, None, epoch);
    assert_eq!(
        (install.legacy.peers, install.legacy.node),
        (true, false),
        "a continuing map is a rebuild of the peers (as it was projected before the cutover), not of self"
    );
    assert!(update.dns_config.is_some());
}

fn ts_script_changed(p: P) -> String {
    changed(&[p])
}

// ---- more host assertions (review 115 round 1) ----------------------------------------------

/// `expiry.go:100-133` (`flagExpiredPeers` judges only the rows it is given; `previouslyExpired`,
/// `:34-36,111-114`, gates a log line and nothing else). With no lock A expires; control then
/// restates A, same ID and stable ID, with the marked form of its old key and a future expiry. The
/// wire row's key is what is installed, as on the base since #765 `850a7141` (the old base's memo
/// put back the remembered original key: a C2 case there). Restating it again is quiet.
#[tokio::test]
async fn a_restated_broken_key_is_the_wire_row_not_the_remembered_key() {
    let (_rig, o) =
        Rig::script("a_restated_broken_key_is_the_wire_row_not_the_remembered_key").await;
    assert!(row(&o[1], 2).contains(",x=1,"));
    assert!(
        row(&o[1], 2).contains("key=6da774d5"),
        "the expired row's key is broken"
    );
    // The restatement: the key control sent (marked), live again, published.
    assert_eq!(up(&o[2]), ["2"]);
    assert!(row(&o[2], 2).contains(",x=0,"));
    assert!(
        row(&o[2], 2).contains(",key=6da774d5d774"),
        "not the remembered original key: {:?}",
        o[2].installed
    );
    assert!(o[3].states.is_empty(), "restated unchanged: quiet");
}

/// H1: a quiet continuing map (a DNS config only) is acknowledged to the cache: the cache
/// follows it. A map the runner did not acknowledge leaves the cache as it was.
#[tokio::test]
async fn h1_a_quiet_map_is_acknowledged_to_the_cache() {
    let mut rig = Rig::new("h1-quiet-ack").await;
    rig.fresh(whole(&[P::new(2, 2)])).await;
    let o = rig.cont(super::script::dns_only(1)).await;
    assert!(o.states.is_empty());
    assert_eq!(o.cache, "peers=[2] dns=Some([\"d1.example.ts.net\"])");
    let o = rig
        .map(SessionOpen::Continuing, super::script::dns_only(2), false)
        .await;
    assert!(o.states.is_empty());
    assert_eq!(
        o.cache, "peers=[2] dns=Some([\"d1.example.ts.net\"])",
        "not acknowledged"
    );
}

/// H7: the active lookup of a disco key has one owner. A advertises X by TSMP and then control
/// gives B the same X: the lookup resolves to B (the last writer), for both rows, before and after
/// a quiet restatement; observed disco from A under its old key moves A back to it and leaves the
/// lookup of X with B.
#[tokio::test]
async fn h7_the_active_lookup_of_a_shared_key_belongs_to_its_last_writer() {
    let (_rig, o) = Rig::script("tsmp_key_that_control_gives_to_another_peer").await;
    assert!(row(&o[1], 2).ends_with("own=2"), "{:?}", o[1].installed);
    for step in [2, 3] {
        assert!(
            row(&o[step], 2).ends_with("own=3"),
            "step {step}: {:?}",
            o[step].installed
        );
        assert!(
            row(&o[step], 3).ends_with("own=3"),
            "step {step}: {:?}",
            o[step].installed
        );
    }
    assert!(
        up(&o[3]).is_empty() && del(&o[3]).is_empty(),
        "the restatement changes no peer"
    );
    assert!(row(&o[4], 2).ends_with("own=2"));
    assert!(row(&o[4], 3).ends_with("own=3"));
}

/// Review 115 round 3, A-SF: an older runtime's raw cache lists `[B(3), A(2)]`, both on active disco
/// key X. The cache file holds them in that wire order (written directly, not through the sorting
/// cache writer); the replay installs them by control ID, so B claims X last and owns it. A live map
/// then removes B and restates A unchanged. X resolves to A, as on the base: `PeerDb` keeps every
/// claimant of a key (#765 `43c4af5c`), so B's departure retracts only B's claim.
#[tokio::test]
async fn a_replayed_shared_disco_key_still_resolves_to_the_surviving_peer_after_the_other_leaves() {
    let x: ts_keys::DiscoPublicKey = [0x10u8; 32].into();
    let mut rig = Rig::new("replay-owner-loss").await;
    let raw = whole(&[P::new(3, 3).disco(0x10), P::new(2, 2).disco(0x10)]);
    assert!(
        raw.find("\"ID\": 3").expect("B in the frame")
            < raw.find("\"ID\": 2").expect("A in the frame"),
        "the raw frame lists B before A"
    );
    // As the cache writer leaves it: on Unix a private directory and file, or the replay refuses
    // them.
    let dir = &rig.0.cache_dir;
    std::fs::create_dir_all(dir).expect("the cache dir");
    let file = dir.join(ts_control::NETMAP_CACHE_FILE);
    std::fs::write(&file, &raw).expect("the raw cache");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).expect("dir mode");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("file mode");
    }
    crate::control_runner::s2b2_support::replay(&rig.0.cache_dir, &rig.0.env, &rig.0.tracker).await;
    let o = rig.0.observe().await;
    assert_eq!(up(&o), ["2", "3"]);
    let db = rig.0.snapshot().await;
    let (_, owner, _) = db.peer_by_known_disco_key(&x).expect("X resolves");
    assert_eq!(owner.id, 3, "B, installed last, owns X before it leaves");

    let o = rig.fresh(whole(&[P::new(2, 2).disco(0x10)])).await;
    assert_eq!(del(&o), ["3"]);
    let db = rig.0.snapshot().await;
    let (_, found, matched) = db
        .peer_by_known_disco_key(&x)
        .expect("X still resolves to the surviving peer");
    assert_eq!(found.id, 2);
    assert_eq!(matched, crate::peer_tracker::DiscoKeyMatch::Active);
}

/// H7: the disco state follows the row across an authority readmission and a retired control ID. A
/// row the lock evicts and a later change of the authority readmits is a new endpoint (control's
/// key only); a control ID removed and restated is a new endpoint too.
#[tokio::test]
async fn h7_disco_state_is_new_after_a_readmission_and_after_a_retired_control_id() {
    let (_rig, o) =
        Rig::script("disco_state_across_an_authority_readmission_and_a_retired_control_id").await;
    // B learned 0x14 over control's 0x13 and then left under the lock.
    assert!(row(&o[2], 3).contains(",d=14,i=13,"));
    assert_eq!(del(&o[3]), ["3"]);
    assert!(
        row(&o[4], 2).contains(",d=12,i=10,"),
        "A keeps its state across B's eviction"
    );
    // Readmitted: control's key only.
    assert_eq!(up(&o[5]), ["3"]);
    assert!(row(&o[5], 3).contains(",d=13,i=-,"), "{:?}", o[5].installed);
    assert!(row(&o[5], 2).contains(",d=12,i=10,"));
    // A's control ID retired and restated: a new endpoint.
    assert_eq!(del(&o[6]), ["2"]);
    assert!(row(&o[7], 2).contains(",d=10,i=-,"), "{:?}", o[7].installed);
    assert_eq!(o[7].peer_ids, ["2=new", "3=same"]);
    assert!(row(&o[8], 2).contains(",d=15,i=10,"));
}

/// Who-is carries the owner's groups, and a profile-only map changes them.
#[tokio::test]
async fn who_is_answers_carry_the_owners_groups() {
    let (_rig, o) = Rig::script("who_is_answers_carry_the_owner_groups").await;
    let whois = |o: &Obs| {
        o.queries
            .iter()
            .filter(|(n, _)| n == "whois")
            .map(|(_, a)| a.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(whois(&o[1]).len(), 1);
    assert!(
        whois(&o[1])[0].contains(r#"("group:eng", "eng@example.com")"#)
            || whois(&o[1])[0].contains(r#"["group:eng", "eng@example.com"]"#),
        "{:?}",
        o[1].queries
    );
    assert!(whois(&o[4])[0].contains("group:ops"), "{:?}", o[4].queries);
    assert!(!whois(&o[4])[0].contains("group:eng"));
    assert!(
        o[3].states.is_empty(),
        "a profile-only map publishes nothing"
    );
}

/// The self node's `silent-disco` attribute rides every snapshot the tracker publishes, whatever
/// caused it, and goes when a map restates a self node without it.
#[tokio::test]
async fn silent_disco_rides_every_published_snapshot() {
    let (_rig, o) = Rig::script("silent_disco_rides_the_published_snapshots").await;
    // Every step that publishes does so with the flag it should; a step that publishes nothing
    // would pass an `all` on its own, so the expected count comes first.
    assert_eq!(o[0].states.len(), 1);
    assert!(o[0].states.iter().all(|s| s.silent));
    assert!(o[1].states.is_empty());
    assert_eq!(o[2].states.len(), 1, "a republish publishes");
    assert!(
        o[2].states.iter().all(|s| s.silent),
        "a republish says so too"
    );
    assert_eq!(o[3].states.len(), 1);
    assert!(o[3].states.iter().all(|s| s.silent));
    assert_eq!(o[4].states.len(), 1);
    assert!(o[4].states.iter().all(|s| !s.silent));
}

// ---- a bus held up on purpose (review 115 round 2) -------------------------------------------

/// A message only the plug takes.
#[derive(Clone)]
struct Plug;

/// A subscriber whose handler waits for a gate, with a one-slot mailbox.
struct Plugged(Arc<tokio::sync::Semaphore>);

impl kameo::Actor for Plugged {
    type Args = Arc<tokio::sync::Semaphore>;
    type Error = crate::Error;
    async fn on_start(gate: Self::Args, _: ActorRef<Self>) -> Result<Self, Self::Error> {
        Ok(Self(gate))
    }
}

impl Message<Plug> for Plugged {
    type Reply = ();
    async fn handle(&mut self, _: Plug, _: &mut Context<Self, ()>) {
        drop(self.0.acquire().await);
    }
}

/// The held-up bus: while the gate is shut the bus actor is blocked delivering to the plug, its
/// one-slot mailbox is full, and every sender waits in tokio's first-come-first-served queue.
struct HeldBus {
    gate: Arc<tokio::sync::Semaphore>,
    _plug: ActorRef<Plugged>,
}

impl HeldBus {
    fn open(&self) {
        self.gate.add_permits(1 << 20);
    }
}

/// An environment whose bus has a one-slot mailbox. Build every actor over it before `plug_bus`.
fn plugged_env() -> crate::Env {
    let mut env = crate::peer_tracker::tka_tests::test_env();
    env.bus = kameo_actors::message_bus::MessageBus::spawn_with_mailbox(
        kameo_actors::message_bus::MessageBus::new(kameo_actors::DeliveryStrategy::Guaranteed),
        kameo::mailbox::bounded(1),
    );
    env
}

/// Shut the bus: publish plug messages until the bus mailbox is full. Everything the bus can
/// still deliver is delivered first (the runtime is single-threaded; `yield_now` runs it all), so
/// the state reached is the same every time.
async fn plug_bus(env: &crate::Env) -> HeldBus {
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let plug = Plugged::spawn_with_mailbox(gate.clone(), kameo::mailbox::bounded(1));
    env.subscribe::<Plug>(&plug).await.expect("subscribe");
    // Four plugs, each send awaited: the subscriber's handler holds one (waiting on the gate), its
    // one-slot mailbox a second, the bus is stuck handing it a third, and the bus's own one-slot
    // mailbox holds the fourth. Fewer places exist, so once the fourth send is accepted the bus is
    // blocked and a further send waits.
    for _ in 0..4 {
        env.bus
            .tell(kameo_actors::message_bus::Publish(Plug))
            .await
            .expect("the bus is alive");
    }
    until("the bus is plugged", || bus_is_full(env)).await;
    HeldBus { gate, _plug: plug }
}

/// Wait, yielding to the other tasks of this single-threaded runtime, until `ready` holds. The
/// tests wait on what they observe, not on a count of scheduler turns; a condition that never
/// comes fails after ten seconds.
async fn until(what: &str, mut ready: impl FnMut() -> bool) {
    let waiting = async {
        while !ready() {
            tokio::task::yield_now().await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .unwrap_or_else(|_| panic!("never reached: {what}"));
}

/// Whether the bus's one-slot mailbox is full, so a send to it waits. Reads the capacity only;
/// it sends nothing.
fn bus_is_full(env: &crate::Env) -> bool {
    env.bus.mailbox_sender().capacity() == Some(0)
}

/// A channel whose receiver is handed on by a relay that says when it took each item over. The
/// relay sends the item on first and signals after, so on this runtime's FIFO queue the consumer
/// has run up to its first wait when the signal is seen.
fn relayed<T: Send + 'static>() -> (
    tokio::sync::mpsc::UnboundedSender<T>,
    tokio::sync::mpsc::UnboundedReceiver<T>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (feed, mut from) = tokio::sync::mpsc::unbounded_channel::<T>();
    let (to, consumer) = tokio::sync::mpsc::unbounded_channel::<T>();
    let taken = Arc::new(AtomicUsize::new(0));
    let count = taken.clone();
    tokio::spawn(async move {
        while let Some(item) = from.recv().await {
            if to.send(item).is_err() {
                return;
            }
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    (feed, consumer, taken)
}

/// The tap's acknowledgement of each delivery: wait until it has recorded `n` messages that are
/// not the tracker's own `PeerState`.
async fn tap_has(seen: &Arc<Mutex<Vec<&'static str>>>, n: usize) {
    until("the tap has the expected deliveries", || {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|t| **t != "peer-state")
            .count()
            >= n
    })
    .await;
}

/// A1/B1: the map's two bus messages are one position in the broker's queue relative to disco
/// keys. The bus is held up; the runner's own `publish_map` blocks sending the update; the real
/// observer forwarder (`run_disco_key_observer`) then has a sighting to publish. Senders waiting on
/// a full mailbox are served in the order they queued, so without `Env::tracker_input_order` the
/// sighting would enter between the update and the `Install`. With it the bus carries update,
/// install, sighting.
#[tokio::test]
async fn a_disco_sighting_waiting_behind_a_map_comes_after_both_of_its_messages() {
    let env = plugged_env();
    let mut rig = Rig(Harness::with_env("pair-order-sighting", env.clone()).await);
    let (_tap, seen) = order_tap(&rig).await;
    let held = plug_bus(&env).await;

    let (feed, observed, taken) = relayed();
    let (_stop, shutdown) = tokio::sync::watch::channel(false);
    let step = Step::Map {
        open: SessionOpen::Fresh,
        frame: whole(&[P::new(2, 2)]),
        ack: true,
    };
    let sending = std::sync::atomic::AtomicBool::new(false);
    let map = async {
        // The join polls this first: it is at its first wait when `rest` runs.
        sending.store(true, std::sync::atomic::Ordering::SeqCst);
        rig.0.step::<Branch>(&step).await;
    };
    let rest = async {
        // `publish_map` is blocked on its first send: the map is under way, the bus is full and
        // has delivered nothing of it.
        until("the map waits on the full bus", || {
            sending.load(std::sync::atomic::Ordering::SeqCst)
                && bus_is_full(&env)
                && seen.lock().unwrap().is_empty()
        })
        .await;
        tokio::spawn(crate::direct::s2b2_support::run_observer(
            observed,
            env.clone(),
            shutdown,
        ));
        feed.send(crate::direct::DiscoKeyObserved {
            peer: PeerId(77),
            key: [0x31; 32].into(),
        })
        .expect("the forwarder is listening");
        // The forwarder has the sighting: it is blocked behind the map (on the lock, or on the
        // same full mailbox), and nothing reached the bus meanwhile.
        until("the forwarder took the sighting", || {
            taken.load(std::sync::atomic::Ordering::SeqCst) == 1
        })
        .await;
        assert!(bus_is_full(&env) && seen.lock().unwrap().is_empty());
        held.open();
    };
    tokio::join!(map, rest);
    // Each delivery is acknowledged by the tap.
    tap_has(&seen, 3).await;
    rig.0.settle().await;
    let order = seen
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|t| *t != "peer-state")
        .collect::<Vec<_>>();
    assert_eq!(order, ["update", "install", "observed"]);
}

/// A1/B1, the TSMP side: as for a sighting, a TSMP advertisement the real dataplane forwarder
/// (`forward_disco_key_adverts`) has to publish while a map is held up behind a full bus enters
/// after both of the map's messages, not between them.
#[tokio::test]
async fn a_tsmp_advert_waiting_behind_a_map_comes_after_both_of_its_messages() {
    let env = plugged_env();
    let mut rig = Rig(Harness::with_env("pair-order-advert", env.clone()).await);
    let (_tap, seen) = order_tap(&rig).await;
    let held = plug_bus(&env).await;

    let (feed, observed, taken) = relayed();
    let step = Step::Map {
        open: SessionOpen::Fresh,
        frame: whole(&[P::new(2, 2)]),
        ack: true,
    };
    let sending = std::sync::atomic::AtomicBool::new(false);
    let map = async {
        // The join polls this first: it is at its first wait when `rest` runs.
        sending.store(true, std::sync::atomic::Ordering::SeqCst);
        rig.0.step::<Branch>(&step).await;
    };
    let rest = async {
        // `publish_map` is blocked on its first send: the map is under way, the bus is full and
        // has delivered nothing of it.
        until("the map waits on the full bus", || {
            sending.load(std::sync::atomic::Ordering::SeqCst)
                && bus_is_full(&env)
                && seen.lock().unwrap().is_empty()
        })
        .await;
        tokio::spawn(crate::dataplane::s2b2_support::forward_adverts(
            observed,
            env.clone(),
        ));
        feed.send((
            PeerId(77),
            ts_packet::tsmp::DiscoKeyAdvertisement {
                src: "192.0.2.77".parse().unwrap(),
                dst: "192.0.2.1".parse().unwrap(),
                key: [0x31; 32],
            },
        ))
        .expect("the forwarder is listening");
        // The forwarder has the advertisement: it is blocked behind the map (on the lock, or on
        // the same full mailbox), and nothing reached the bus meanwhile.
        until("the forwarder took the advertisement", || {
            taken.load(std::sync::atomic::Ordering::SeqCst) == 1
        })
        .await;
        assert!(bus_is_full(&env) && seen.lock().unwrap().is_empty());
        held.open();
    };
    tokio::join!(map, rest);
    // Each delivery is acknowledged by the tap.
    tap_has(&seen, 3).await;
    rig.0.settle().await;
    let order = seen
        .lock()
        .unwrap()
        .iter()
        .copied()
        .filter(|t| *t != "peer-state")
        .collect::<Vec<_>>();
    assert_eq!(order, ["update", "install", "advert"]);
}

/// A1/B1, the outcome the order protects (base's): A holds TSMP key T (0x11) over control's key X
/// (0x10, inactive). Control changes X to Y (0x12) and a sighting under X is published right
/// behind that map, with nothing between. The map is applied first, so X is no longer one of A's
/// keys and the sighting is refused: Y is the inactive key and T stays active. (Had the sighting
/// come first the tracker would have switched to X and then the map would have made Y active.)
#[tokio::test]
async fn a_sighting_under_the_replaced_key_right_behind_the_map_is_refused() {
    let mut rig = Rig::new("pair-outcome").await;
    rig.fresh(whole(&[P::new(2, 2).disco(0x10)])).await;
    rig.step(Step::Tsmp { peer: 2, key: 0x11 }).await;
    let peer = rig.0.peer_id(2).await;
    rig.0
        .step::<Branch>(&Step::Map {
            open: SessionOpen::Continuing,
            frame: changed(&[P::new(2, 2).disco(0x12)]),
            ack: true,
        })
        .await;
    rig.0
        .env
        .publish(crate::direct::DiscoKeyObserved {
            peer,
            key: [0x10; 32].into(),
        })
        .await
        .expect("published");
    let o = rig.0.observe().await;
    assert!(
        row(&o, 2).contains(",d=11,i=12,"),
        "Y inactive, X refused, T active: {:?}",
        o.installed
    );
    assert_eq!(
        up(&o),
        ["2"],
        "the map's own change is the only publication"
    );
}

/// B2: a parked query and the peer watch are released before the publication. The bus is held up
/// so the tracker's `PeerState` publication blocks; the `Install` is told to the tracker directly.
/// While it blocks on the bus the parked queries have been answered and the watch updated.
#[tokio::test]
async fn the_parked_queries_and_the_watch_are_released_before_the_publication() {
    let env = plugged_env();
    let mut rig = Rig(Harness::with_env("release-first", env.clone()).await);
    rig.0.step::<Branch>(&Step::Query).await;
    // The tracker has taken the queries (its mailbox is in order) and parked them.
    rig.0.settle().await;
    assert!(rig.0.parked_answered().iter().all(|(_, done)| !done));
    let held = plug_bus(&env).await;

    let folded = Arc::new(
        Arc::<FoldedMap>::default()
            .with_response(whole(&[P::new(2, 2)]).as_bytes())
            .expect("a frame"),
    );
    let (_update, install) = map_messages(
        &mut rig.0.projection,
        SessionOpen::Fresh,
        folded,
        None,
        rig.0.epoch,
    );
    rig.0.tracker.tell(install).await.expect("alive");
    until("the queries are answered and the watch is updated", || {
        rig.0.parked_answered().iter().all(|(_, done)| *done) && rig.0.watch_updated()
    })
    .await;
    assert!(bus_is_full(&env));
    assert_eq!(rig.0.published_so_far(), 0, "the publication is blocked");
    assert_eq!(
        rig.0.watched_now(),
        ["n2"],
        "the watch holds A before the publication"
    );

    held.open();
    until("the PeerState is delivered", || {
        rig.0.published_so_far() == 1
    })
    .await;
    rig.0.settle().await;
    assert_eq!(rig.0.published_so_far(), 1);
}

/// B2, the other end: the publication is sent, and the queries and the watch are done, while the
/// cache acknowledgement is still blocked. A first map whose frame withdraws the cache grant
/// makes the acknowledgement wait for the held cache I/O; the tracker is busy in it (a probe is
/// not answered), and yet the `PeerState` has been received and the queries and watch are done.
#[tokio::test]
async fn the_publication_comes_before_the_cache_acknowledgement_blocks() {
    let mut rig = Rig::new("publish-first").await;
    rig.0.step::<Branch>(&Step::Query).await;
    let withdrawn = format!(
        r#"{{"Node": {}, "Peers": [{}]}}"#,
        self_json().replace(
            r#""CapMap": {"cache-network-maps": null}"#,
            r#""CapMap": {}"#
        ),
        P::new(2, 2).json()
    );
    let held = rig.0.writer.hold_io().await;
    rig.0
        .step::<Branch>(&Step::Map {
            open: SessionOpen::Fresh,
            frame: withdrawn,
            ack: true,
        })
        .await;
    until(
        "the PeerState went out, the queries and the watch are done",
        || {
            rig.0.published_so_far() == 1
                && rig.0.parked_answered().iter().all(|(_, done)| *done)
                && rig.0.watch_updated()
        },
    )
    .await;
    let probe = std::future::IntoFuture::into_future(rig.0.tracker.ask(Probe));
    tokio::pin!(probe);
    tokio::select! {
        _ = &mut probe => panic!("the tracker is not blocked in the acknowledgement"),
        _ = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
    assert_eq!(rig.0.published_so_far(), 1, "the PeerState went out");
    assert!(
        rig.0.parked_answered().iter().all(|(_, done)| *done),
        "{:?}",
        rig.0.parked_answered()
    );
    assert!(rig.0.watch_updated());
    drop(held);
    probe.await.expect("alive");
}

// ---- the epoch fence for the timer and the clock (A3) -----------------------------------------

/// An authority trusting every one of `signers`.
fn authority_of(signers: &[ed25519_dalek::SigningKey]) -> ts_tka::Authority {
    ts_tka::Authority::from_state(
        ts_tka::AumHash([0; 32]),
        ts_tka::State {
            keys: signers
                .iter()
                .map(|signer| ts_tka::Key {
                    kind: ts_tka::KeyKind::Ed25519,
                    votes: 1,
                    public: signer.verifying_key().to_bytes().to_vec(),
                })
                .collect(),
        },
    )
}

/// A map of A (signed by the first key) and B (signed by the second) is installed with a cache
/// acknowledgement under an authority trusting both. A logout then moves the shared epoch cell, and
/// before its `Reset` reaches the tracker the authority cell holds one the stopped sync committed:
/// it rejects A. `step` is the notification that arrives in that window.
async fn the_old_map_is_not_judged_between_the_epoch_move_and_the_reset(step: Step, name: &str) {
    let mut rig = Rig::new(name).await;
    rig.0
        .tka_tx
        .send_replace(Some(Arc::new(authority_of(&[trusted(), other_trusted()]))));
    let o = rig
        .fresh(whole(&[
            P::new(2, 2).signed(&trusted()),
            P::new(3, 3).signed(&other_trusted()),
        ]))
        .await;
    assert_eq!(up(&o), ["2", "3"]);
    assert_eq!(o.cache, "peers=[2, 3] dns=None");

    let moved = rig.0.epoch.next();
    rig.0.epoch_tx.send_replace(moved);
    rig.0
        .tka_tx
        .send_replace(Some(Arc::new(authority_of(&[other_trusted()]))));
    let o = rig.step(step).await;
    assert!(o.states.is_empty(), "nothing published: {:?}", o.states);
    assert_eq!(o.installed.len(), 2, "nothing evicted: {:?}", o.installed);
    assert_eq!(o.watched, ["n2", "n3"]);
    assert_eq!(o.cache, "peers=[2, 3] dns=None", "no cache write");

    // The Reset the runner publishes behind the epoch move withdraws everything.
    let o = rig.step(Step::Logout).await;
    assert_eq!(del(&o), ["2", "3"]);
    assert!(o.installed.is_empty());
}

/// H3 (A3): the expiry timer's pass does not judge the old map under the new authority.
#[tokio::test]
async fn h3_a_timer_pass_between_the_epoch_move_and_the_reset_judges_nothing() {
    the_old_map_is_not_judged_between_the_epoch_move_and_the_reset(Step::Timer, "h3-fence").await;
}

/// H4 (A3): neither does a change of control's clock (two hours ahead: a sample that leaves the
/// clock as it was is not acted on at all).
#[tokio::test]
async fn h4_a_clock_change_between_the_epoch_move_and_the_reset_judges_nothing() {
    the_old_map_is_not_judged_between_the_epoch_move_and_the_reset(
        Step::Sample { ahead: 7200 },
        "h4-fence",
    )
    .await;
}

// ---- per-signature admission at the installer, with distinct control IDs (A4) -----------------

/// The mixed batch of `tka_active_full_admits_only_authorized_in_mixed_batch`
/// (`tka_authority_watch_enables_then_clears_enforcement`,
/// `tka_authority_install_reevaluates_already_admitted_peers`), through the bus with a control ID
/// of its own for each row: a good signature, none, and the good one with its last byte flipped.
/// Under the lock only the good row is installed; with no lock all three; and when the lock comes
/// on the other two leave and when it goes off they return.
#[tokio::test]
async fn the_installer_admits_only_the_authorized_row_of_a_mixed_batch() {
    let mut rig = Rig::new("mixed-batch").await;
    let good = P::new(2, 2).signed(&trusted());
    let mut bad = P::new(4, 4).signed(&trusted());
    let sig = bad.sig.as_mut().unwrap();
    *sig.last_mut().unwrap() ^= 0xff;
    let batch = whole(&[good.clone(), P::new(3, 3), bad]);

    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig.fresh(batch.clone()).await;
    assert_eq!(up(&o), ["2"]);
    assert_eq!(o.watched, ["n2"]);
    assert_eq!(o.cache, "peers=[2] dns=None");

    let o = rig.step(Step::Authority(Lock::Off)).await;
    assert_eq!(up(&o), ["3", "4"], "no lock: every row is admitted");
    let o = rig.step(Step::Authority(Lock::Trusting)).await;
    assert_eq!(del(&o), ["3", "4"], "the lock evicts the other two");
    assert_eq!(o.watched, ["n2"]);
}

/// `tka_full_duplicate_stable_id_judges_each_node_on_its_own_signature`, through the bus: two
/// control IDs share one stable ID, one row signed and one not, the unsigned last. Under the lock
/// the signed row is installed and the unsigned one is not, whatever they share.
#[tokio::test]
async fn the_installer_judges_two_control_ids_of_one_stable_id_each_on_its_own_signature() {
    let mut rig = Rig::new("dup-stable").await;
    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig
        .fresh(whole(&[
            P::new(2, 2).signed(&trusted()).stable_as(9),
            P::new(3, 3).stable_as(9),
        ]))
        .await;
    assert_eq!(up(&o), ["2"]);
    assert!(
        o.installed.iter().all(|r| !r.starts_with("3:")),
        "the unsigned twin is not installed: {:?}",
        o.installed
    );
    assert_eq!(o.cache, "peers=[2] dns=None");
}

/// `tka_empty_keyset_authority_admits_all`, through the bus: a lock whose keyset is empty admits
/// every row (the brick guard), signed or not.
#[tokio::test]
async fn the_installer_admits_every_row_under_an_empty_keyset() {
    let mut rig = Rig::new("empty-keyset").await;
    rig.0.tka_tx.send_replace(Some(Arc::new(authority_of(&[]))));
    let o = rig
        .fresh(whole(&[P::new(2, 2).signed(&trusted()), P::new(3, 3)]))
        .await;
    assert_eq!(up(&o), ["2", "3"]);
}

/// `a_locally_expired_successor_keeps_its_live_predecessor`, through the bus: B is A's rotation
/// successor and B's key is locally expired when the map is installed, so it does not obsolete A:
/// under the lock A is installed (B's broken key fails the lock).
#[tokio::test]
async fn the_installer_keeps_the_predecessor_of_an_expired_rotation_successor() {
    let mut rig = Rig::new("expired-successor").await;
    rig.step(Step::Authority(Lock::Trusting)).await;
    let o = rig
        .fresh(whole(&[
            P::pivot(2, &trusted()),
            P::successor(3, &trusted()).expiring(-60),
        ]))
        .await;
    assert_eq!(up(&o), ["2"], "{:?}", o.installed);
    assert_eq!(o.watched, ["n2"]);
}
