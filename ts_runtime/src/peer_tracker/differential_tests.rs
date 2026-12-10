//! The differential test of S2b-2 (`docs/S2B-SCOPE.md` §4(b)): the same frame scripts through the
//! pre-cutover tracker (S2b-1, `4c3ec9e0`) and through `Install` / `Reset`.
//!
//! The base's transcripts are recorded in `testdata/s2b2_differential_base.txt` (its header names
//! the commit and the command). A script not tagged with a C-row must give exactly the base's
//! transcript; a tagged script differs from it only in the steps that file lists, each compared as the complete
//! ordered event sequence (the base's, then the branch's).

#[path = "differential_script.rs"]
mod script;

mod host_tests;

use std::{collections::BTreeMap, sync::Arc};

use ts_control::{FoldedMap, NetmapCacheAck, SessionOpen};

use crate::control_runner::{map_messages, s2b2_support};

use self::script::{Driver, Harness, scripts, transcript};
use super::Reset;

/// The branch's driver: what the runner publishes for a map, a replay and a logout.
struct Branch;

impl Driver for Branch {
    /// What `Message<Status>` publishes for an accepted map: the runner's own `map_messages`
    /// (the legacy projection and the `Install` built from it) and its own `publish_map` (the
    /// `StateUpdate`, then the `Install`, on the bus). The handler itself needs a live control
    /// client, so the `Status` message is not sent; everything it hands the bus is the runner's code.
    async fn map(
        h: &mut Harness,
        open: SessionOpen,
        folded: Arc<FoldedMap>,
        ack: Option<NetmapCacheAck>,
    ) {
        let (update, install) = map_messages(&mut h.projection, open, folded, ack, h.epoch);
        s2b2_support::publish_map(&h.env, Arc::new(update), install).await;
    }

    async fn replay(h: &mut Harness) {
        s2b2_support::replay(&h.cache_dir, &h.env, &h.tracker).await;
    }

    /// `ControlRunner::enter_epoch`, as far as the tracker sees it: the epoch moved first
    /// (`Backend::logout`), then `Reset` on the bus, then the control time and the projection are
    /// cleared. `enter_epoch` itself needs a whole runner, so this repeats its three steps.
    async fn logout(h: &mut Harness) {
        h.epoch = h.epoch.next();
        h.epoch_tx.send_replace(h.epoch);
        h.env
            .publish(Reset { epoch: h.epoch })
            .await
            .expect("the bus is alive");
        h.time_tx.send_replace(None);
        h.projection.reset();
    }
}

/// Every script's transcript on the branch, in order, as the fixture lays them out.
async fn branch_transcripts() -> BTreeMap<&'static str, String> {
    let mut out = BTreeMap::new();
    for s in scripts() {
        out.insert(s.name, transcript::<Branch>(&s).await);
    }
    out
}

/// Writes the branch's transcripts to `$S2B2_TRANSCRIPT_OUT`, to compare against the base's by hand.
#[tokio::test]
#[ignore = "a recorder, run by hand"]
async fn record_the_branch_transcripts() {
    let path = std::env::var("S2B2_TRANSCRIPT_OUT").expect("S2B2_TRANSCRIPT_OUT");
    let all = branch_transcripts().await;
    std::fs::write(path, all.values().cloned().collect::<String>()).expect("write");
}

/// One allowance of `testdata/s2b2_c_rows.txt`: a step of a C-tagged script whose observations the
/// row changes, with the complete ordered event lines of the base (`old`) and of the branch (`new`).
struct CStep {
    script: String,
    step: usize,
    label: String,
    row: String,
    go: String,
    old: Vec<String>,
    new: Vec<String>,
}

fn c_steps() -> Vec<CStep> {
    let mut out: Vec<CStep> = Vec::new();
    for line in include_str!("testdata/s2b2_c_rows.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        if let Some(head) = line.strip_prefix("@@ ") {
            let f = head.splitn(5, " | ").collect::<Vec<_>>();
            out.push(CStep {
                script: f[0].into(),
                step: f[1].parse().expect("a step number"),
                label: f[2].into(),
                row: f[3].into(),
                go: f[4].into(),
                old: vec![],
                new: vec![],
            });
        } else if let Some(l) = line.strip_prefix("< ") {
            out.last_mut().expect("a header").old.push(l.into());
        } else if let Some(l) = line.strip_prefix("> ") {
            out.last_mut().expect("a header").new.push(l.into());
        }
    }
    // One allowance per script step: the comparator takes the first it finds, so a second entry
    // for the same key would sit in the fixture unchecked.
    let mut keys = std::collections::BTreeSet::new();
    for c in &out {
        assert!(
            keys.insert((c.script.clone(), c.step)),
            "two allowances for step {} of {}",
            c.step,
            c.script
        );
    }
    out
}

/// The base's transcripts by script, from the fixture.
fn base_transcripts() -> BTreeMap<String, String> {
    let mut out = BTreeMap::<String, String>::new();
    let mut name = None::<String>;
    for line in include_str!("testdata/s2b2_differential_base.txt").lines() {
        if let Some(n) = line.strip_prefix("## ") {
            name = Some(n.to_string());
        }
        if let Some(n) = &name {
            let t = out.entry(n.clone()).or_default();
            t.push_str(line);
            t.push('\n');
        }
    }
    out
}

/// One script's transcript as `(label, lines)` per step.
fn steps(transcript: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for line in transcript.lines().skip(1) {
        if let Some(label) = line.strip_prefix("### ") {
            out.push((label.to_string(), Vec::new()));
        } else if let Some((_, lines)) = out.last_mut() {
            lines.push(line.to_string());
        }
    }
    out
}

/// The same scripts the pre-cutover tracker ran (the fixture) give the same observations through
/// `Install` / `Reset`, except where a C-row changes the behaviour, and each such difference is
/// the one `testdata/s2b2_c_rows.txt` lists, step by step: every `PeerState` (upserts, deletions, rows), the peer watch, the
/// netmap cache, the parked queries and the installed rows with their `PeerId` continuity.
#[tokio::test]
async fn the_branch_matches_the_base_transcripts_except_the_c_rows() {
    let base = base_transcripts();
    let branch = branch_transcripts().await;
    assert_eq!(
        base.keys().map(String::as_str).collect::<Vec<_>>(),
        branch.keys().copied().collect::<Vec<_>>(),
        "the fixture holds exactly the scripts"
    );

    let allowed = c_steps();
    let mut rows_seen = std::collections::BTreeSet::new();
    for script in scripts() {
        let (old_steps, new_steps) = (steps(&base[script.name]), steps(&branch[script.name]));
        assert_eq!(old_steps.len(), new_steps.len(), "{}", script.name);
        let mine = allowed
            .iter()
            .filter(|c| c.script == script.name)
            .collect::<Vec<_>>();
        // A script without a C-row has no allowance; one with a row has only that row's.
        assert!(
            mine.iter().all(|c| Some(c.row.as_str()) == script.c_row),
            "{}: allowances of another row",
            script.name
        );
        assert_eq!(
            mine.is_empty(),
            script.c_row.is_none(),
            "{}: exactly the tagged scripts have allowances",
            script.name
        );
        for (i, ((label, before), (label2, after))) in old_steps.iter().zip(&new_steps).enumerate()
        {
            assert_eq!(label, label2, "{} step {i}", script.name);
            match mine.iter().find(|c| c.step == i) {
                // The step the row changes: the complete ordered events of each side, as written.
                Some(c) => {
                    assert_eq!(&c.label, label, "{} step {i}", script.name);
                    assert_ne!(c.old, c.new, "{} step {i}: not a difference", script.name);
                    assert_eq!(
                        before, &c.old,
                        "{} step {i} {label:?}: the base's events ({}, Go {})",
                        script.name, c.row, c.go
                    );
                    assert_eq!(
                        after, &c.new,
                        "{} step {i} {label:?}: the branch's events ({}, Go {})",
                        script.name, c.row, c.go
                    );
                }
                // Every other step: the same events, in the same order, the same number of times.
                None => assert_eq!(
                    before, after,
                    "{} step {i} {label:?}: no C-row allows a difference",
                    script.name
                ),
            }
        }
        for c in &mine {
            assert!(c.step < old_steps.len(), "{}: step {}", script.name, c.step);
            rows_seen.insert(c.row.clone());
        }
    }
    assert_eq!(
        rows_seen.into_iter().collect::<Vec<_>>(),
        ["C1", "C2", "C3", "C4"],
        "each C-row has a script with an allowance"
    );
    for c in &allowed {
        assert!(
            scripts().iter().any(|s| s.name == c.script),
            "an allowance for a script that does not exist: {}",
            c.script
        );
    }
}
