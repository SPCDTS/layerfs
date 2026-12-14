//! Per-phase diagnostic recording and structured refusal / missing shaping
//! for `workspace.resume`.
use layerfs_home::reply::outcome::with_next;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use std::time::Instant;

/// One recorded stage in `workspace.resume`.
#[derive(Clone, Debug)]
struct StepEntry {
    step: &'static str,
    status: &'static str,
    ms: i64,
}

impl StepEntry {
    fn to_sdk(&self) -> SdkValue {
        SdkValue::map([
            ("step", SdkValue::text(self.step)),
            ("status", SdkValue::text(self.status)),
            ("ms", SdkValue::Int(self.ms)),
        ])
    }
}

/// Accumulates stage timings and enriches failures with `phase`,
/// `last_completed_step`, and `steps`.
#[derive(Default)]
pub(super) struct StepRecorder {
    last_completed: Option<&'static str>,
    entries: Vec<StepEntry>,
}

impl StepRecorder {
    pub(super) fn ok(&mut self, step: &'static str, started: Instant) {
        self.last_completed = Some(step);
        self.entries.push(StepEntry {
            step,
            status: "ok",
            ms: elapsed_ms(started),
        });
    }

    pub(super) fn fail(
        &mut self,
        step: &'static str,
        started: Instant,
        refusal: SdkRefusal,
    ) -> SdkRefusal {
        self.entries.push(StepEntry {
            step,
            status: "failed",
            ms: elapsed_ms(started),
        });
        let last = self.last_completed.unwrap_or("none");
        let refusal = with_next(refusal, "outcome", SdkValue::text("failed"));
        let refusal = with_next(refusal, "phase", SdkValue::text(step));
        let refusal = with_next(refusal, "last_completed_step", SdkValue::text(last));
        with_next(refusal, "steps", self.steps_sdk())
    }

    pub(super) fn missing(
        &mut self,
        step: &'static str,
        missing_kind: &'static str,
        started: Instant,
        total_started: Instant,
        message: String,
    ) -> SdkValue {
        self.entries.push(StepEntry {
            step,
            status: "missing",
            ms: elapsed_ms(started),
        });
        let last = self.last_completed.unwrap_or("none");
        SdkValue::map([
            ("ok", SdkValue::Bool(false)),
            ("outcome", SdkValue::text("missing")),
            ("missing", SdkValue::text(missing_kind)),
            ("failed_step", SdkValue::text(step)),
            ("last_completed_step", SdkValue::text(last)),
            ("steps", self.steps_sdk()),
            ("duration_ms", SdkValue::Int(elapsed_ms(total_started))),
            ("error", SdkValue::text("NotFound")),
            ("message", SdkValue::text(message)),
        ])
    }

    pub(super) fn steps_sdk(&self) -> SdkValue {
        SdkValue::List(self.entries.iter().map(StepEntry::to_sdk).collect())
    }
}

fn elapsed_ms(started: Instant) -> i64 {
    i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX)
}
