//! Per-request observations from the actual prefilter and the hydrated residual batch.
use super::*;
use std::{collections::BTreeMap, sync::Mutex};
use tracing::instrument::WithSubscriber;
use tracing_subscriber::prelude::*;

#[derive(Clone, Default)]
struct Reads(Arc<Mutex<BTreeMap<String, [u64; 2]>>>);
#[derive(Default)]
struct Sample {
    stage: String,
    rows: u64,
    bytes: u64,
}
impl tracing::field::Visit for Sample {
    fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
        if f.name() == "stage" {
            self.stage = v.to_owned();
        }
    }
    fn record_u64(&mut self, f: &tracing::field::Field, v: u64) {
        match f.name() {
            "rows" => self.rows = v,
            "payload_bytes" => self.bytes = v,
            _ => {}
        }
    }
    fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
}
impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Reads {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut sample = Sample::default();
        event.record(&mut sample);
        if !sample.stage.is_empty() {
            let mut all = self.0.lock().unwrap();
            let total = all.entry(sample.stage).or_default();
            total[0] += sample.rows;
            total[1] += sample.bytes;
        }
    }
}
pub(super) async fn measure<T>(
    name: &str,
    attempt: impl std::future::Future<Output = Result<T>>,
) -> Result<(T, BTreeMap<String, [u64; 2]>)> {
    let reads = Reads::default();
    let subscriber = tracing_subscriber::registry().with(reads.clone().with_filter(
        tracing_subscriber::filter::filter_fn(|m| m.target() == "rss_mdm.query_read"),
    ));
    let start = tokio::time::Instant::now();
    let value = attempt.with_subscriber(subscriber).await?;
    let counts = std::mem::take(&mut *reads.0.lock().unwrap());
    eprintln!(
        "directory_read {}",
        json!({"trial":name,"elapsed_us":start.elapsed().as_micros(),"stage_rows_bytes":counts})
    );
    Ok((value, counts))
}
