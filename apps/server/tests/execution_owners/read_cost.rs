//! Per-request observations from the actual prefilter and the hydrated residual batch.
use super::*;
use std::{collections::BTreeMap, sync::Mutex};
use tracing_subscriber::prelude::*;

#[derive(Clone, Default)]
struct Reads(Arc<Mutex<BTreeMap<String, [u64; 3]>>>);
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
            total[2] += 1;
        }
    }
}
pub(super) async fn measure<T>(
    context: &Context,
    route: &str,
    name: &str,
    attempt: impl std::future::Future<Output = Result<T>>,
) -> Result<(T, BTreeMap<String, [u64; 3]>)> {
    // nextest runs each T2 case in a process. The HTTP gateway spawns the
    // authorized operation, so its observer must also cover the spawned task.
    static PROCESS: std::sync::OnceLock<Reads> = std::sync::OnceLock::new();
    let reads = PROCESS.get_or_init(|| {
        let reads = Reads::default();
        let subscriber = tracing_subscriber::registry().with(reads.clone().with_filter(
            tracing_subscriber::filter::filter_fn(|m| m.target() == "rss_mdm.query_read"),
        ));
        tracing::subscriber::set_global_default(subscriber)
            .expect("one directory observer per case");
        reads
    });
    reads.0.lock().unwrap().clear();
    let sample = Uuid::new_v4();
    // The disposable database logs the markers and the measured executor in
    // PostgreSQL order. Each directory has one sequential observer in this DB.
    let marker = |edge: &str| {
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "DO $$BEGIN RAISE LOG 'rss_mdm_trial {route} {sample} {edge}'; END$$"
        )))
        .execute(&context.operator)
    };
    marker("begin").await?;
    let clock = crate::clock::monotonic();
    let start = clock.now();
    let result = attempt.await;
    let elapsed = clock.now().saturating_duration_since(start).as_micros();
    marker("end").await?;
    let value = result?;
    let counts = std::mem::take(&mut *reads.0.lock().unwrap());
    let residual = match route {
        "operations" => "operations.classified",
        "self_service" => "self_service.qualified",
        _ => anyhow::bail!("unknown residual route {route}"),
    };
    let calls = counts.get(residual).map_or(0, |v| v[2]);
    eprintln!(
        "directory_read {}",
        json!({"sample":sample,"trial":name,"elapsed_us":elapsed,"stage_rows_bytes_calls":counts,"residual_calls":calls})
    );
    Ok((value, counts))
}
