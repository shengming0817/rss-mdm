//! Per-test instrumentation of the production reader and evaluator; independent runs never share counts.
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tracing::{
    Event, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{Layer, layer::Context};

#[derive(Clone, Default)]
pub(super) struct Counts(Arc<Mutex<BTreeMap<&'static str, u64>>>);
impl Counts {
    pub fn get(&self, name: &str) -> u64 {
        self.0.lock().unwrap()[name]
    }
}
impl Visit for Counts {
    fn record_u64(&mut self, field: &Field, value: u64) {
        *self.0.lock().unwrap().entry(field.name()).or_default() += value;
    }
    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}
impl<S: Subscriber> Layer<S> for Counts {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if event.metadata().target() == "asset_evaluation" {
            event.record(&mut self.clone());
        }
    }
}
