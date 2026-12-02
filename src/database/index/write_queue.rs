use super::Indexer;
use crate::errors::{NyxError, NyxResult};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use std::sync::Arc;

type IndexWriteJob = Box<dyn FnOnce(&mut Indexer) -> NyxResult<()> + Send + 'static>;

#[derive(Default)]
struct IndexWriteReport {
    error_count: usize,
    samples: Vec<String>,
}

impl IndexWriteReport {
    fn record(&mut self, err: impl ToString) {
        self.error_count += 1;
        if self.samples.len() < 8 {
            self.samples.push(err.to_string());
        }
    }
}

/// Bounded handle for submitting persisted-index writes.
///
/// The scanner can keep parsing in parallel while this sender applies
/// backpressure when SQLite's single writer falls behind.
#[derive(Clone)]
pub(crate) struct IndexWriteSender {
    tx: crossbeam_channel::Sender<IndexWriteJob>,
}

impl IndexWriteSender {
    pub(crate) fn enqueue<F>(&self, job: F) -> NyxResult<()>
    where
        F: FnOnce(&mut Indexer) -> NyxResult<()> + Send + 'static,
    {
        self.tx
            .send(Box::new(job))
            .map_err(|_| NyxError::Msg("database writer stopped before accepting write".into()))
    }
}

///
/// SQLite permits many readers but only one writer. Parallel scans should
/// therefore submit analyzed file results here instead of letting every
/// Rayon worker compete for the writer lock.
pub(crate) struct IndexWriteQueue {
    tx: IndexWriteSender,
    handle: std::thread::JoinHandle<IndexWriteReport>,
}

impl IndexWriteQueue {
    pub(crate) fn start(
        project: impl Into<String>,
        pool: Arc<Pool<SqliteConnectionManager>>,
    ) -> Self {
        let capacity = std::env::var("NYX_INDEX_WRITE_QUEUE_MAX")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|n| *n >= 1)
            .unwrap_or_else(|| (num_cpus::get() * 2).max(64));
        Self::start_with_capacity(project, pool, capacity)
    }

    pub(crate) fn start_with_capacity(
        project: impl Into<String>,
        pool: Arc<Pool<SqliteConnectionManager>>,
        capacity: usize,
    ) -> Self {
        let project = project.into();
        let (tx, rx) = crossbeam_channel::bounded::<IndexWriteJob>(capacity.max(1));
        let handle = std::thread::spawn(move || {
            let mut report = IndexWriteReport::default();
            let mut idx = match Indexer::from_pool(&project, &pool) {
                Ok(idx) => idx,
                Err(err) => {
                    report.record(format!("writer init: {err}"));
                    return report;
                }
            };

            for job in rx {
                if let Err(err) = job(&mut idx) {
                    report.record(err);
                }
            }

            report
        });

        Self {
            tx: IndexWriteSender { tx },
            handle,
        }
    }

    pub(crate) fn sender(&self) -> super::IndexWriteSender {
        self.tx.clone()
    }

    pub(crate) fn finish(self, stage: &str) -> NyxResult<()> {
        let Self { tx, handle } = self;
        drop(tx);
        let report = handle
            .join()
            .map_err(|_| NyxError::Msg(format!("{stage} database writer panicked")))?;
        if report.error_count == 0 {
            return Ok(());
        }

        let mut details = report.samples;
        if report.error_count > details.len() {
            details.push(format!(
                "... and {} more",
                report.error_count - details.len()
            ));
        }

        Err(NyxError::Msg(format!(
            "{stage} failed to persist scan state: {}",
            details.join("; ")
        )))
    }
}
