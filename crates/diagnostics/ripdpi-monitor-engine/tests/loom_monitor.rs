//! Loom concurrency tests for the `MonitorSession` synchronisation pattern.
//!
//! Since `MonitorSession` uses `std::sync` primitives internally, these tests
//! replicate the same synchronisation pattern with `loom::sync` to exhaustively
//! verify that all interleavings of start/cancel/destroy are safe.
//!
//! Run with: cargo test -p ripdpi-monitor-engine --features loom -- loom

#[cfg(feature = "loom")]
mod tests {
    use loom::sync::atomic::{AtomicBool, Ordering};
    use loom::sync::{Arc, Mutex};
    use loom::thread::{self, JoinHandle};

    /// Minimal model of `MonitorSession`'s synchronisation pattern.
    ///
    /// Mirrors the three fields of `MonitorSession` using loom primitives so that
    /// loom can exhaustively explore all thread interleavings.
    struct MonitorModel {
        cancel: Arc<AtomicBool>,
        worker: Arc<Mutex<Option<JoinHandle<()>>>>,
        // Guarded by the worker lock at both admission and publication.
        control: Mutex<(bool, bool)>, // (starting, destroyed)
    }

    impl MonitorModel {
        fn new() -> Self {
            Self {
                cancel: Arc::new(AtomicBool::new(false)),
                worker: Arc::new(Mutex::new(None)),
                control: Mutex::new((false, false)),
            }
        }

        /// Admit, release the locks for the platform callback, then publish.
        fn start_scan<F: FnOnce() + Send + 'static>(&self, scan_fn: F) -> bool {
            {
                let slot = self.worker.lock().unwrap();
                let mut control = self.control.lock().unwrap();
                if slot.is_some() || control.0 || control.1 {
                    return false;
                }
                control.0 = true;
                self.cancel.store(false, Ordering::Release);
            }
            let mut guard = self.worker.lock().unwrap();
            let mut control = self.control.lock().unwrap();
            control.0 = false;
            if control.1 {
                return false;
            }
            let cancel = self.cancel.clone();
            let handle = thread::spawn(move || {
                // Worker checks cancel flag before doing work -- same as production
                // run_scan which polls `cancel` throughout its execution.
                if !cancel.load(Ordering::Acquire) {
                    scan_fn();
                }
            });
            *guard = Some(handle);
            true
        }

        fn cancel_scan(&self) {
            self.cancel.store(true, Ordering::Release);
        }

        fn try_join_worker(&self) {
            let handle = self.worker.lock().unwrap().take();
            if let Some(handle) = handle {
                handle.join().unwrap();
            }
        }

        fn destroy(&self) {
            let handle = {
                let mut worker = self.worker.lock().unwrap();
                self.control.lock().unwrap().1 = true;
                self.cancel_scan();
                worker.take()
            };
            if let Some(handle) = handle {
                handle.join().unwrap();
            }
        }
    }

    #[test]
    fn loom_start_then_destroy_no_deadlock() {
        loom::model(|| {
            let model = Arc::new(MonitorModel::new());

            let m1 = model.clone();
            let t_start = thread::spawn(move || m1.start_scan(|| {}));

            let m2 = model.clone();
            let t_destroy = thread::spawn(move || {
                m2.destroy();
            });

            t_start.join().unwrap();
            t_destroy.join().unwrap();
            assert!(model.cancel.load(Ordering::Acquire));
            assert!(!model.start_scan(|| {}));
            assert!(model.worker.lock().unwrap().is_none());
        });
    }

    #[test]
    fn loom_concurrent_start_rejected() {
        loom::model(|| {
            let model = Arc::new(MonitorModel::new());

            let m1 = model.clone();
            let t1 = thread::spawn(move || m1.start_scan(|| {}));

            let m2 = model.clone();
            let t2 = thread::spawn(move || m2.start_scan(|| {}));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();

            // Exactly one concurrent start must win; the other must be rejected.
            assert_ne!(r1, r2, "exactly one concurrent start must win");

            model.destroy();
        });
    }

    #[test]
    fn loom_cancel_signals_worker() {
        loom::model(|| {
            let model = Arc::new(MonitorModel::new());
            let saw_work = Arc::new(AtomicBool::new(false));

            let saw = saw_work.clone();
            let started = model.start_scan(move || {
                // scan_fn only runs if the worker observed cancel=false at spawn time.
                saw.store(true, Ordering::Relaxed);
            });
            assert!(started);

            let m1 = model.clone();
            let t_cancel = thread::spawn(move || m1.cancel_scan());
            t_cancel.join().unwrap();

            model.try_join_worker();

            // Cancel flag must be set after cancel_scan in all interleavings.
            assert!(model.cancel.load(Ordering::Acquire));
        });
    }
}
