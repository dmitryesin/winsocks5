// Copyright (C) 2026 Dmitry Esin
// SPDX-License-Identifier: GPL-3.0-only
// This software is provided without warranty. See LICENSE for details.

//! Bounded per-direction queues. Reservations cover both queued and running jobs.

use super::{Result, internal};
use std::collections::VecDeque;
use std::sync::{
    Arc, Condvar, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::{thread, time::Duration};
use windows_sys::Win32::Networking::WinSock::WSAENOBUFS;

#[cfg(test)]
const QUEUE_IDLE: Duration = Duration::from_millis(20);
#[cfg(not(test))]
const QUEUE_IDLE: Duration = Duration::from_secs(1);

const MAX_QUEUE_OPERATIONS: usize = 128;
const MAX_QUEUE_BYTES: usize = 2 * 1024 * 1024;
const MAX_UDP_OPERATIONS: usize = 1024;
const MAX_UDP_OPERATION_BYTES: usize = 16 * 1024 * 1024;
static UDP_USAGE: Mutex<Usage> = Mutex::new(Usage {
    operations: 0,
    bytes: 0,
});

#[derive(Default)]
struct Usage {
    operations: usize,
    bytes: usize,
}

impl Usage {
    fn admit(&self, bytes: usize, max_operations: usize, max_bytes: usize) -> bool {
        self.operations < max_operations && bytes <= max_bytes - self.bytes
    }

    fn add(&mut self, bytes: usize) {
        self.operations += 1;
        self.bytes += bytes;
    }

    fn remove(&mut self, bytes: usize) {
        self.operations -= 1;
        self.bytes -= bytes;
    }
}

pub(super) struct Reservation {
    queue: Weak<Queue>,
    bytes: usize,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let queue = self.queue.upgrade();
        let mut total = UDP_USAGE.lock().unwrap();
        if let Some(queue) = queue.as_ref() {
            queue.usage.lock().unwrap().remove(self.bytes);
        }
        total.remove(self.bytes);
    }
}

struct Job {
    cancelled: Arc<AtomicBool>,
    run: Box<dyn FnOnce() + Send>,
}
#[derive(Default)]
pub(super) struct Queue {
    jobs: Mutex<VecDeque<Job>>,
    usage: Mutex<Usage>,
    available: Condvar,
    running: AtomicBool,
    #[cfg(test)]
    exit_hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}
impl Queue {
    pub(super) fn reserve(self: &Arc<Self>, bytes: usize) -> Result<Reservation> {
        let mut total = UDP_USAGE.lock().unwrap();
        let mut local = self.usage.lock().unwrap();
        if !local.admit(bytes, MAX_QUEUE_OPERATIONS, MAX_QUEUE_BYTES)
            || !total.admit(bytes, MAX_UDP_OPERATIONS, MAX_UDP_OPERATION_BYTES)
        {
            return Err(WSAENOBUFS);
        }
        local.add(bytes);
        total.add(bytes);
        Ok(Reservation {
            queue: Arc::downgrade(self),
            bytes,
        })
    }

    pub(super) fn submit(
        self: &Arc<Self>,
        cancelled: Arc<AtomicBool>,
        run: Box<dyn FnOnce() + Send>,
    ) -> Result<()> {
        let mut queue = self.jobs.lock().unwrap();
        if !self.running.load(Ordering::Acquire) {
            let owner = self.clone();
            thread::Builder::new()
                .spawn(move || internal(|| owner.consume()))
                .map_err(|_| WSAENOBUFS)?;
            self.running.store(true, Ordering::Release);
        }
        queue.push_back(Job { cancelled, run });
        self.available.notify_one();
        Ok(())
    }
    fn consume(&self) {
        loop {
            let queue = self.jobs.lock().unwrap();
            let mut queue = self
                .available
                .wait_timeout_while(queue, QUEUE_IDLE, |q| q.is_empty())
                .unwrap()
                .0;
            if queue.is_empty() {
                #[cfg(test)]
                {
                    let hook = self.exit_hook.lock().unwrap().take();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                // Keep the queue locked until running is cleared so submit either
                // queues behind this worker or starts a fresh one.
                self.running.store(false, Ordering::Release);
                return;
            }
            let job = queue.pop_front().unwrap();
            drop(queue);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (job.run)()));
        }
    }
    pub(super) fn cancel_queued(&self) {
        let mut jobs = self.jobs.lock().unwrap();
        let mut cancelled = Vec::new();
        let mut i = 0;
        while i < jobs.len() {
            if jobs[i].cancelled.load(Ordering::Acquire) {
                cancelled.push(jobs.remove(i).unwrap());
            } else {
                i += 1;
            }
        }
        drop(jobs);
        for job in cancelled {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (job.run)()));
        }
    }

    pub(super) fn has_waiting(&self) -> bool {
        self.jobs
            .lock()
            .unwrap()
            .iter()
            .any(|job| !job.cancelled.load(Ordering::Acquire))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn cancelled_queued_job_completes_while_active_job_is_blocked() {
        let queue = Arc::new(Queue::default());
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        queue
            .submit(
                Arc::new(AtomicBool::new(false)),
                Box::new(move || {
                    started_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                }),
            )
            .unwrap();
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let cancelled = Arc::new(AtomicBool::new(false));
        queue
            .submit(
                cancelled.clone(),
                Box::new(move || {
                    done_tx.send(()).unwrap();
                }),
            )
            .unwrap();
        cancelled.store(true, Ordering::Release);
        queue.cancel_queued();
        let completed = done_rx.recv_timeout(Duration::from_secs(2));
        release_tx.send(()).unwrap();
        completed.expect("queued cancellation waited for active operation");
    }

    #[test]
    fn submit_racing_with_worker_exit_is_not_lost() {
        let queue = Arc::new(Queue::default());
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        *queue.exit_hook.lock().unwrap() = Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv().unwrap();
        }));
        let (first_tx, first_rx) = mpsc::channel();
        queue
            .submit(
                Arc::new(AtomicBool::new(false)),
                Box::new(move || first_tx.send(()).unwrap()),
            )
            .unwrap();
        first_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            queue.jobs.try_lock().is_err(),
            "worker exited without holding queue lock"
        );

        let (attempt_tx, attempt_rx) = mpsc::channel();
        let (submitted_tx, submitted_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let owner = queue.clone();
        let submitter = thread::spawn(move || {
            attempt_tx.send(()).unwrap();
            owner
                .submit(
                    Arc::new(AtomicBool::new(false)),
                    Box::new(move || done_tx.send(()).unwrap()),
                )
                .unwrap();
            submitted_tx.send(()).unwrap();
        });
        attempt_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let blocked = matches!(
            submitted_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        release_tx.send(()).unwrap();
        submitted_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        submitter.join().unwrap();
        assert!(blocked, "submit bypassed the exiting worker's lock");
    }

    #[test]
    fn udp_queue_limits_operation_count_and_bytes_until_release() {
        let queue = Arc::new(Queue::default());
        let mut operations: Vec<_> = (0..MAX_QUEUE_OPERATIONS)
            .map(|_| queue.reserve(0).unwrap())
            .collect();
        assert!(matches!(queue.reserve(0), Err(WSAENOBUFS)));
        drop(operations.pop());
        let full = queue.reserve(MAX_QUEUE_BYTES).unwrap();
        drop(operations);
        assert!(matches!(queue.reserve(1), Err(WSAENOBUFS)));
        drop(full);
        assert!(queue.reserve(1).is_ok());
    }
}
