//! One blocking worker owns the hook. No application mutex crosses the panic boundary.
use reelback_core::{AuthHook, PeerId, transport_framing::fault::AUTH_UNAVAILABLE};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;
use tokio::sync::mpsc;
use tokio::sync::oneshot;

struct Request {
    payload: Vec<u8>,
    deadline: Instant,
    reply: oneshot::Sender<Result<PeerId, u16>>,
}

#[derive(Clone)]
/// Clonable sender to a single, panic-isolated authentication worker.
pub struct AuthExecutor(mpsc::Sender<Request>);

impl AuthExecutor {
    /// Reject invalid channel capacities before starting the thread.
    pub fn start(
        mut hook: impl AuthHook + Send + 'static,
        capacity: usize,
    ) -> std::io::Result<Self> {
        if capacity == 0 || capacity > tokio::sync::Semaphore::MAX_PERMITS {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid auth capacity",
            ));
        }
        let (tx, mut rx) = mpsc::channel::<Request>(capacity);
        // Closing all senders stops the worker. A synchronous hook cannot be interrupted,
        // so never join it on a runtime thread or launch replacement workers on timeout.
        std::thread::Builder::new()
            .name("reelback-auth".into())
            .spawn(move || {
                while let Some(job) = rx.blocking_recv() {
                    if job.reply.is_closed() || Instant::now() >= job.deadline {
                        continue;
                    }
                    match catch_unwind(AssertUnwindSafe(|| hook.authenticate(&job.payload))) {
                        Ok(result) => {
                            let _ = job.reply.send(result);
                        }
                        Err(_) => {
                            // Discard potentially inconsistent hook state. Closing the receiver
                            // also fails queued and future requests with the same code.
                            break;
                        }
                    }
                }
            })?;
        Ok(Self(tx))
    }

    /// Enqueue and wait within one deadline. Cancellation skips stale queued work.
    pub async fn authenticate(&self, payload: Vec<u8>, deadline: Instant) -> Result<PeerId, u16> {
        let (reply, rx) = oneshot::channel();
        if Instant::now() >= deadline {
            return Err(AUTH_UNAVAILABLE);
        }
        tokio::time::timeout_at(deadline.into(), async {
            self.0
                .send(Request {
                    payload,
                    deadline,
                    reply,
                })
                .await
                .map_err(|_| AUTH_UNAVAILABLE)?;
            rx.await.unwrap_or(Err(AUTH_UNAVAILABLE))
        })
        .await
        .unwrap_or(Err(AUTH_UNAVAILABLE))
    }
}
