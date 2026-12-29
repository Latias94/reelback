//! Bounded, deadline-aware authentication for mutable hooks, concurrent callbacks and host decisions.
use reelback_core::{AuthHook, PeerId, transport_framing::fault::AUTH_UNAVAILABLE};
use reelback_core::{PendingAuthId, PendingAuthRequest};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::Semaphore;
use tokio::sync::mpsc;
use tokio::sync::oneshot;

struct Request {
    payload: Vec<u8>,
    deadline: Instant,
    reply: oneshot::Sender<Result<PeerId, u16>>,
}

type Decision = Result<PeerId, u16>;
type Callback = dyn Fn(&[u8]) -> Decision + Send + Sync;

#[derive(Clone)]
enum Backend {
    Channel(mpsc::Sender<Request>),
    Concurrent {
        callback: Arc<Callback>,
        permits: Arc<Semaphore>,
    },
}

/// Bounded authentication endpoint cloned into each pending handshake.
#[derive(Clone)]
pub struct AuthExecutor(Backend);

/// Host half of a deferred listener. Dropping it cancels outstanding replies.
pub struct DeferredAuthChannel {
    requests: mpsc::Receiver<Request>,
    pending: BTreeMap<PendingAuthId, oneshot::Sender<Decision>>,
    next: u64,
}
impl DeferredAuthChannel {
    pub(crate) fn poll(&mut self, out: &mut Vec<PendingAuthRequest>) {
        self.pending.retain(|_, tx| !tx.is_closed());
        for _ in 0..self.requests.len() {
            let Ok(job) = self.requests.try_recv() else {
                break;
            };
            if job.reply.is_closed() || Instant::now() >= job.deadline {
                continue;
            }
            let Some(next) = self.next.checked_add(1) else {
                break;
            };
            self.next = next;
            let id = PendingAuthId(next);
            self.pending.insert(id, job.reply);
            out.push(PendingAuthRequest {
                id,
                payload: job.payload.into(),
            });
        }
    }
    pub(crate) fn complete(&mut self, id: PendingAuthId, result: Decision) {
        if let Some(reply) = self.pending.remove(&id) {
            let _ = reply.send(result);
        }
    }
}

fn validate_capacity(capacity: usize) -> std::io::Result<()> {
    if capacity == 0 || capacity > Semaphore::MAX_PERMITS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid auth capacity",
        ));
    }
    Ok(())
}

impl AuthExecutor {
    /// Reject invalid channel capacities before starting the thread.
    pub fn start(
        mut hook: impl AuthHook + Send + 'static,
        capacity: usize,
    ) -> std::io::Result<Self> {
        validate_capacity(capacity)?;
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
        Ok(Self(Backend::Channel(tx)))
    }

    /// Run shared callbacks on Tokio's blocking pool with at most capacity invocations.
    /// An expired invocation retains its permit until the synchronous callback exits.
    pub fn start_concurrent(
        callback: impl Fn(&[u8]) -> Result<PeerId, u16> + Send + Sync + 'static,
        capacity: usize,
    ) -> std::io::Result<Self> {
        validate_capacity(capacity)?;
        Ok(Self(Backend::Concurrent {
            callback: Arc::new(callback),
            permits: Arc::new(Semaphore::new(capacity)),
        }))
    }

    pub(crate) fn deferred(capacity: usize) -> std::io::Result<(Self, DeferredAuthChannel)> {
        validate_capacity(capacity)?;
        let (tx, requests) = mpsc::channel(capacity);
        Ok((
            Self(Backend::Channel(tx)),
            DeferredAuthChannel {
                requests,
                pending: BTreeMap::new(),
                next: 0,
            },
        ))
    }

    /// Enqueue and wait within one deadline. Cancellation skips stale queued work.
    pub async fn authenticate(&self, payload: Vec<u8>, deadline: Instant) -> Result<PeerId, u16> {
        let (reply, rx) = oneshot::channel();
        if Instant::now() >= deadline {
            return Err(AUTH_UNAVAILABLE);
        }
        tokio::time::timeout_at(deadline.into(), async {
            let sender = match &self.0 {
                Backend::Channel(tx) => tx,
                Backend::Concurrent { callback, permits } => {
                    let permit = permits
                        .clone()
                        .acquire_owned()
                        .await
                        .map_err(|_| AUTH_UNAVAILABLE)?;
                    let callback = callback.clone();
                    tokio::task::spawn_blocking(move || {
                        let _permit = permit;
                        if !reply.is_closed() && Instant::now() < deadline {
                            let result = catch_unwind(AssertUnwindSafe(|| callback(&payload)))
                                .unwrap_or(Err(AUTH_UNAVAILABLE));
                            let _ = reply.send(result);
                        }
                    });
                    return rx.await.unwrap_or(Err(AUTH_UNAVAILABLE));
                }
            };
            sender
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
