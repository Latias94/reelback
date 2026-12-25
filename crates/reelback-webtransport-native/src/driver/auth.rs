//! One blocking worker owns the hook. No application mutex crosses the panic boundary.
use super::{AuthHook, PeerId, mpsc};
use std::panic::{AssertUnwindSafe, catch_unwind};
use tokio::sync::oneshot;
use tokio::time::Instant;

struct Request {
    payload: Vec<u8>,
    deadline: Instant,
    reply: oneshot::Sender<Result<PeerId, u16>>,
}

#[derive(Clone)]
pub(super) struct AuthExecutor(mpsc::Sender<Request>);

impl AuthExecutor {
    pub(super) fn start(
        mut hook: impl AuthHook + Send + 'static,
        capacity: usize,
    ) -> std::io::Result<Self> {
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

    pub(super) async fn authenticate(
        &self,
        payload: Vec<u8>,
        deadline: Instant,
    ) -> Result<PeerId, u16> {
        let (reply, rx) = oneshot::channel();
        self.0
            .send(Request {
                payload,
                deadline,
                reply,
            })
            .await
            .map_err(|_| 500u16)?;
        rx.await.unwrap_or(Err(500))
    }
}
