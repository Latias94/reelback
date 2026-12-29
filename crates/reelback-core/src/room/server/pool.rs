//! Persistent native workers. Only owned peer boxes and immutable world data cross threads.
use super::*;
use alloc::sync::Arc;
use std::{sync::mpsc, thread};

struct World {
    tick: CompletedTick,
    simulation_tick: CompletedTick,
    config: ServerRoomConfig,
    schemas: SchemaTable,
    shadow: ShadowTable,
    dependencies: EntityMetaTable,
    despawned: GlobalDespawns,
}
impl World {
    fn context(&self) -> PackContext<'_> {
        PackContext {
            simulation_tick: self.simulation_tick,
            tick: self.tick,
            config: &self.config,
            schemas: &self.schemas,
            shadow: &self.shadow,
            dependencies: &self.dependencies,
            globally_despawned: &self.despawned,
        }
    }
}
type Batch = Vec<(SessionId, Box<InGamePeerState>)>;
struct Job {
    world: Arc<World>,
    batch: Batch,
}
impl Job {
    fn run(mut self) -> (Batch, bool) {
        let mut completed = Vec::with_capacity(self.batch.len());
        let mut panicked = false;
        let world = self.world;
        for (sid, mut peer) in self.batch.drain(..) {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let context = world.context();
                peer.work.prepared = Some(context.prepare(&mut peer));
                peer
            }));
            match result {
                Ok(peer) => completed.push((sid, peer)),
                Err(_) => {
                    // Drop the potentially half-mutated peer so the coordinator disconnects it
                    // fail-closed, while continuing to return all healthy peers in the batch.
                    panicked = true;
                }
            }
        }
        // Release the world Arc before returning the completed batch.
        drop(world);
        (completed, panicked)
    }
}
struct Worker {
    send: mpsc::SyncSender<Job>,
    done: mpsc::Receiver<(Batch, bool)>,
    handle: thread::JoinHandle<()>,
    scratch: Batch,
}
impl Worker {
    fn spawn() -> Option<Self> {
        let (send, recv) = mpsc::sync_channel::<Job>(1);
        let (reply, done) = mpsc::sync_channel(1);
        let handle = thread::Builder::new()
            .name("reelback-pack".into())
            .spawn(move || {
                while let Ok(job) = recv.recv() {
                    if reply.send(job.run()).is_err() {
                        break;
                    }
                }
            })
            .ok()?;
        Some(Self {
            send,
            done,
            handle,
            scratch: Vec::new(),
        })
    }
}
#[derive(Default)]
pub(super) struct WorkerPool(Vec<Worker>);
impl Drop for WorkerPool {
    fn drop(&mut self) {
        for worker in self.0.drain(..) {
            drop(worker.send);
            let _ = worker.handle.join();
        }
    }
}
impl ServerRoom {
    // Move the world once, without cloning schemas, shadow words or dependency edges.
    // The caller handles the final partition while the other workers are busy.
    pub(super) fn prepare_pooled(&mut self, tick: CompletedTick) -> Result<bool, ReplicationError> {
        let threshold = self.config.parallel_peer_threshold.max(2);
        if self.peers.len() < threshold || self.config.parallel_max_threads == 1 {
            return Ok(false);
        }
        let count = self.in_game_peer_count();
        if count < threshold {
            return Ok(false);
        }
        let limit = match self.config.parallel_max_threads {
            0 => {
                static AUTO: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
                *AUTO.get_or_init(|| thread::available_parallelism().map_or(1, usize::from))
            }
            n => n,
        };
        let workers = &mut self.workers.0;
        while workers.len() + 1 < count.min(limit) {
            let Some(worker) = Worker::spawn() else {
                break;
            };
            workers.push(worker);
        }
        if workers.is_empty() {
            return Ok(false);
        }
        let world = Arc::new(World {
            tick,
            simulation_tick: self.timeline.simulation_tick,
            config: self.config,
            schemas: core::mem::take(&mut self.schemas),
            shadow: core::mem::take(&mut self.shadow),
            dependencies: core::mem::replace(
                &mut self.dependencies,
                EntityMetaTable::new(&SchemaTable::new()),
            ),
            despawned: core::mem::take(&mut self.globally_despawned),
        });
        let active = workers.len().min(count - 1);
        let mut peers = self.peers.iter_mut().filter(|(_, p)| p.game().is_some());
        let mut dispatched = alloc::vec![false; active];
        let mut dead = alloc::vec![false; active];
        let mut panicked = false;
        for (index, worker) in workers.iter_mut().take(active).enumerate() {
            let size = count / (active + 1) + usize::from(index < count % (active + 1));
            for (&sid, peer) in peers.by_ref().take(size) {
                if let PeerPhase::InGame(game) =
                    core::mem::replace(&mut peer.state, PeerPhase::Packing)
                {
                    worker.scratch.push((sid, game));
                }
            }
            let job = Job {
                world: world.clone(),
                batch: core::mem::take(&mut worker.scratch),
            };
            if let Err(err) = worker.send.send(job) {
                let (done_batch, p) = err.0.run();
                worker.scratch = done_batch;
                panicked |= p;
                if let Some(slot) = dead.get_mut(index) {
                    *slot = true;
                }
                break;
            }
            if let Some(slot) = dispatched.get_mut(index) {
                *slot = true;
            }
        }
        {
            let context = world.context();
            for (_, peer) in peers {
                if let Some(game) = peer.game_mut() {
                    game.work.prepared = Some(context.prepare(game));
                }
            }
        }
        let mut failed = panicked;
        for (index, worker) in workers.iter_mut().take(active).enumerate() {
            if dispatched.get(index).copied().unwrap_or(false) {
                match worker.done.recv() {
                    Ok((batch, p)) => {
                        worker.scratch = batch;
                        failed |= p;
                    }
                    Err(_) => {
                        failed = true;
                        if let Some(slot) = dead.get_mut(index) {
                            *slot = true;
                        }
                    }
                }
            }
            for (sid, game) in worker.scratch.drain(..) {
                if let Some(peer) = self.peers.get_mut(&sid) {
                    peer.state = PeerPhase::InGame(game);
                }
            }
        }
        // Join & prune any dead workers BEFORE unwrapping `world` so every Arc clone is dropped
        // and the room's schemas/shadow/dependencies are guaranteed to be restored.
        for index in (0..active).rev() {
            if dead.get(index).copied().unwrap_or(false) {
                let worker = self.workers.0.remove(index);
                drop(worker.send);
                let _ = worker.handle.join();
            }
        }
        // Fail-closed disconnect any peer still left in `PeerPhase::Packing` (never `Entering`).
        let mut orphaned = Vec::new();
        for (&sid, peer) in &mut self.peers {
            if matches!(peer.state, PeerPhase::Packing) {
                peer.state = PeerPhase::Disconnecting;
                orphaned.push(sid);
            }
        }
        for sid in orphaned {
            self.mux.disconnect(
                sid,
                DisconnectReason::TransportFault(crate::TransportFaultKind::IoError),
            );
        }
        let world = match Arc::try_unwrap(world) {
            Ok(w) => w,
            Err(world) => {
                // Force-drain remaining workers so every Arc clone is dropped and world state is restored.
                for worker in self.workers.0.drain(..) {
                    drop(worker.send);
                    let _ = worker.handle.join();
                }
                let Ok(w) = Arc::try_unwrap(world) else {
                    return Err(ReplicationError::PreparedBatchMismatch);
                };
                failed = true;
                w
            }
        };
        self.schemas = world.schemas;
        self.shadow = world.shadow;
        self.dependencies = world.dependencies;
        self.globally_despawned = world.despawned;
        if failed {
            return Err(ReplicationError::PreparedBatchMismatch);
        }
        Ok(true)
    }
}

#[cfg(test)]
impl ServerRoom {
    pub(crate) fn worker_ids(&self) -> Vec<thread::ThreadId> {
        self.workers
            .0
            .iter()
            .map(|w| w.handle.thread().id())
            .collect()
    }
}
