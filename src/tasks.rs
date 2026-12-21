use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::storage::SessionKey;

#[derive(Debug, Clone)]
struct ActiveTask {
    started_at: Instant,
    model: String,
    cancel: CancellationToken,
    generation: u64,
}

#[derive(Debug, Clone)]
pub enum TaskStartError {
    UserBusy { elapsed: Duration, model: String },
    GlobalCapacityReached { limit: usize },
    ShuttingDown,
}

/// Manages per-topic serialized execution, global concurrency limits, clean task cancellation,
/// and per-session generation tracking to prevent late replies after session deletion.
pub struct TaskManager {
    active_by_session: Arc<Mutex<HashMap<SessionKey, ActiveTask>>>,
    session_generations: Arc<Mutex<HashMap<SessionKey, u64>>>,
    global_semaphore: Arc<Semaphore>,
    max_concurrent: usize,
    shutdown_token: CancellationToken,
}

impl TaskManager {
    pub fn new(max_concurrent: usize, shutdown_token: CancellationToken) -> Self {
        Self {
            active_by_session: Arc::new(Mutex::new(HashMap::new())),
            session_generations: Arc::new(Mutex::new(HashMap::new())),
            global_semaphore: Arc::new(Semaphore::new(max_concurrent)),
            max_concurrent,
            shutdown_token,
        }
    }

    /// Attempt to start a task for `key` (`(user_id, chat_id, thread_id)`).
    /// Prevents concurrent tasks within the same topic while allowing different topics
    /// of the same user to run concurrently up to `max_concurrent`.
    pub fn try_start_for(
        &self,
        key: SessionKey,
        model: String,
    ) -> Result<(TaskGuard, CancellationToken), TaskStartError> {
        if self.shutdown_token.is_cancelled() {
            return Err(TaskStartError::ShuttingDown);
        }

        let mut map = self
            .active_by_session
            .lock()
            .unwrap_or_else(|p| p.into_inner());

        if let Some(existing) = map.get(&key) {
            return Err(TaskStartError::UserBusy {
                elapsed: existing.started_at.elapsed(),
                model: existing.model.clone(),
            });
        }

        let permit = self
            .global_semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| TaskStartError::GlobalCapacityReached {
                limit: self.max_concurrent,
            })?;

        let generation = {
            let gens = self
                .session_generations
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            gens.get(&key).copied().unwrap_or(0)
        };

        let cancel = self.shutdown_token.child_token();
        map.insert(
            key,
            ActiveTask {
                started_at: Instant::now(),
                model,
                cancel: cancel.clone(),
                generation,
            },
        );

        let guard = TaskGuard {
            key,
            generation,
            active_by_session: Arc::clone(&self.active_by_session),
            _permit: permit,
        };

        Ok((guard, cancel))
    }

    /// Legacy convenience wrapper for main private chat (`chat_id == user_id as i64`, `thread_id == None`).
    pub fn try_start(
        &self,
        user_id: u64,
        model: String,
    ) -> Result<(TaskGuard, CancellationToken), TaskStartError> {
        self.try_start_for(SessionKey::main_chat(user_id, user_id as i64), model)
    }

    /// Cancel an active task for `key`. Returns how long it had been running if one existed.
    pub fn cancel_session(&self, key: SessionKey) -> Option<Duration> {
        let map = self
            .active_by_session
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.get(&key).map(|task| {
            task.cancel.cancel();
            task.started_at.elapsed()
        })
    }

    /// Invalidate `key`'s generation (blocking any late in-flight reply or session write)
    /// and cancel its active task if one is running.
    pub fn invalidate_and_cancel(&self, key: SessionKey) -> Option<Duration> {
        {
            let mut gens = self
                .session_generations
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let entry = gens.entry(key).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        self.cancel_session(key)
    }

    /// Check whether `generation` is still the current generation for `key`.
    /// Returns `false` if the session was deleted/invalidated after the task started.
    pub fn is_generation_current(&self, key: SessionKey, generation: u64) -> bool {
        let gens = self
            .session_generations
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        gens.get(&key).copied().unwrap_or(0) == generation
    }

    pub fn cancel_user(&self, user_id: u64) -> Option<Duration> {
        self.cancel_session(SessionKey::main_chat(user_id, user_id as i64))
    }

    /// Check if `key` currently has a running task.
    pub fn session_task_status(&self, key: SessionKey) -> Option<(Duration, String)> {
        let map = self
            .active_by_session
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.get(&key)
            .map(|t| (t.started_at.elapsed(), t.model.clone()))
    }

    pub fn user_task_status(&self, user_id: u64) -> Option<(Duration, String)> {
        self.session_task_status(SessionKey::main_chat(user_id, user_id as i64))
    }

    /// Return all thread IDs (`None` for Main Chat, `Some(tid)` for topics) currently
    /// running a task for `(user_id, chat_id)`.
    pub fn running_threads_for_user(&self, user_id: u64, chat_id: i64) -> Vec<Option<i32>> {
        let map = self
            .active_by_session
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.keys()
            .filter(|k| k.user_id == user_id && k.chat_id == chat_id)
            .map(|k| k.thread_id)
            .collect()
    }

    pub fn active_count(&self) -> usize {
        self.active_by_session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    pub fn cancel_all(&self) {
        self.shutdown_token.cancel();
    }
}

/// RAII guard that releases the session's active task slot and global semaphore permit on drop.
pub struct TaskGuard {
    key: SessionKey,
    generation: u64,
    active_by_session: Arc<Mutex<HashMap<SessionKey, ActiveTask>>>,
    _permit: OwnedSemaphorePermit,
}

impl TaskGuard {
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        let mut map = self
            .active_by_session
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if map
            .get(&self.key)
            .is_some_and(|task| task.generation == self.generation)
        {
            map.remove(&self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prevents_concurrent_tasks_for_same_user_and_cleans_up_on_drop() {
        let shutdown = CancellationToken::new();
        let mgr = TaskManager::new(2, shutdown);

        let (guard1, token1) = mgr
            .try_start(100, "gemini-4-carbon-medium".to_string())
            .unwrap();
        assert_eq!(mgr.active_count(), 1);
        assert!(mgr.user_task_status(100).is_some());

        // Second request for same user is rejected immediately
        let err = mgr
            .try_start(100, "gemini-4-carbon-medium".to_string())
            .err()
            .unwrap();
        assert!(matches!(err, TaskStartError::UserBusy { .. }));

        // Cancellation triggers the task's token
        assert!(mgr.cancel_user(100).is_some());
        assert!(token1.is_cancelled());

        // Dropping guard frees the slot
        drop(guard1);
        assert_eq!(mgr.active_count(), 0);
        assert!(mgr
            .try_start(100, "gemini-4-carbon-medium".to_string())
            .is_ok());
    }

    #[test]
    fn enforces_global_capacity_limit() {
        let shutdown = CancellationToken::new();
        let mgr = TaskManager::new(1, shutdown);

        let (_g1, _) = mgr
            .try_start(1, "gemini-4-carbon-medium".to_string())
            .unwrap();
        let err = mgr
            .try_start(2, "gemini-4-carbon-medium".to_string())
            .err()
            .unwrap();
        assert!(matches!(
            err,
            TaskStartError::GlobalCapacityReached { limit: 1 }
        ));
    }

    #[test]
    fn isolates_topics_for_concurrency_cancellation_and_late_reply_invalidation() {
        let shutdown = CancellationToken::new();
        let mgr = TaskManager::new(3, shutdown);

        let topic_a = SessionKey::new(100, 100, Some(10));
        let topic_b = SessionKey::new(100, 100, Some(20));

        // Same user can run tasks concurrently in two different topics
        let (guard_a, token_a) = mgr
            .try_start_for(topic_a, "gemini-4-carbon-medium".to_string())
            .unwrap();
        let (guard_b, token_b) = mgr
            .try_start_for(topic_b, "gemini-4-neon-high".to_string())
            .unwrap();
        assert_eq!(mgr.active_count(), 2);
        assert!(mgr.is_generation_current(topic_a, guard_a.generation()));
        assert!(mgr.is_generation_current(topic_b, guard_b.generation()));

        // Deleting/invalidating Topic A cancels ONLY Topic A and invalidates its generation
        assert!(mgr.invalidate_and_cancel(topic_a).is_some());
        assert!(token_a.is_cancelled());
        assert!(!token_b.is_cancelled());
        assert!(!mgr.is_generation_current(topic_a, guard_a.generation()));
        assert!(mgr.is_generation_current(topic_b, guard_b.generation()));

        drop(guard_a);
        assert_eq!(mgr.active_count(), 1);
        assert!(mgr.session_task_status(topic_a).is_none());
        assert!(mgr.session_task_status(topic_b).is_some());

        drop(guard_b);
        assert_eq!(mgr.active_count(), 0);
    }
}
