use crate::io_loop::driver::state::LoopState;
use crate::io_loop::task_shutdown::{TASK_SHUTDOWN_GRACE, drain_tasks};
use crate::io_loop::udp_assoc::drain_udp_association_tasks;

impl LoopState {
    /// # Cancel safety:
    /// Cancel-safe. The channels close before the first await. All three drains abort unfinished tasks on drop.
    pub(in crate::io_loop) async fn shutdown(&mut self) {
        self.pending_uid_packets.clear(&mut self.dns_cache);
        let udp_tasks = self.udp_associations.take_tasks(&mut self.dns_cache);
        drop(self.dns_req_tx.take());
        drop(self.dns_resp_rx.take());
        tokio::join!(
            crate::io_loop::bridge::shutdown_active_sessions(
                &mut self.sessions,
                &mut self.socket_set,
                &mut self.dns_cache
            ),
            drain_udp_association_tasks(udp_tasks),
            drain_tasks(self.dns_worker.take().into_iter().collect(), TASK_SHUTDOWN_GRACE),
        );
    }
}
