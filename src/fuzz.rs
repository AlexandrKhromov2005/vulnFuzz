#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FuzzPhase {
    Mutations,
    Dse,
}

#[derive(Debug)]
pub struct PhaseScheduler {
    seed: u64,
    normal_count: u64,
    dse_count: u64,
}

impl PhaseScheduler {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            normal_count: 0,
            dse_count: 0,
        }
    }

    pub fn next(&mut self, dse_ready: bool, solver_budget_available: bool) -> FuzzPhase {
        let use_dse = dse_ready
            && solver_budget_available
            && self.normal_count > 0
            && self.normal_count > self.dse_count.saturating_mul(4);
        if use_dse {
            self.dse_count = self.dse_count.saturating_add(1);
            FuzzPhase::Dse
        } else {
            self.normal_count = self.normal_count.saturating_add(1);
            FuzzPhase::Mutations
        }
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }
}
