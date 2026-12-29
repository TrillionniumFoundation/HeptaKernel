static inline int tg_tasks(struct task_group *tg)
{
	return max(1, atomic_long_read(&tg->runnable_avg) >> SCHED_CAPACITY_SHIFT);
}

static long calc_tasks_shares(struct cfs_rq *cfs_rq)
{
	struct task_group *tg = cfs_rq->tg;
	int nr = tg_tasks(tg);
	long tg_shares = READ_ONCE(tg->shares);
	return __calc_smp_shares(cfs_rq, nr * tg_shares, nr * tg_shares);
}

static long calc_max_shares(struct cfs_rq *cfs_rq)
{
	struct task_group *tg = cfs_rq->tg;
	int nr = tg_cpus(tg);
	long tg_shares = READ_ONCE(tg->shares);
	long max_shares = scale_load(sched_prio_to_weight[0]);
	return __calc_smp_shares(cfs_rq, tg_shares * nr, max_shares);
}

static long calc_concur_shares(struct cfs_rq *cfs_rq)
{
	struct task_group *tg = cfs_rq->tg;
	int nr = min(tg_tasks(tg), tg_cpus(tg));
	long tg_shares = READ_ONCE(tg->shares);
	return __calc_smp_shares(cfs_rq, nr * tg_shares, nr * tg_shares);
}

static long calc_smp_shares(struct cfs_rq *cfs_rq)
{
	struct task_group *tg = cfs_rq->tg;
	long tg_shares = READ_ONCE(tg->shares);
	return __calc_smp_shares(cfs_rq, tg_shares, tg_shares);
}

static long calc_up_shares(struct cfs_rq *cfs_rq)
{
	struct task_group *tg = cfs_rq->tg;
	return READ_ONCE(tg->shares);
}
