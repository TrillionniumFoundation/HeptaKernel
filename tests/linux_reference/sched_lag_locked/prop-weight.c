static __always_inline
unsigned long __calc_prop_weight(struct cfs_rq *cfs_rq, struct sched_entity *se,
				 unsigned long weight)
{
	weight *= se->load.weight;
	if (parent_entity(se))
		weight /= cfs_rq->load.weight;
	else
		weight /= NICE_0_LOAD;

	return max(weight, MIN_SHARES);
}
