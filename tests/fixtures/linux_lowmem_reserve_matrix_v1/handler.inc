static int lowmem_reserve_ratio_sysctl_handler(const struct ctl_table *table,
		int write, void *buffer, size_t *length, loff_t *ppos)
{
	struct ctl_table tmp = *table;
	int ratio[ARRAY_SIZE(sysctl_lowmem_reserve_ratio)];
	int rc;

	if (!write)
		return proc_dointvec_minmax(table, write, buffer, length, ppos);

	/*
	 * proc_dointvec_max() works incrementally. Use a buffer and only set
	 * the values if all of them parse cleanly.
	 */
	memcpy(ratio, sysctl_lowmem_reserve_ratio, sizeof(ratio));
	tmp.data = ratio;

	rc = proc_dointvec_minmax(&tmp, write, buffer, length, ppos);
	if (rc)
		return rc;

	memcpy(sysctl_lowmem_reserve_ratio, ratio, sizeof(ratio));
	setup_per_zone_lowmem_reserve();

	return 0;
}
