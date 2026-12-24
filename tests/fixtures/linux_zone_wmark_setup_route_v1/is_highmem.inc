static inline int is_highmem(const struct zone *zone)
{
	return is_highmem_idx(zone_idx(zone));
}
