static inline unsigned int order_to_pindex(int migratetype, int order)
{
	if (IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE)) {
		bool movable = migratetype == MIGRATE_MOVABLE;

		if (order > PAGE_ALLOC_COSTLY_ORDER)
			return NR_LOWORDER_PCP_LISTS + movable;
	}

	return (MIGRATE_PCPTYPES * order) + migratetype;
}

static inline int pindex_to_order(unsigned int pindex)
{
	int order = pindex / MIGRATE_PCPTYPES;

	if (IS_ENABLED(CONFIG_TRANSPARENT_HUGEPAGE)) {
		if (pindex >= NR_LOWORDER_PCP_LISTS)
			order = HPAGE_PMD_ORDER;
	}

	return order;
}

static inline bool pcp_allowed_order(unsigned int order)
{
	if (order <= PAGE_ALLOC_COSTLY_ORDER)
		return true;
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
	if (is_pmd_order(order))
		return true;
#endif
	return false;
}
