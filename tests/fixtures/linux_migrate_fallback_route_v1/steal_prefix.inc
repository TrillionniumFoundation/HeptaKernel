	for (current_order = order; current_order < NR_PAGE_ORDERS; current_order++) {
		enum fallback_result result;

		area = &(zone->free_area[current_order]);
		result = find_suitable_fallback(area, current_order, start_migratetype,
						false, &fallback_mt);
		if (result == FALLBACK_EMPTY)
			continue;
