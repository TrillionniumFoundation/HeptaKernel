static inline unsigned long req_phys_gap_mask(const struct request *req)
{
	return ~(((1 << req->phys_gap_bit) >> 1) - 1);
}

static inline unsigned short req_get_ioprio(struct request *req)
{
	if (req->bio)
		return req->bio->bi_ioprio;
	return 0;
}
