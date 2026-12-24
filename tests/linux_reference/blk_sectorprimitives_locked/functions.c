typedef u64 sector_t;

#define SECTOR_SHIFT 9

#define bvec_iter_sectors(iter)	((iter).bi_size >> 9)

#define bvec_iter_end_sector(iter) ((iter).bi_sector + bvec_iter_sectors((iter)))

#define bio_sectors(bio)	bvec_iter_sectors((bio)->bi_iter)

#define bio_end_sector(bio)	bvec_iter_end_sector((bio)->bi_iter)

static inline unsigned int blk_rq_bytes(const struct request *rq)
{
	return rq->__data_len;
}

static inline unsigned int blk_rq_sectors(const struct request *rq)
{
	return blk_rq_bytes(rq) >> SECTOR_SHIFT;
}
