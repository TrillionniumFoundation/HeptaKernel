#define SECTOR_SHIFT 9

#define BIO_MAX_SIZE		UINT_MAX /* max value of bi_iter.bi_size */

#define __round_mask(x, y) ((__typeof__(x))((y)-1))

#define round_down(x, y) ((x) & ~__round_mask(x, y))

#define PAGE_SIZE	(_AC(1,UL) << CONFIG_PAGE_SHIFT)

static unsigned int bio_allowed_max_sectors(const struct queue_limits *lim)
{
	return round_down(BIO_MAX_SIZE, lim->logical_block_size) >>
			SECTOR_SHIFT;
}

static unsigned int blk_round_down_sectors(unsigned int sectors, unsigned int lbs)
{
	sectors = round_down(sectors, lbs >> SECTOR_SHIFT);
	if (sectors < PAGE_SIZE >> SECTOR_SHIFT)
		sectors = PAGE_SIZE >> SECTOR_SHIFT;
	return sectors;
}

static bool blk_valid_atomic_writes_boundary(unsigned int chunk_sectors,
					unsigned int boundary_sectors)
{
	if (!chunk_sectors || !boundary_sectors)
		return true;

	if (boundary_sectors > chunk_sectors &&
	    boundary_sectors % chunk_sectors)
		return false;

	if (chunk_sectors > boundary_sectors &&
	    chunk_sectors % boundary_sectors)
		return false;

	return true;
}
