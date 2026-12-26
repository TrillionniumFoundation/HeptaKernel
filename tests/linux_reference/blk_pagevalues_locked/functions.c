typedef u64 sector_t;

#define __AC(X,Y)	(X##Y)
#define _AC(X,Y)	__AC(X,Y)

#define __KERNEL_DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))

#define PAGE_SIZE	(_AC(1,UL) << CONFIG_PAGE_SHIFT)

#define BIO_MAX_VECS		256U

#define DIV_ROUND_UP __KERNEL_DIV_ROUND_UP

#if BITS_PER_LONG == 32
# define DIV_ROUND_UP_SECTOR_T(ll,d) DIV_ROUND_UP_ULL(ll, d)
#else
# define DIV_ROUND_UP_SECTOR_T(ll,d) DIV_ROUND_UP(ll,d)
#endif

#define __cmp_op_min <

#define __cmp(op, x, y)	((x) __cmp_op_##op (y) ? (x) : (y))

#define min(x, y)	__careful_cmp(min, x, y)

static unsigned int __blkdev_sectors_to_bio_pages(sector_t nr_sects)
{
	sector_t pages = DIV_ROUND_UP_SECTOR_T(nr_sects, PAGE_SIZE / 512);

	return min(pages, (sector_t)BIO_MAX_VECS);
}
