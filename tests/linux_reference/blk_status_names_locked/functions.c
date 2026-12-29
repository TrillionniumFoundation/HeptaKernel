#define	BLK_STS_OK 0
#define BLK_STS_NOTSUPP		((__force blk_status_t)1)
#define BLK_STS_TIMEOUT		((__force blk_status_t)2)
#define BLK_STS_NOSPC		((__force blk_status_t)3)
#define BLK_STS_TRANSPORT	((__force blk_status_t)4)
#define BLK_STS_TARGET		((__force blk_status_t)5)
#define BLK_STS_RESV_CONFLICT	((__force blk_status_t)6)
#define BLK_STS_MEDIUM		((__force blk_status_t)7)
#define BLK_STS_PROTECTION	((__force blk_status_t)8)
#define BLK_STS_RESOURCE	((__force blk_status_t)9)
#define BLK_STS_IOERR		((__force blk_status_t)10)

/* hack for device mapper, don't use elsewhere: */
#define BLK_STS_DM_REQUEUE    ((__force blk_status_t)11)

/*
 * BLK_STS_AGAIN should only be returned if RQF_NOWAIT is set
 * and the bio would block (cf bio_wouldblock_error())
 */
#define BLK_STS_AGAIN		((__force blk_status_t)12)

/*
 * BLK_STS_DEV_RESOURCE is returned from the driver to the block layer if
 * device related resources are unavailable, but the driver can guarantee
 * that the queue will be rerun in the future once resources become
 * available again. This is typically the case for device specific
 * resources that are consumed for IO. If the driver fails allocating these
 * resources, we know that inflight (or pending) IO will free these
 * resource upon completion.
 *
 * This is different from BLK_STS_RESOURCE in that it explicitly references
 * a device specific resource. For resources of wider scope, allocation
 * failure can happen without having pending IO. This means that we can't
 * rely on request completions freeing these resources, as IO may not be in
 * flight. Examples of that are kernel memory allocations, DMA mappings, or
 * any other system wide resources.
 */
#define BLK_STS_DEV_RESOURCE	((__force blk_status_t)13)

/*
 * BLK_STS_ZONE_OPEN_RESOURCE is returned from the driver in the completion
 * path if the device returns a status indicating that too many zone resources
 * are currently open. The same command should be successful if resubmitted
 * after the number of open zones decreases below the device's limits, which is
 * reported in the request_queue's max_open_zones.
 */
#define BLK_STS_ZONE_OPEN_RESOURCE	((__force blk_status_t)14)

/*
 * BLK_STS_ZONE_ACTIVE_RESOURCE is returned from the driver in the completion
 * path if the device returns a status indicating that too many zone resources
 * are currently active. The same command should be successful if resubmitted
 * after the number of active zones decreases below the device's limits, which
 * is reported in the request_queue's max_active_zones.
 */
#define BLK_STS_ZONE_ACTIVE_RESOURCE	((__force blk_status_t)15)

/*
 * BLK_STS_OFFLINE is returned from the driver when the target device is offline
 * or is being taken offline. This could help differentiate the case where a
 * device is intentionally being shut down from a real I/O error.
 */
#define BLK_STS_OFFLINE		((__force blk_status_t)16)

/*
 * BLK_STS_DURATION_LIMIT is returned from the driver when the target device
 * aborted the command because it exceeded one of its Command Duration Limits.
 */
#define BLK_STS_DURATION_LIMIT	((__force blk_status_t)17)

/*
 * Invalid size or alignment.
 */
#define BLK_STS_INVAL	((__force blk_status_t)19)


static inline bool blk_path_error(blk_status_t error)
{
	switch (error) {
	case BLK_STS_NOTSUPP:
	case BLK_STS_NOSPC:
	case BLK_STS_TARGET:
	case BLK_STS_RESV_CONFLICT:
	case BLK_STS_MEDIUM:
	case BLK_STS_PROTECTION:
		return false;
	}

	/* Anything else could be a path failure, so should be retried */
	return true;
}

#define	EAGAIN		11	/* Try again */

#define	EBADE		52	/* Invalid exchange */

#define	EBUSY		16	/* Device or resource busy */

#define	EILSEQ		84	/* Illegal byte sequence */

#define	EINVAL		22	/* Invalid argument */

#define	EIO		 5	/* I/O error */

#define	ENODATA		61	/* No data available */

#define	ENODEV		19	/* No such device */

#define	ENOLINK		67	/* Link has been severed */

#define	ENOMEM		12	/* Out of memory */

#define	ENOSPC		28	/* No space left on device */

#define	EOPNOTSUPP	95	/* Operation not supported on transport endpoint */

#define	EOVERFLOW	75	/* Value too large for defined data type */

#define	EREMCHG		78	/* Remote address changed */

#define	EREMOTEIO	121	/* Remote I/O error */

#define	ETIME		62	/* Timer expired */

#define	ETIMEDOUT	110	/* Connection timed out */

#define	ETOOMANYREFS	109	/* Too many references: cannot splice */

#define ENT(_tag, _errno, _desc)	\
[BLK_STS_##_tag] = {				\
	.errno		= _errno,		\
	.tag		= __stringify(_tag),	\
	.name		= _desc,		\
}
static const struct {
	int		errno;
	const char	*tag;
	const char	*name;
} blk_errors[] = {
	ENT(OK,			0,		""),
	ENT(NOTSUPP,		-EOPNOTSUPP,	"operation not supported"),
	ENT(TIMEOUT,		-ETIMEDOUT,	"timeout"),
	ENT(NOSPC,		-ENOSPC,	"critical space allocation"),
	ENT(TRANSPORT,		-ENOLINK,	"recoverable transport"),
	ENT(TARGET,		-EREMOTEIO,	"critical target"),
	ENT(RESV_CONFLICT,	-EBADE,		"reservation conflict"),
	ENT(MEDIUM,		-ENODATA,	"critical medium"),
	ENT(PROTECTION,		-EILSEQ,	"protection"),
	ENT(RESOURCE,		-ENOMEM,	"kernel resource"),
	ENT(DEV_RESOURCE,	-EBUSY,		"device resource"),
	ENT(AGAIN,		-EAGAIN,	"nonblocking retry"),
	ENT(OFFLINE,		-ENODEV,	"device offline"),

	/* device mapper special case, should not leak out: */
	ENT(DM_REQUEUE,		-EREMCHG,	"dm internal retry"),

	/* zone device specific errors */
	ENT(ZONE_OPEN_RESOURCE, -ETOOMANYREFS,	"open zones exceeded"),
	ENT(ZONE_ACTIVE_RESOURCE, -EOVERFLOW,	"active zones exceeded"),

	/* Command duration limit device-side timeout */
	ENT(DURATION_LIMIT,	-ETIME,		"duration limit exceeded"),
	ENT(INVAL,		-EINVAL,	"invalid"),

	/* everything else not covered above: */
	ENT(IOERR,		-EIO,		"I/O"),
};
#undef ENT

blk_status_t errno_to_blk_status(int errno)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(blk_errors); i++) {
		if (blk_errors[i].errno == errno)
			return (__force blk_status_t)i;
	}

	return BLK_STS_IOERR;
}

int blk_status_to_errno(blk_status_t status)
{
	int idx = (__force int)status;

	if (WARN_ON_ONCE(idx >= ARRAY_SIZE(blk_errors)))
		return -EIO;
	return blk_errors[idx].errno;
}

const char *blk_status_to_str(blk_status_t status)
{
	int idx = (__force int)status;

	if (WARN_ON_ONCE(idx >= ARRAY_SIZE(blk_errors)))
		return "<null>";
	return blk_errors[idx].name;
}

const char *blk_status_to_tag(blk_status_t status)
{
	int idx = (__force int)status;

	if (WARN_ON_ONCE(idx >= ARRAY_SIZE(blk_errors) || !blk_errors[idx].tag))
		return "<null>";
	return blk_errors[idx].tag;
}

blk_status_t tag_to_blk_status(const char *tag)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(blk_errors); i++) {
		if (blk_errors[i].tag &&
		    !strcmp(blk_errors[i].tag, tag))
			return (__force blk_status_t)i;
	}

	/*
	 * Return BLK_STS_OK for mismatches as this function is intended to
	 * parse error status values.
	 */
	return BLK_STS_OK;
}
