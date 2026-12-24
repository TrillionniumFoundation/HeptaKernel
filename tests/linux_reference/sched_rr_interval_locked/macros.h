#define NSEC_PER_SEC	1000000000L
#define SCHED_RR		2
#define NS_TO_JIFFIES(time)	((unsigned long)(time) / (NSEC_PER_SEC/HZ))
