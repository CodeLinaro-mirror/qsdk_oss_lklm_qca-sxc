/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
 */
#ifndef SAC_H
#define SAC_H

#include <linux/netdevice.h>
#include <linux/netfilter.h>

#define SAC_MAX_PRINT_OUTPUT	512
#define SAC_DNS_SPORT		53
#define SAC_DNS_DPORT		53
#define SAC_IFACE_NAME_MAX_SIZE	16
#define SAC_MAX_IFACE		2

#define DEBUG_ERROR(fmt, ...) \
        pr_err("[ERROR][%s:%d] " fmt, __func__, __LINE__, ##__VA_ARGS__)

#define DEBUG_WARN(fmt, ...) \
        pr_warn("[WARN ][%s:%d] " fmt, __func__, __LINE__, ##__VA_ARGS__)

#define DEBUG_INFO(fmt, ...) \
        pr_info("[INFO ][%s:%d] " fmt, __func__, __LINE__, ##__VA_ARGS__)

#define DEBUG_TRACE(fmt, ...) \
        pr_debug("[INFO ][%s:%d] " fmt, __func__, __LINE__, ##__VA_ARGS__)

/*
 * sac_tracked_iface
 *	Interface to be tracked for desired flow.
 */
struct sac_tracked_iface {
	struct net_device *dev;		/* Net device associated with the interface name */
	struct nf_hook_ops nf_hook;	/* Netfilter hook */
};

/*
 * sac_iface_data
 *	Interface configuration data
 */
struct sac_iface_data {
	uint8_t count;			/* No of interface */
	char name[SAC_MAX_IFACE][SAC_IFACE_NAME_MAX_SIZE];
					/* Name of the interfaces */
};

/*
 * sac_ctx
 *	SAC driver context.
 */
struct sac_ctx {
	struct sac_tracked_iface *tif[SAC_MAX_IFACE];
					/* Array of tracked interface */
	struct dentry *dir;		/* Debugfs entry */
	uint8_t num_devs;		/* No of interface */
	uint16_t mmap_size;		/* Memory mapped buffer size */
	uint32_t mmap_offset;		/* Memory mapped buffer offset */
	void* mmap_buf;			/* Memory mapped buffer pointer */
	bool enable;			/* Global enable flag for SAC driver */
	spinlock_t lock;		/* Global lock for SAC context.*/
};


void sac_enable(void);
void sac_disable(void);
void sac_handle_iface_config(struct sac_iface_data *data);

#endif
