/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
*/
#include <linux/fs.h>
#include <linux/module.h>
#include <linux/netfilter_ipv4.h>
#include <linux/uaccess.h>
#include <linux/udp.h>
#include <linux/sysctl.h>
#include <net/net_namespace.h>

#include "sdc.h"

struct sdc_ctx sdc_ctx;

/*
 * Input String length for tracked interface commands.
 */
#define SDC_TRACKED_IF_STR_LEN 64

/*
 * Input String length for MAC database commands.
 */
#define SDC_MACDB_STR_LEN 64

/*
 * Input String for tracked interface commands.
 */
static char sdc_tracked_if_info[SDC_TRACKED_IF_STR_LEN];

/*
 * Input String for MAC database commands.
 */
static char sdc_macdb_info[SDC_MACDB_STR_LEN];

/*
 * Print Ethernet header.
 */
static void __maybe_unused sdc_print_eth_header(const struct ethhdr *eth)
{
	if (!eth) {
		DEBUG_ERR("Ethernet header is NULL\n");
		return;
	}

	DEBUG_INFO("Ethernet Header:\n");
	DEBUG_INFO("  Destination MAC: %pM\n", eth->h_dest);
	DEBUG_INFO("  Source MAC     : %pM\n", eth->h_source);
	DEBUG_INFO("  Protocol       : 0x%04x\n", ntohs(eth->h_proto));
}

/*
 * Print IP header.
 */
static void __maybe_unused sdc_print_ip_header(const struct iphdr *iph)
{
        if (!iph) {
                DEBUG_ERR("[IP_HDR][%s:%d] NULL IP header pointer\n", __func__, __LINE__);
                return;
        }

        DEBUG_INFO("[IP_HDR][%s:%d] Src IP: %pI4, Dst IP: %pI4, Proto: %u, Total Len: %u\n",
                __func__, __LINE__,
                &iph->saddr,
                &iph->daddr,
                iph->protocol,
                ntohs(iph->tot_len));
}

/*
 * Print UDP header.
 */
static void __maybe_unused sdc_print_udp_header(const struct udphdr *udph)
{
        if (!udph) {
                DEBUG_ERR("[UDP_HDR][%s:%d] NULL UDP header pointer\n", __func__, __LINE__);
                return;
        }

        DEBUG_INFO("[UDP_HDR][%s:%d] Src Port: %u, Dst Port: %u, Length: %u\n",
                __func__, __LINE__,
                ntohs(udph->source),
                ntohs(udph->dest),
                ntohs(udph->len));
}

/*
 * Ingress Netfilter hook function registered in kernel.
 */
static unsigned int sdc_nf_ingress_hook(void *priv, struct sk_buff *skb,
					const struct nf_hook_state *state)
{
	struct sdc_features_ext_pkt_info info = {0};
	uint16_t sport, dport, udp_len;
	uint8_t ipv4_hdr_sz;
	struct ethhdr *eh;
	struct udphdr *uh;
	struct iphdr *ih;

	/*
	 * TODO: Check if we need to handle v6, or vlan or pppoe here.
	 */
	eh = (struct ethhdr *)eth_hdr(skb);
	if (!eh) {
		return NF_ACCEPT;
	}

	if (eh->h_proto != htons(ETH_P_IP)) {
		return NF_ACCEPT;
	}

	if (!pskb_may_pull(skb, sizeof(struct iphdr))) {
		return NF_ACCEPT;
	}

	/*
	 * TODO: Check if TCP + DNS is a real usecase.
	 * All the captures only show UDP + DNS but RFC doesnt mandate it.
	 */
	ih = (struct iphdr *)(skb->data);
	if (ih->protocol != IPPROTO_UDP) {
		return NF_ACCEPT;
	}

	/*
	 * IP header length is in 32 bit words.
	 */
	ipv4_hdr_sz = ih->ihl * 4;
	if (!pskb_may_pull(skb, ipv4_hdr_sz + sizeof(struct udphdr))) {
		DEBUG_ERR("cant pull udp\n");
		return NF_ACCEPT;
	}

	uh = (struct udphdr *)(skb->data + ipv4_hdr_sz);
	udp_len =  ntohs(uh->len);

	/*
	 * Check if can access l4 payload.
	 */
	if (!pskb_may_pull(skb, ipv4_hdr_sz + udp_len)) {
		DEBUG_ERR("cant pull udp  payload\n");
		return NF_ACCEPT;
	}

	sport = ntohs(uh->source);
	dport = ntohs(uh->dest);


	/*
	 * Update the pkf info required for feature extraction specific to protocol.
	 */
	info.smac = eh->h_source;
	info.l4_payload = (uint8_t *)uh + sizeof(struct udphdr);
	info.l4_len = udp_len - sizeof(struct udphdr);

	/*
	 * Port based protocol handler checks.
	 *
	 * TODO: Check if we need both the directions or just one direction is enough.
	 * For now checking for both the directions.
	 */
	if (sport == SDC_FEATURES_EXT_DHCP_SPORT|| sport == SDC_FEATURES_EXT_DHCP_CPORT || dport == SDC_FEATURES_EXT_DHCP_SPORT || dport == SDC_FEATURES_EXT_DHCP_CPORT) {
		sdc_features_ext_dhcp(&sdc_ctx, skb, &info);
		return NF_ACCEPT;
	}

	/*
	 * TODO: Maybe check for multicast destination ip as well to be safe.
	 */
	if (sport == SDC_FEATURES_EXT_MDNS_PORT || dport == SDC_FEATURES_EXT_MDNS_PORT) {
		sdc_features_ext_dns(&sdc_ctx, skb, &info, true);
		return NF_ACCEPT;
	}

	if (sport == SDC_FEATURES_EXT_DNS_PORT || dport == SDC_FEATURES_EXT_DNS_PORT) {
		sdc_features_ext_dns(&sdc_ctx, skb, &info, false);
		return NF_ACCEPT;
	}

	return NF_ACCEPT;
}

/*
 * Function to add a new interface to track.
 */
int sdc_add_tracked_if_by_name(const char *ifname)
{
	struct sdc_tracked_if *tif = NULL;
	struct nf_hook_ops *ops = NULL;
	struct net_device *dev = NULL;
	int ret = 0;
	int i  = 0;

	dev = dev_get_by_name(&init_net, ifname);
	if (!dev) {
		DEBUG_ERR("Device not found %s\n", ifname);
		return -EINVAL;
	}

	if (sdc_ctx.num_devs >= SDC_MAX_IF) {
		DEBUG_ERR("Reached max limit\n");
		ret = -ENOSPC;
		goto done;
	}

	for (i = 0; i < SDC_MAX_IF; i++) {
		if (sdc_ctx.tif[i] && sdc_ctx.tif[i]->dev == dev) {
			ret = -EEXIST;
			DEBUG_ERR("Already tracking this device %s\n", ifname);
			goto done;
		}
	}

	/*
	 * Find the first free index and add the device.
	 */
	for (i = 0; i < SDC_MAX_IF; i++) {
		if (!sdc_ctx.tif[i]) {
			tif = kzalloc(sizeof(struct sdc_tracked_if), GFP_KERNEL);
			if (!tif) {
				DEBUG_ERR("Failed to allocate memory for tracking entry\n");
				ret = -ENOMEM;
				goto done;
			}

			tif->dev = dev;
			ops = &tif->nf_hook;

			/*
			 * Configure the netfilter hook ops and add to the hook.
			 */
			ops->hook = sdc_nf_ingress_hook;
			ops->pf = NFPROTO_NETDEV;
			ops->hooknum = NF_NETDEV_INGRESS;
			/*
			 * TODO:Confirm if this priority work for all the cases with
			 * qdisc folks.
			 */
			ops->priority = NF_IP_PRI_FIRST;
			ops->dev = dev;

			if (nf_register_net_hook(&init_net, ops)) {
				DEBUG_ERR("Failed to register net hook\n");
				kfree(tif);
				ret = -EINVAL;
				goto done;
			}

			DEBUG_INFO("%px is the netdevice\n", tif->dev);
			/*
			 * Update the global entry.
			 */
			sdc_ctx.tif[i] = tif;
			sdc_ctx.num_devs++;

			return ret;
		}
	}
done:
	dev_put(dev);
	return ret;
}

/*
 * Function to delete a tracked interface.
 */
static void sdc_del_tracked_if(struct sdc_tracked_if *tif)
{
	if (!tif) {
		return;
	}

	nf_unregister_net_hook(&init_net, &tif->nf_hook);
	DEBUG_INFO("%px is the netdevice for delete\n", tif->dev);
	dev_put(tif->dev);
	kfree(tif);
}

/*
 * Function to delete a tracked interface via its name.
 */
void sdc_del_tracked_if_by_name(const char *ifname)
{
	struct sdc_tracked_if *tif = NULL;
	int i = 0;

	/*
	 * Check if we are tracking this device and unregister the hook.
	 */
	for (i = 0; i < SDC_MAX_IF; i++) {
		tif = sdc_ctx.tif[i];
		if (tif && (!strncmp(tif->dev->name, ifname, IFNAMSIZ))) {
			sdc_del_tracked_if(tif);
			sdc_ctx.tif[i] = NULL;
			sdc_ctx.num_devs--;
			DEBUG_INFO("Removed dev %s from tracked list\n", ifname);
			break;
		}
	}
}

/*
 * Function to clear all tracked interface.
 */
void sdc_clear_tracked_if(void)
{
	struct sdc_tracked_if *tif = NULL;
	int i = 0;

	for (i = 0; i < SDC_MAX_IF; i++) {
		tif = sdc_ctx.tif[i];
		if (tif) {
			sdc_del_tracked_if(tif);
			sdc_ctx.tif[i] = NULL;
			sdc_ctx.num_devs--;
		}
	}
}

/*
 * sdc_tracked_if_handler
 *	Sysctl handler for tracked interfaces.
 *
 * Read: Display all tracked interfaces
 * Write: Process commands (add/del/clear)
 */
static int sdc_tracked_if_handler(struct ctl_table *table, int write,
				  void __user *buffer, size_t *lenp, loff_t *ppos)
{
	struct sdc_tracked_if *tif = NULL;
	char *work_str;
	char *token;
	int ret;
	int i;

	/*
	 * Find the string, return an error if not found
	 */
	ret = proc_dostring(table, write, buffer, lenp, ppos);
	if (ret) {
		return ret;
	}

	if (!write) {
		/*
		 * Handle read operation - display all tracked interfaces
		 */
		for (i = 0; i < SDC_MAX_IF; i++) {
			tif = sdc_ctx.tif[i];
			if (tif) {
				DEBUG_INFO("Tracked interface: %s\n", tif->dev->name);
			}
		}
		*lenp = 0;
		return ret;
	}

	/*
	 * Handle write operation - parse and execute command
	 */
	DEBUG_INFO("Input String: %s\n", sdc_tracked_if_info);

	work_str = sdc_tracked_if_info;
	token = strsep(&work_str, " ");

	if (!token) {
		DEBUG_ERR("Invalid input. Usage: echo 'add <ifname>' or 'del <ifname>' or 'clear' > /proc/sys/net/sdc/tracked_ifaces\n");
		memset(sdc_tracked_if_info, 0, sizeof(sdc_tracked_if_info));
		return -EINVAL;
	}

	if (!strncmp(token, "clear", 5)) {
		sdc_clear_tracked_if();
		DEBUG_INFO("Cleared all tracked interfaces\n");
	} else if (!strncmp(token, "add", 3)) {
		token = strsep(&work_str, " ");
		if (!token) {
			DEBUG_ERR("Missing interface name. Usage: echo 'add <ifname>' > /proc/sys/net/sdc/tracked_ifaces\n");
			memset(sdc_tracked_if_info, 0, sizeof(sdc_tracked_if_info));
			return -EINVAL;
		}

		ret = sdc_add_tracked_if_by_name(token);
		if (ret) {
			DEBUG_ERR("Failed to track interface %s. Error: %d\n", token, ret);
			memset(sdc_tracked_if_info, 0, sizeof(sdc_tracked_if_info));
			return ret;
		}
		DEBUG_INFO("Added interface %s to tracked list\n", token);
	} else if (!strncmp(token, "del", 3)) {
		token = strsep(&work_str, " ");
		if (!token) {
			DEBUG_ERR("Missing interface name. Usage: echo 'del <ifname>' > /proc/sys/net/sdc/tracked_ifaces\n");
			memset(sdc_tracked_if_info, 0, sizeof(sdc_tracked_if_info));
			return -EINVAL;
		}

		sdc_del_tracked_if_by_name(token);
		DEBUG_INFO("Deleted interface %s from tracked list\n", token);
	} else {
		DEBUG_ERR("Invalid command '%s'. Usage: echo 'add <ifname>' or 'del <ifname>' or 'clear' > /proc/sys/net/sdc/tracked_ifaces\n", token);
		memset(sdc_tracked_if_info, 0, sizeof(sdc_tracked_if_info));
		return -EINVAL;
	}

	memset(sdc_tracked_if_info, 0, sizeof(sdc_tracked_if_info));
	return ret;
}

/*
 * sdc_macdb_handler
 *	Sysctl handler for MAC database control.
 *
 * Read: Display all MAC addresses with their states
 * Write: Process commands (clear/del)
 */
static int sdc_macdb_handler(struct ctl_table *table, int write,
			      void __user *buffer, size_t *lenp, loff_t *ppos)
{
	struct sdc_macdb_ctx *ctx = &sdc_ctx.macdb_ctx;
	struct sdc_macdb_entry *entry;
	char *work_str;
	char *token;
	uint8_t mac[ETH_ALEN];
	int bkt;
	int count = 0;
	int ret;

	/*
	 * Find the string, return an error if not found
	 */
	ret = proc_dostring(table, write, buffer, lenp, ppos);
	if (ret) {
		return ret;
	}

	if (!write) {
		/*
		 * Handle read operation - display all MAC entries
		 */
		spin_lock_bh(&sdc_ctx.lock);
		hash_for_each(ctx->htable, bkt, entry, hnode) {
			DEBUG_INFO("MAC: %pM  State: %s\n",
					entry->mac,
					entry->state == SDC_MACDB_MAC_STATE_INPROGRESS ?
					"INPROGRESS" : "COLLECTED");
			count++;
		}
		spin_unlock_bh(&sdc_ctx.lock);
		DEBUG_INFO("Total MAC entries: %d\n", count);
		*lenp = 0;
		return ret;
	}

	/*
	 * Handle write operation - parse and execute command
	 */
	DEBUG_INFO("Input String: %s\n", sdc_macdb_info);

	work_str = sdc_macdb_info;
	token = strsep(&work_str, " ");

	if (!token) {
		DEBUG_ERR("Invalid input. Usage: echo 'clear' or 'del <MAC>' > /proc/sys/net/sdc/macdb\n");
		memset(sdc_macdb_info, 0, sizeof(sdc_macdb_info));
		return -EINVAL;
	}

	if (!strncmp(token, "clear", 5)) {
		sdc_macdb_clear_collected(ctx);
		DEBUG_INFO("Cleared all COLLECTED MAC entries\n");
	} else if (!strncmp(token, "del", 3)) {
		token = strsep(&work_str, " ");
		if (!token) {
			DEBUG_ERR("Missing MAC address. Usage: echo 'del <MAC>' > /proc/sys/net/sdc/macdb\n");
			memset(sdc_macdb_info, 0, sizeof(sdc_macdb_info));
			return -EINVAL;
		}

		if (!mac_pton(token, mac)) {
			DEBUG_ERR("Invalid MAC address format: %s. Usage: echo 'del <MAC>' > /proc/sys/net/sdc/macdb\n", token);
			memset(sdc_macdb_info, 0, sizeof(sdc_macdb_info));
			return -EINVAL;
		}

		ret = sdc_macdb_del_by_mac(ctx, mac);
		if (ret) {
			DEBUG_ERR("Failed to delete MAC %pM. Error: %d\n", mac, ret);
			memset(sdc_macdb_info, 0, sizeof(sdc_macdb_info));
			return ret;
		}
		DEBUG_INFO("Deleted MAC %pM from database\n", mac);
	} else {
		DEBUG_ERR("Invalid command '%s'. Usage: echo 'clear' or 'del <MAC>' > /proc/sys/net/sdc/macdb\n", token);
		memset(sdc_macdb_info, 0, sizeof(sdc_macdb_info));
		return -EINVAL;
	}

	memset(sdc_macdb_info, 0, sizeof(sdc_macdb_info));
	return ret;
}

/*
 * Sysctl table for SDC
 */
static struct ctl_table sdc_table[] = {
	{
		.procname	= "tracked_ifaces",
		.data		= &sdc_tracked_if_info,
		.maxlen		= sizeof(char) * SDC_TRACKED_IF_STR_LEN,
		.mode		= 0644,
		.proc_handler	= sdc_tracked_if_handler,
	},
	{
		.procname	= "macdb",
		.data		= &sdc_macdb_info,
		.maxlen		= sizeof(char) * SDC_MACDB_STR_LEN,
		.mode		= 0644,
		.proc_handler	= sdc_macdb_handler,
	},
	{ }
};

/*
 * SDC init function
 */
static int __init sdc_init(void)
{
	spin_lock_init(&sdc_ctx.lock);
	sdc_ctx.num_devs = 0;

	/*
	 * Register sysctl table at /proc/sys/net/sdc/
	 */
	sdc_ctx.sysctl_header = register_sysctl("net/sdc", sdc_table);
	if (!sdc_ctx.sysctl_header) {
		DEBUG_ERR("Failed to register sysctl table for SDC\n");
		return -ENOMEM;
	}

	if (sdc_telemetry_init(&sdc_ctx.tele_ctx)) {
		DEBUG_ERR("Failed to initialize telemetry context\n");
		unregister_sysctl_table(sdc_ctx.sysctl_header);
		return -ENOMEM;
	}

	sdc_macdb_init(&sdc_ctx.macdb_ctx);
	DEBUG_INFO("SDC Module Loaded %s\n", SDC_BUILD_ID);
	return 0;
}

/*
 * SDC exit function
 */
static void __exit sdc_exit(void)
{
	struct sdc_tracked_if *tif;

	/*
	 * Unregister sysctl table
	 */
	if (sdc_ctx.sysctl_header) {
		unregister_sysctl_table(sdc_ctx.sysctl_header);
	}

	for (int i = 0; i < SDC_MAX_IF; i++) {
		tif = sdc_ctx.tif[i];
		if (tif) {
			nf_unregister_net_hook(&init_net, &tif->nf_hook);
			dev_put(tif->dev);
		}
	}

	sdc_telemetry_deinit(&sdc_ctx.tele_ctx);
	sdc_macdb_deinit(&sdc_ctx.macdb_ctx);
	DEBUG_INFO("SDC Module unloaded %s\n", SDC_BUILD_ID);
}

MODULE_LICENSE("Dual BSD/GPL");
MODULE_DESCRIPTION("Smart Device Classification Driver");

module_init(sdc_init);
module_exit(sdc_exit);
