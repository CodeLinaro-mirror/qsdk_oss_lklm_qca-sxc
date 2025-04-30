/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
*/
#include <linux/debugfs.h>
#include <linux/fs.h>
#include <linux/module.h>
#include <linux/netfilter_ipv4.h>
#include <linux/uaccess.h>
#include <linux/udp.h>

#include "sdc.h"

struct sdc_ctx sdc_ctx;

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
static int sdc_add_tracked_if_by_name(const char *ifname)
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
static void sdc_del_tracked_if_by_name(const char *ifname)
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
static void sdc_clear_tracked_if(void)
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
 * Get tracked interface.
 */
static ssize_t sdc_tracked_if_read(struct file *file, char __user *buf,
				size_t count, loff_t *ppos)
{
	struct sdc_tracked_if *tif = NULL;
	char out[SDC_MAX_PRINT_OUTPUT];
	int len = 0;
	int i;

	for (i = 0; i < SDC_MAX_IF; i++) {
		tif = sdc_ctx.tif[i];
		if (tif) {
			len += scnprintf(out + len, sizeof(out)-len, "%s\n",
					tif->dev->name);
		}
	}

	return simple_read_from_buffer(buf, count, ppos, out, len);
}

/*
 * Process user command.
 * Format: add/del + interface name, or clear
 */
static ssize_t sdc_tracked_if_write(struct file *file, const char __user *buf,
				size_t len, loff_t *ppos)
{
	int ret;
	char kbuf[64];
	char cmd[8], ifname[IFNAMSIZ];

	if (len >= sizeof(kbuf)) {
		DEBUG_ERR("Invalid input\n");
	    	return -EINVAL;
	}

	ret = copy_from_user(kbuf, buf, len);
	if (ret) {
		DEBUG_ERR("Failed to copy buffer to kernel %d\n", ret);
		return -EFAULT;
	}

	kbuf[len] = '\0';
	if (sscanf(kbuf, "%7s %15s", cmd, ifname) != 2) {
		DEBUG_ERR("Failed to parse input params\n");
		return -EINVAL;
	}

	if (!strncmp(cmd, "add", 3)) {
		ret = sdc_add_tracked_if_by_name(ifname);
		if (ret) {
			DEBUG_ERR("Failed to track if %s. Err: %d\n", ifname, ret);
		}
	} else if (!strncmp(cmd, "del", 3)) {
		sdc_del_tracked_if_by_name(ifname);
	} else if (!strncmp(cmd, "clear", 5)) {
		sdc_clear_tracked_if();
	} else {
		DEBUG_ERR("Unsupported command\n To add an interface \"add <if_name>\"\n"
				"To remove an interface \"del <if_name>\"\n"
				"To remove all the interfaces \"clear\"\n"
		      );
		ret = -EINVAL;
	}

	return len;
}

/*
 * interface operator
 */
static const struct file_operations sdc_tracked_if_fops = {
	.owner = THIS_MODULE,
	.read = sdc_tracked_if_read,
	.write = sdc_tracked_if_write,
};

/*
 * SDC init function
 */
static int __init sdc_init(void)
{
	spin_lock_init(&sdc_ctx.lock);
	sdc_ctx.num_devs = 0;

	sdc_ctx.dir = debugfs_create_dir("sdc", NULL);
	if (!sdc_ctx.dir) {
		DEBUG_ERR("Failed to create debugfs dir for SDC\n");
		return -ENOMEM;
	}

	sdc_ctx.tracked_if_file = debugfs_create_file("tracked_ifaces",
							S_IRUSR | S_IWUSR,
							sdc_ctx.dir, NULL,
							&sdc_tracked_if_fops);
	if (!sdc_ctx.tracked_if_file) {
		DEBUG_ERR("Failed to create the debugfs file for handling interfaces ctrl\n");
		debugfs_remove_recursive(sdc_ctx.dir);
		return -ENOMEM;
	}

	if (sdc_telemetry_init(&sdc_ctx.tele_ctx)) {
		DEBUG_ERR("Failed to initialize telemetry context\n");
		debugfs_remove_recursive(sdc_ctx.dir);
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
	debugfs_remove_recursive(sdc_ctx.dir);
	struct sdc_tracked_if *tif;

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
