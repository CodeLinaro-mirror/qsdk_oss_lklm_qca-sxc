/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
*/
#include "sdc.h"

/*
 * Extract DHCP extension header info (e.g. DHCP options) from pkt_info.
 */
void sdc_features_ext_dhcp(struct sdc_ctx *ctx, struct sk_buff *skb, struct sdc_features_ext_pkt_info *info)
{
	struct sdc_features_ext_dhcp_header *dh;
	uint8_t *opt_ptr, *payload_ptr;
	ssize_t remaining, payload_size;
	struct sdc_macdb_entry *entry;
	struct sdc_macdb_ctx *mctx = &ctx->macdb_ctx;

	if (!info->smac || !info->l4_payload || info->l4_len < sizeof(struct sdc_features_ext_dhcp_header)) {
		/*
		 * TODO: Add stats for this
		 */
		DEBUG_ERR("DHCP Packet info is missing or malformed.\n");
		return;
	}
	/*
	 * TODO: Optimize the lock.
	 */
	entry = sdc_macdb_get_or_create(mctx, info->smac);
	if (!entry) {
		return;
	}

	if (entry->state == SDC_MACDB_MAC_STATE_COLLECTED) {
		sdc_macdb_deref(mctx, entry);
		return;
	}

	dh = (struct sdc_features_ext_dhcp_header *)info->l4_payload;
	if (ntohl(dh->magic_cookie) != SDC_FEATURES_EXT_DHCP_MAGIC) {
		sdc_macdb_deref(mctx, entry);
		return;
	}

	/*
	 * Since options field is a series of TLVs. Parse it one by one.
	 */
	opt_ptr = dh->options;
	payload_ptr = dh->options;

	/*
	 * This is to get the total size of options field.
	 * The logic to check if its a dhcp request frame is to loop through the options
	 * and check for the code assocaited with the request frame.
	 */
	remaining = info->l4_len - ((uint8_t *)opt_ptr - (uint8_t *)dh);
	payload_size = remaining;
	while (remaining > 0) {
		uint8_t code = opt_ptr[0];
		if (code == SDC_FEATURES_EXT_DHCP_OPN_CODE_END) {
			sdc_macdb_deref(mctx, entry);
			return;
		}

		if (code == SDC_FEATURES_EXT_DHCP_OPN_CODE_PAD) {
			opt_ptr += 1;
			remaining -= 1;
			continue;
		}

		uint8_t len = opt_ptr[1];
		if (remaining < len) {
			sdc_macdb_deref(mctx, entry);
			return;
		}

		/*
		 * Check for DHCP request frame based on RFC.
		 * After the check is passed, and if this field contains TLV
		 * info of DHCP option field, TLV data of the DHCP options will be
		 * copied into entry->data.
		 */
		if (code == SDC_FEATURES_EXT_DHCP_OPN_CODE_MSG_TYPE && (len == 1)) {
			if (opt_ptr[2] == SDC_FEATURES_EXT_DHCP_OPN_VAL_REQ) {
				DEBUG_INFO("%pM: DHCP request frame, Adding TLV\n", entry->mac);
				struct sdc_telemetry_tlv tlv = {0};
				tlv.type = SDC_TELEMETRY_TYPE_DHCP;
				/*
				 * Length contains the both the payload and the TLV meta data ( which is type 1 byte, size 2bytes)
				 */
				tlv.len = payload_size + 3;
				tlv.value = payload_ptr;
				sdc_telemetry_add_tlv(entry->data, &tlv);
				sdc_macdb_deref(mctx, entry);
				return;
			}
		}

		opt_ptr += 2 + len;
		remaining -= 2 + len;
	}

	sdc_macdb_deref(mctx, entry);
}

/*
 * Both DNS and MDNS uses the same frame format. ANd hence the parsing function is all the same.
 */
void sdc_features_ext_dns(struct sdc_ctx *ctx, struct sk_buff *skb, struct sdc_features_ext_pkt_info *info, bool is_mdns)
{
	struct sdc_features_ext_dns_header *dns;
	struct sdc_macdb_entry *entry;
	struct sdc_macdb_ctx *mctx = &ctx->macdb_ctx;
	struct sdc_telemetry_tlv tlv = {0};

	if (!info->smac || !info->l4_payload || info->l4_len < sizeof(struct sdc_features_ext_dns_header)) {
		/*
		 * TODO: Add stats for this
		 */
		DEBUG_ERR("DNS Packet info is missing or malformed.\n");
		return;
	}

	/*
	 * TODO: Optimize the lock.
	 */
	entry =	sdc_macdb_get_or_create(mctx, info->smac);
	if (!entry) {
		return;
	}

	if (entry->state == SDC_MACDB_MAC_STATE_COLLECTED) {
		sdc_macdb_deref(mctx, entry);
		return;
	}


	dns = (struct sdc_features_ext_dns_header *)info->l4_payload;

	/*
	 * Check if its a DNS request frame
	 */
	if (ntohs(dns->flags) & SDC_FEATURES_EXT_DNS_REQ_MASK) {
		sdc_macdb_deref(mctx, entry);
		return;
	}

	/*
	 * Copy the entire DNS frame here.
	 * DNS is a pretty lite wieght header and we have about 10 bytes of overhead per DNS frame.
	 * Compared to parsing and copying only the reqired information, its better to just copy the whole
	 * header and let userspace handle the processing.
	 *
	 * Re-visit if we run into memory issues. We can optimize this to save 10 bytes per dns frame we
	 * send to userspace.
	 */
	if (is_mdns) {
		DEBUG_INFO("%pM: mDNS Request frame, adding TLV\n", entry->mac);
		tlv.type = SDC_TELEMETRY_TYPE_MDNS;
	} else {
		DEBUG_INFO("%pM: DNS Request frame, adding TLV\n", entry->mac);
		tlv.type = SDC_TELEMETRY_TYPE_DNS;
	}
	tlv.len = info->l4_len + 3;
	tlv.value = info->l4_payload;
	sdc_telemetry_add_tlv(entry->data, &tlv);
	sdc_macdb_deref(mctx, entry);
	return;
}

