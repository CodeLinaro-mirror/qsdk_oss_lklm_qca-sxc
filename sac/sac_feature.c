/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
 */
#include <linux/ip.h>
#include "sac.h"
#include "sac_feature.h"
#include "sac_telemetry.h"

/*
 * sac_feature_skip_answer_name()
 *	Skips name while parsing answer fields in the DNS response.
 *
 * Answer section of DNS response may contain names in uncompressed or
 * compressed format.
 * Uncompressed format follows the same format as in the DNS query
 * section as below:
 * +--------+--------------+
 * |  0x03  |   www        |
 * +--------+--------------+
 * |  0x07  |   example    |
 * +--------+--------------+
 * |  0x03  |   com        |
 * +--------+--------------+
 * |  0x00  |              |  <-- End
 * +--------+--------------+
 *
 * Compressed name is identified by 0xC0 and the pointer indicates the
 * offset in the L4 payload buffer where the name starts.
 */
static int sac_feature_skip_answer_name(const uint8_t *l4_data, int offset, uint16_t len)
{
	int jumped = 0;
	int pointer = 0;
	int label_len = 0;
	int jump_offset = offset;

	while ((offset < len) && (l4_data[offset] != 0)) {
		/*
		 * Compressed name.
		 */
		if ((l4_data[offset] & SAC_FEATURE_DNS_COMPRESSION_MASK) == SAC_FEATURE_DNS_COMPRESSION_MASK) {
			/*
			 * Skip the compression mask and pointer.
			 */
			if (!jumped) {
				jump_offset = offset + 2;
			}

			/*
			 * Pointer indicates the offset at which the name starts in the data buffer.
			 */
			pointer = ((l4_data[offset] & SAC_FEATURE_DNS_NAME_POINTER_MASK) << 8) | l4_data[offset + 1];
			offset = pointer;
			jumped = 1;
		} else {
			label_len = l4_data[offset++];
			offset += label_len;
		}
	}

	/*
	 * Advance for the end character 00.
	 */
	if (!jumped) {
		offset++;
	}

	return jumped ? jump_offset : offset;
}

/*
 * sac_feature_parse_domain_name()
 *	Parse domain name and IP address from DNS response frame.
 *
 * DNS response frame consists of DNS header followed by Query
 * and answer section.
 *
 * DNS query section format:
 * +-------------------------------+
 * |           QNAME               |  Domain name (labels with length prefixes)
 * +-------------------------------+
 * |           QTYPE               |  Type of query (2B)
 * +-------------------------------+
 * |           QCLASS              |  Class of query (2B)
 * +-------------------------------+
 *
 * DNS answer section format
 * +-------------------------------+
 * |           NAME                |  Domain name (can be compressed using 0xC0 pointer)
 * +-------------------------------+
 * |           TYPE                |  Type of resource record (2B)
 * +-------------------------------+
 * |           CLASS               |  Class of resource record (2B)
 * +-------------------------------+
 * |           TTL                 |  Time to live (4B)
 * +-------------------------------+
 * |           RDLENGTH            |  Length of RDATA field (2B)
 * +-------------------------------+
 * |           RDATA               |  Resource data (e.g., IP address)
 * +-------------------------------+
 */
static bool sac_feature_parse_dns_name_and_ip(const uint8_t *l4_data, uint16_t len, struct sac_feature_dns_info *dns)
{
	struct sac_stats *stats = &sac_ctx_g.stats;
	struct sac_feature_dns_header *dns_hdr;
	uint16_t ans_count = 0;
	uint16_t domain_len = 0;
	uint16_t label_len = 0;
	uint16_t pos = 0;

	dns_hdr = (struct sac_feature_dns_header *)l4_data;
	ans_count = ntohs(dns_hdr->answer_rrs);

	/*
	 * Domain name starts after DNS header.
	 */
	pos += sizeof(struct sac_feature_dns_header);

	label_len = l4_data[pos++];
	while (label_len && pos < len) {
		if (unlikely(domain_len + label_len + 1) > SAC_FEATURE_DNS_NAME_SIZE_MAX) {
			atomic64_inc(&stats->invalid_l4);
			DEBUG_TRACE("Domain name too long for buffer\n");
			return false;
		}

		memcpy(&dns->domain_name[domain_len], &l4_data[pos], label_len);
		pos += label_len;
		domain_len += label_len;
		dns->domain_name[domain_len++] = '.';
		label_len = l4_data[pos++];
	}

	/*
	 * Remove the last dot.
	 */
	dns->domain_name[domain_len-1] = '\0';
	dns->tot_len += domain_len;

	/*
	 * Skip QTYPE and QCLASS.
	 */
	pos += 4;

	/*
	 * Parse answer section to get IP address.
	 */
	while (ans_count-- && pos < len) {
		uint16_t data_len;
		struct sac_feature_dns_answer_info *ainfo;

		pos = sac_feature_skip_answer_name(l4_data, pos, len);

		/*
		 * Safety check.
		 */
		if (unlikely(pos + sizeof(struct sac_feature_dns_answer_info) > len)) {
			atomic64_inc(&stats->invalid_l4);
			DEBUG_TRACE("Invalid DNS frame\n");
			return false;
		}

		ainfo = (struct sac_feature_dns_answer_info *)&l4_data[pos];
		pos += sizeof(struct sac_feature_dns_answer_info);
		data_len = ntohs(ainfo->data_len);

		/*
		 * Get the IPv4/IPv6 address, currently we take the first IP address from answer.
		 */
		switch (ntohs(ainfo->type)) {
		case SAC_FEATURE_DNS_RR_TYPE_A:
			if (data_len != SAC_FEATURE_IPV4_LEN) {
				atomic64_inc(&stats->dns_no_valid_ip4);
				return false;
			}

			memcpy(&dns->ip_addr, &l4_data[pos], SAC_FEATURE_IPV4_LEN);
			if (SAC_FEATURE_IS_IP_ADDR_NULL(dns->ip_addr)) {
				atomic64_inc(&stats->dns_no_valid_ip4);
				DEBUG_TRACE("Invalid IPv4 address\n");
				return false;
			}

			dns->type = SAC_FEATURE_MSG_TYPE_DNS_IPV4;
			dns->ttl = ntohl(ainfo->ttl);
			DEBUG_TRACE("Resolved ipv4 address: %pI4 \n", &dns->ip_addr[0]);
			return true;

		case SAC_FEATURE_DNS_RR_TYPE_AAAA:
			if (data_len != SAC_FEATURE_IPV6_LEN) {
				atomic64_inc(&stats->dns_no_valid_ip6);
				return false;
			}

			memcpy(&dns->ip_addr, &l4_data[pos], SAC_FEATURE_IPV6_LEN);
			if (SAC_FEATURE_IS_IP_ADDR_NULL(dns->ip_addr)) {
				atomic64_inc(&stats->dns_no_valid_ip6);
				DEBUG_TRACE("Invalid IPv6 address\n");
				return false;
			}

			dns->ttl = ntohl(ainfo->ttl);
			dns->type = SAC_FEATURE_MSG_TYPE_DNS_IPV6;
			DEBUG_TRACE("Resolved ipv6 address: %pI6 \n", &dns->ip_addr[0]);
			return true;

		case SAC_FEATURE_DNS_RR_TYPE_CNAME:
			DEBUG_TRACE("Skip CNAME, data_len: %u\n", data_len);
			break;

		default:
			atomic64_inc(&stats->dns_unsupp_ans_type);
			DEBUG_TRACE("Unhandled type!\n");
			return false;
		}

		pos += data_len;
	}

	atomic64_inc(&stats->dns_ans_noip);
	return false;
}

/*
 * sac_feature_extract_dns()
 *	Extract DNS details from the received packet.
 *
 * Both DNS and MDNS uses the same frame format, so the parsing
 * function is all the same.
 */
void sac_feature_extract_dns(struct sac_ctx *ctx, struct udphdr *uh, bool is_mdns)
{
	uint16_t l4_len = ntohs(uh->len) - sizeof(struct udphdr);
	uint8_t *l4_payload = (uint8_t *)uh + sizeof(struct udphdr);
	struct sac_feature_dns_response response = {0};
	struct sac_feature_dns_header *dns_hdr;
	struct sac_feature_dns_info *dns_info;
	struct sac_stats *stats = &ctx->stats;
	uint16_t query_count = 0;
	uint16_t ans_count = 0;

	if (!l4_payload || l4_len < sizeof(struct sac_feature_dns_header)) {
		DEBUG_TRACE("Invalid L4 payload or length\n");
		atomic64_inc(&stats->invalid_l4);
		return;
	}

	/*
	 * Check if its a DNS response frame
	 */
	dns_hdr = (struct sac_feature_dns_header *)l4_payload;
	if (!(ntohs(dns_hdr->flags) & SAC_FEATURE_DNS_RESPONSE_MASK)) {
		DEBUG_TRACE("Not a DNS response frame: 0x%X\n", dns_hdr->flags);
		return;
	}

	/*
	 * Check if there are valid query and answer.
	 */
	query_count = ntohs(dns_hdr->questions);
	ans_count = ntohs(dns_hdr->answer_rrs);
	if (!query_count || !ans_count) {
		DEBUG_TRACE("No query <%u>/answer <%u>\n", query_count, ans_count);
		return;
	}

	/*
	 * Initialise response data and parse DNS frame.
	 */
	response.tot_len = SAC_FEATURE_DNS_RESPONSE_FIXED_LEN;
	dns_info = &response.info[0];
	dns_info->tot_len = SAC_FEATURE_DNS_ANSWER_FIXED_LEN;

	if (!sac_feature_parse_dns_name_and_ip(l4_payload, l4_len, dns_info)) {
		DEBUG_TRACE("Failed to parse DNS response\n");
		atomic64_inc(&stats->dns_parse_fail);
		return;
	}

	atomic64_inc(&stats->dns_parse_success);
	response.count++;
	response.tot_len += dns_info->tot_len;
	DEBUG_TRACE("Queried domain name: %s, domain_len: %d, ttl: %d, mmap_offset: %d\n",
			dns_info->domain_name, dns_info->tot_len, dns_info->ttl, ctx->mmap_offset);

	/*
	 * Check for offset overflow.
	 */
	spin_lock_bh(&ctx->lock);
	if ((ctx->mmap_offset + SAC_FEATURE_DNS_RESPONSE_MAX_SIZE) > ctx->mmap_size) {
		ctx->mmap_offset = 0;
	}

	/*
	 * Try to send data to user space.
	 */
	if (unlikely(!sac_telemetry_send_data(ctx, (uint8_t *)&response, response.tot_len))) {
		DEBUG_TRACE("Failed to send data through telemetry\n");
		atomic64_inc(&stats->dns_tx_fail);
		spin_unlock_bh(&ctx->lock);
		return;
	}

	ctx->mmap_offset += SAC_FEATURE_DNS_RESPONSE_MAX_SIZE;
	atomic64_inc(&stats->dns_tx_success);
	atomic64_set(&stats->mmap_offset, ctx->mmap_offset);
	spin_unlock_bh(&ctx->lock);
}
