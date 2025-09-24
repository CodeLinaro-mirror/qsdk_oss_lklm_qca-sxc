/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
 */
#include <linux/ip.h>
#include "sac.h"
#include "sac_feature.h"
#include "sac_telemetry.h"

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
	struct sac_feature_dns_header *dns_hdr;
	struct sac_ctx *ctx = &sac_ctx_g;
	uint16_t query_count = 0;
	uint16_t ans_count = 0;
	uint16_t domain_len = 0;
	uint16_t label_len = 0;
	uint8_t pos = 0;

	dns_hdr = (struct sac_feature_dns_header *)l4_data;
	query_count = ntohs(dns_hdr->questions);
	ans_count = ntohs(dns_hdr->answer_rrs);

	if (!query_count || !ans_count) {
		DEBUG_TRACE("No query <%d>/answer <%d>\n", query_count, ans_count);
		return false;
	}

	/*
	 * Domain name starts after DNS header.
	 */
	pos += sizeof(struct sac_feature_dns_header);

	label_len = l4_data[pos++];
	while (label_len && pos < len) {
		if ((domain_len + label_len + 1) > SAC_FEATURE_DNS_NAME_SIZE_MAX) {
			DEBUG_ERROR("Domain name too long for buffer\n");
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

		/*
		 * Check if compressed name.
		 */
		if ((l4_data[pos] & SAC_FEATURE_DNS_COMPRESSION_MASK) == SAC_FEATURE_DNS_COMPRESSION_MASK) {
			pos += 2;
		} else {
			/*
			 * Uncompressed name follows the same format as in query.
			 * TODO: handle this.
			 */
			DEBUG_TRACE("Uncompressed name in answer!");
			atomic64_inc(&ctx->stats.dns_uncompressed_name);
			while (l4_data[pos] != 0) {
				pos += l4_data[pos] + 1;
				pos += 1;
			}
		}

		/*
		 * Safety check.
		 */
		if (pos + sizeof(struct sac_feature_dns_answer_info) > len) {
			DEBUG_ERROR("Invalid DNS frame\n");
			return false;
		}

		ainfo = (struct sac_feature_dns_answer_info *)&l4_data[pos];
		pos += sizeof(struct sac_feature_dns_answer_info);
		data_len = ntohs(ainfo->data_len);

		/*
		 * Get the IPv4/IPv6 address, currently we take the first IP address from answer.
		 */
		if ((ntohs(ainfo->type) == SAC_FEATURE_DNS_RR_TYPE_A) &&
			(data_len == SAC_FEATURE_IPV4_LEN)) {
			memcpy(&dns->ip_addr, &l4_data[pos], SAC_FEATURE_IPV4_LEN);
			if (dns->ip_addr[0] == SAC_FEATURE_ZERO_IP) {
				atomic64_inc(&ctx->stats.dns_no_valid_ip4);
				DEBUG_TRACE("Could not parse valid IPv4 address\n");
				return false;
			}

			dns->type = SAC_FEATURE_MSG_TYPE_DNS_IPV4;
			dns->ttl = ntohl(ainfo->ttl);
			DEBUG_TRACE("Resolved ipv4 address: %pI4 \n", &dns->ip_addr[0]);
			break;
		} else if ((ntohs(ainfo->type) == SAC_FEATURE_DNS_RR_TYPE_AAAA) &&
				(data_len == SAC_FEATURE_IPV6_LEN)) {
			memcpy(&dns->ip_addr, &l4_data[pos], SAC_FEATURE_IPV6_LEN);
			dns->ttl = ntohl(ainfo->ttl);
			dns->type = SAC_FEATURE_MSG_TYPE_DNS_IPV6;
			DEBUG_TRACE("Resolved ipv6 address: %pI6 \n", &dns->ip_addr[0]);
			break;
		}

		pos += data_len;
		DEBUG_TRACE("Skip answer section, data_len: %d\n", data_len);
	}

	return true;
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
	struct sac_feature_dns_header *dns;
	struct sac_feature_dns_info *dns_info;
	struct sac_stats *stats = &ctx->stats;

	if (!l4_payload || l4_len < sizeof(struct sac_feature_dns_header)) {
		DEBUG_TRACE("Invalid L4 payload or length\n");
		atomic64_inc(&stats->invalid_l4);
		return;
	}

	/*
	 * Check if its a DNS response frame
	 */
	dns = (struct sac_feature_dns_header *)l4_payload;
	if (!(ntohs(dns->flags) & SAC_FEATURE_DNS_RESPONSE_MASK)) {
		DEBUG_TRACE("Not a DNS response frame: 0x%X\n", dns->flags);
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
	if (!sac_telemetry_send_data(ctx, (uint8_t *)&response, response.tot_len)) {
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
