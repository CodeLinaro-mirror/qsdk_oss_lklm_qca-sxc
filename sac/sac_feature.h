/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
 */
#ifndef SAC_FEAT_EXT_H
#define SAC_FEAT_EXT_H

#include <linux/udp.h>

#define SAC_FEATURE_IPV4_LEN		(4)
#define SAC_FEATURE_IPV6_LEN		(16)
#define SAC_FEATURE_IS_IP_ADDR_NULL(a) \
	((a[0] | a[1] | a[2] | a[3]) == 0)

/*
 * DNS specific defines.
 */
#define SAC_FEATURE_DNS_RESPONSE_MAX_SIZE	(280)
#define SAC_FEATURE_DNS_RESPONSE_MASK		(0x8000)
#define SAC_FEATURE_DNS_NAME_SIZE_MAX		(254)
#define SAC_FEATURE_DNS_RESPONSE_COUNT_MAX	(1)
#define SAC_FEATURE_DNS_ANSWER_FIXED_LEN	(24)
#define SAC_FEATURE_DNS_RESPONSE_FIXED_LEN	(4)
#define SAC_FEATURE_DNS_COMPRESSION_MASK	(0xC0)
#define SAC_FEATURE_DNS_NAME_POINTER_MASK	(0x3F)

/*
 * Message type to be sent to user space.
 */
#define SAC_FEATURE_MSG_TYPE_DNS_IPV4	(1)
#define SAC_FEATURE_MSG_TYPE_DNS_IPV6	(2)

/*
 * DNS resource record types.
 */
#define SAC_FEATURE_DNS_RR_TYPE_A	(1)
#define SAC_FEATURE_DNS_RR_TYPE_CNAME	(5)
#define SAC_FEATURE_DNS_RR_TYPE_TXT	(16)
#define SAC_FEATURE_DNS_RR_TYPE_AAAA	(28)

extern struct sac_ctx sac_ctx_g;

/*
 * sac_feature_dns_header
 *	DNS header fields.
 *
 * +---------------------------+
 * |    ID (2B)                |
 * +---------------------------+
 * |    Flags (2B)             |
 * +---------------------------+
 * |    Question count (2B)    |
 * +---------------------------+
 * |    Answer count (2B)      |
 * +---------------------------+
 * |    Authority count (2B)   |
 * +---------------------------+
 * |    Additional count (2B)  |
 * +---------------------------+
 */
struct sac_feature_dns_header {
	__be16 transaction_id;	/* Transaction ID */
	__be16 flags;		/* Flags */
	__be16 questions;	/* Number of questions */
	__be16 answer_rrs;	/* Number of answer resource records */
	__be16 authority_rrs;	/* Number of authority resource records */
	__be16 additional_rrs;	/* Number of additional resource records */
} __packed;

/*
 * sac_feature_dns_answer_info
 *	Fixed fields in DNS answer.
 */
struct sac_feature_dns_answer_info {
	__be16 type;		/* Type of data */
	__be16 dns_class;	/* Class of data */
	__be32 ttl;		/* TTL */
	__be16 data_len;	/* Data length */
} __packed;

/*
 * sac_feature_dns_info
 *	Domain name details.
 */
struct sac_feature_dns_info {
	uint16_t tot_len;		/* Total length of data */
	uint16_t type;			/* Message type */
	uint32_t ip_addr[4];		/* WAN IP address */
	uint32_t ttl;			/* TTL for the DNS record */
	uint8_t domain_name[SAC_FEATURE_DNS_NAME_SIZE_MAX];
					/* Store domain name from DNS response */
} __packed;

/*
 * sac_feature_dns_response
 *	Dns response.
 */
struct sac_feature_dns_response {
	uint16_t count;			/* Total no of DNS response */
	uint16_t tot_len;		/* Total length of the responses */
	struct sac_feature_dns_info info[SAC_FEATURE_DNS_RESPONSE_COUNT_MAX]; /* TODO: Allocate dynamically */
					/* Individual DNS response details */
};

void sac_feature_extract_dns(struct sac_ctx *ctx, struct udphdr *uh, bool is_mdns);

#endif
