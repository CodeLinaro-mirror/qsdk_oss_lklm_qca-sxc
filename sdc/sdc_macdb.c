/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
*/
#include <linux/hashtable.h>
#include <linux/timer.h>
#include <linux/jiffies.h>
#include <linux/jhash.h>

#include "sdc.h"

extern struct sdc_ctx sdc_ctx;

/*
 * Consider only the higher 3 bytes for calculating the
 * hash from mac.
 */
static inline unsigned long sdc_macdb_hash(const uint8_t *mac)
{
	return jhash(mac, 6, sdc_ctx.hash_seed);
}

/*
 * Timer which triggers pushing telemetry to userspace for a device.
 */
static void sdc_macdb_timer_cb(struct timer_list *t)
{
	struct sdc_macdb_entry *entry = from_timer(entry, t, timer);
	struct sdc_telemetry_stats_val sv;
	struct sdc_telemetry_tlv tlv = {0};
	struct sdc_telemetry_buf *data;
	spin_lock_bh(&entry->lock);

	DEBUG_TRACE("%pM:Timer triggered moving the device info to userspace tx queue\n", entry->mac);

	/*
	 * Serialize per-device counters into a STATS TLV before sending.
	 * Per-type drop_* fields indicate which protocol's data is incomplete.
	 */
	sv.dhcp_discover_count   = atomic_read(&entry->dhcp_discover_count);
	sv.dhcp_offer_count      = atomic_read(&entry->dhcp_offer_count);
	sv.dhcp_ack_count        = atomic_read(&entry->dhcp_ack_count);
	sv.dhcp_nak_count        = atomic_read(&entry->dhcp_nak_count);
	sv.drop_dhcp             = atomic_read(&entry->drop_dhcp);
	sv.dns_response_count    = atomic_read(&entry->dns_response_count);
	sv.dns_nxdomain_count    = atomic_read(&entry->dns_nxdomain_count);
	sv.dns_servfail_count    = atomic_read(&entry->dns_servfail_count);
	sv.drop_dns              = atomic_read(&entry->drop_dns);
	sv.drop_mdns             = atomic_read(&entry->drop_mdns);
	sv.ssdp_pkt_count        = atomic_read(&entry->ssdp_pkt_count);
	sv.drop_ssdp             = atomic_read(&entry->drop_ssdp);
	sv.tls_ch_count          = atomic_read(&entry->tls_ch_count);
	sv.drop_tls              = atomic_read(&entry->drop_tls);
	sv.quic_initial_count    = atomic_read(&entry->quic_initial_count);
	sv.quic_version_bitmap   = atomic_read(&entry->quic_version_bitmap);
	sv.drop_quic             = atomic_read(&entry->drop_quic);

	tlv.type  = SDC_TELEMETRY_TYPE_STATS;
	tlv.len   = sizeof(sv) + SDC_TELEMETRY_TLV_MDATA_SZ;
	tlv.value = (uint8_t *)&sv;
	sdc_telemetry_add_tlv(entry->data, &tlv, entry->data_capacity);


	/*
	 * Send out the buffer to the telemetry queue.
	 */
	data = entry->data;
	entry->data = NULL;
	/* Publish COLLECTED before userspace can receive and delete this window.
	 * Retirement waits for this callback after unlinking, without locks held. */
	smp_store_release(&entry->state, SDC_MACDB_MAC_STATE_COLLECTED);
	if (!sdc_telemetry_enqueue(&sdc_ctx.tele_ctx, data)) {
		atomic_inc(&sdc_ctx.tele_queue_drop);
		DEBUG_WARN("%pM: telemetry queue full, device buffer dropped\n", entry->mac);
		kfree(data);
	}
	spin_unlock_bh(&entry->lock);
	/* Timer ownership keeps the entry alive even after a concurrent unlink. */
	sdc_macdb_deref(&sdc_ctx.macdb_ctx, entry);
}

/*
 * We dont need ref_inc as its done internally.
 */
void sdc_macdb_deref(struct sdc_macdb_ctx *ctx, struct sdc_macdb_entry *entry) {
	if (refcount_dec_and_test(&entry->ref)) {
		kfree(entry->data);
		kfree(entry);
	}
}

/*
 * Look up a MAC DB entry without creating one.
 * Used by the egress hook to update counters for known devices only.
 * Returns entry with refcount incremented; caller must sdc_macdb_deref.
 */
static struct sdc_macdb_entry *sdc_macdb_lookup_locked(struct sdc_macdb_ctx *ctx,
						     const uint8_t *mac)
{
	struct sdc_macdb_entry *entry;

	hash_for_each_possible(ctx->htable, entry, hnode, sdc_macdb_hash(mac)) {
		if (ether_addr_equal(entry->mac, mac)) {
			refcount_inc(&entry->ref);
			return entry;
		}
	}
	return NULL;
}

struct sdc_macdb_entry *sdc_macdb_get(struct sdc_macdb_ctx *ctx, const uint8_t *mac)
{
	struct sdc_macdb_entry *entry;

	spin_lock_bh(&ctx->lock);
	entry = sdc_macdb_lookup_locked(ctx, mac);
	spin_unlock_bh(&ctx->lock);
	return entry;
}

/* Allocate outside the database lock and recheck before inserting. */
struct sdc_macdb_entry *sdc_macdb_get_or_create(struct sdc_macdb_ctx *ctx, const uint8_t *smac)
{
	struct sdc_macdb_entry *entry, *existing;
	struct sdc_telemetry_buf *tbuf;
	struct sdc_telemetry_tlv tlv;
	__le64 id;

	entry = sdc_macdb_get(ctx, smac);
	if (entry)
		return entry;

	entry = kzalloc(sizeof(*entry), GFP_ATOMIC);
	if (!entry) {
		DEBUG_ERR("MACDB entry allocation failed for %pM\n", smac);
		return NULL;
	}
	ether_addr_copy(entry->mac, smac);
	entry->state = SDC_MACDB_MAC_STATE_INPROGRESS;
	spin_lock_init(&entry->lock);
	entry->data_capacity = READ_ONCE(sdc_ctx.buf_size);
	entry->data = kzalloc(entry->data_capacity, GFP_ATOMIC);
	if (!entry->data) {
		DEBUG_ERR("MACDB entry buffer allocation failed for %pM\n", smac);
		kfree(entry);
		return NULL;
	}
	tbuf = entry->data;
	ether_addr_copy(tbuf->mac, smac);
	tbuf->len = sizeof(*tbuf);
	timer_setup(&entry->timer, sdc_macdb_timer_cb, 0);
	/* Database, returned caller and timer each own one reference. */
	refcount_set(&entry->ref, 3);

	spin_lock_bh(&ctx->lock);
	existing = sdc_macdb_lookup_locked(ctx, smac);
	if (existing) {
		spin_unlock_bh(&ctx->lock);
		kfree(entry->data);
		kfree(entry);
		return existing;
	}
	if (!++sdc_ctx.window_id)
		++sdc_ctx.window_id;
	entry->window_id = sdc_ctx.window_id;
	id = cpu_to_le64(entry->window_id);
	tlv.type = SDC_TELEMETRY_TYPE_WINDOW_ID;
	tlv.len = sizeof(id) + SDC_TELEMETRY_TLV_MDATA_SZ;
	tlv.value = (uint8_t *)&id;
	sdc_telemetry_add_tlv(tbuf, &tlv, entry->data_capacity);
	hash_add(ctx->htable, &entry->hnode, sdc_macdb_hash(smac));
	mod_timer(&entry->timer, jiffies + READ_ONCE(sdc_ctx.collection_timeout) * HZ);
	spin_unlock_bh(&ctx->lock);
	return entry;
}

/* Call after unlinking, without database or entry locks held. */
static void sdc_macdb_retire(struct sdc_macdb_ctx *ctx, struct sdc_macdb_entry *entry)
{
	/* A canceled pending timer cannot release its own reference. */
	if (timer_shutdown_sync(&entry->timer))
		sdc_macdb_deref(ctx, entry);
	sdc_macdb_deref(ctx, entry); /* Database ownership. */
}

/*
 * MAC DB initialization
 */
void sdc_macdb_init(struct sdc_macdb_ctx *ctx)
{
	spin_lock_init(&ctx->lock);
	hash_init(ctx->htable);
	get_random_bytes(&sdc_ctx.window_id, sizeof(sdc_ctx.window_id));
	get_random_bytes(&sdc_ctx.hash_seed, sizeof(uint32_t));
}

/*
 * sdc_macdb_clear_collected
 *	Clear all COLLECTED MAC entries from the database.
 *
 * Only removes entries that have completed data collection (no active timers/buffers).
 * INPROGRESS entries are left untouched to avoid race conditions with active timers.
 */
void sdc_macdb_clear_collected(struct sdc_macdb_ctx *ctx)
{
	struct sdc_macdb_entry *entry;
	struct hlist_node *tmp;
	HLIST_HEAD(retired);
	int bkt;

	spin_lock_bh(&ctx->lock);
	hash_for_each_safe(ctx->htable, bkt, tmp, entry, hnode) {
		if (smp_load_acquire(&entry->state) == SDC_MACDB_MAC_STATE_COLLECTED) {
			hash_del(&entry->hnode);
			hlist_add_head(&entry->hnode, &retired);
		}
	}
	spin_unlock_bh(&ctx->lock);

	hlist_for_each_entry_safe(entry, tmp, &retired, hnode) {
		hlist_del_init(&entry->hnode);
		sdc_macdb_retire(ctx, entry);
	}
}

/*
 * sdc_macdb_del_by_mac
 *	Delete a specific MAC entry by address.
 *
 * Only deletes entries in COLLECTED state to avoid race conditions.
 * Returns 0 on success, -ENOENT if not found, -EBUSY if INPROGRESS.
 */
int sdc_macdb_del_by_mac(struct sdc_macdb_ctx *ctx, const uint8_t *mac)
{
	return sdc_macdb_del_window(ctx, mac, 0);
}

/* A stale conditional delete succeeds without touching a newer window. */
int sdc_macdb_del_window(struct sdc_macdb_ctx *ctx, const uint8_t *mac, u64 window_id)
{
	struct sdc_macdb_entry *entry, *retired = NULL;
	unsigned long key = sdc_macdb_hash(mac);
	int ret = -ENOENT;

	spin_lock_bh(&ctx->lock);

	hash_for_each_possible(ctx->htable, entry, hnode, key) {
		if (ether_addr_equal(entry->mac, mac)) {
			if (window_id && entry->window_id != window_id) {
				ret = 0;
				break;
			}
			if (smp_load_acquire(&entry->state) == SDC_MACDB_MAC_STATE_COLLECTED) {
				hash_del(&entry->hnode);
				retired = entry;
				ret = 0;
				DEBUG_TRACE("Deleted MAC entry %pM\n", mac);
			} else {
				ret = -EBUSY;
				DEBUG_WARN("MAC address %pM is INPROGRESS, cannot delete\n", mac);
			}
			break;
		}
	}

	spin_unlock_bh(&ctx->lock);
	if (retired)
		sdc_macdb_retire(ctx, retired);

	if (ret == -ENOENT)
		DEBUG_TRACE("MAC address %pM already absent from database\n", mac);

	return ret;
}

/*
 * MAC DB de-initialization
 */
void sdc_macdb_deinit(struct sdc_macdb_ctx *ctx)
{
	struct sdc_macdb_entry *entry;
	struct hlist_node *tmp;
	int bkt;
	/* Hooks and sysctl callers are quiesced before teardown. A running
	 * timer must finish before either its entry or telemetry is freed. */
	hash_for_each_safe(ctx->htable, bkt, tmp, entry, hnode) {
		hash_del(&entry->hnode);
		sdc_macdb_retire(ctx, entry);
	}
}
