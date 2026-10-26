/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 * SPDX-License-Identifier: ISC
*/
#include <linux/ip.h>
#include <linux/types.h>
#include <mmap_telemetry_public.h>

#include "sdc.h"
#include "sdc_macdb.h"
#include "sdc_telemetry.h"

static void sdc_telemetry_deq_interrupt_user(struct sdc_telemetry_ctx *ctx)
{
	struct sdc_telemetry_buf *buf = NULL;

	spin_lock_bh(&ctx->lock);
	if (!ctx->mmap_available || ctx->head == ctx->tail) {
		spin_unlock_bh(&ctx->lock);
		return;
	}

	buf = ctx->queue[ctx->tail];
	ctx->queue[ctx->tail] = NULL;
	ctx->tail = (ctx->tail + 1) % SDC_TELEMETRY_Q_MAX;

	/* Serialize RESET with copying and publish only complete payloads. */
	memset(ctx->mmap_buf, 0, ctx->mmap_size);
	memcpy(ctx->mmap_buf, buf, buf->len);
	ctx->mmap_available = false;
	mmap_telemetry_notify(MMAP_TELEMETRY_UIO_DEV_CATEGORY_SXC,
			     MMAP_TELEMETRY_MEM_TYPE_SDC, 0, ctx->mmap_size);
	spin_unlock_bh(&ctx->lock);
	wake_up_interruptible(&ctx->waitq);

	kfree(buf);
}

static void sdc_telemetry_work_handler(struct work_struct *work)
{
	struct sdc_telemetry_ctx *ctx = container_of(work, struct sdc_telemetry_ctx, work);
	sdc_telemetry_deq_interrupt_user(ctx);
}

/*
 * Userspace calls write after its done reading the mmap region.
 */
static ssize_t sdc_telemetry_write(struct file *file, const char __user *buf, size_t len, loff_t *ppos)
{
	struct sdc_telemetry_ctx *ctx = &sdc_ctx.tele_ctx;
	spin_lock_bh(&ctx->lock);
	ctx->mmap_available = true;
	spin_unlock_bh(&ctx->lock);
	queue_work(system_wq, &ctx->work);
	return len;
}

/*
 * Poll function wakes up userspace when kernel writes the data.
 * This is done by calling wake_up_interruptible() on the waitq.
 */
static unsigned int sdc_telemetry_poll(struct file *file, poll_table *wait)
{
	struct sdc_telemetry_ctx *ctx = &sdc_ctx.tele_ctx;
	unsigned int events;
	poll_wait(file, &ctx->waitq, wait);
	spin_lock_bh(&ctx->lock);
	events = ctx->mmap_available ? 0 : POLLIN;
	spin_unlock_bh(&ctx->lock);

	return events;
}

static const struct file_operations sdc_telemetry_fops = {
	.owner = THIS_MODULE,
	.write = sdc_telemetry_write,
	.poll = sdc_telemetry_poll,
};

static struct miscdevice sdc_telemetry_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = SDC_TELEMETRY_DEV_NAME,
	.fops = &sdc_telemetry_fops,
	.mode = 0666,
};

bool sdc_telemetry_add_tlv(struct sdc_telemetry_buf *buf, struct sdc_telemetry_tlv *tlv, uint16_t max_len)
{
	uint16_t tlv_payload_sz;
	if (!buf || !tlv) {
		return false;
	}

	/*
	 * CHeck if we have space to add the buffer.
	 * Can handle the re-alloc here. But mostly not needed.
	 */
	if (buf->len < sizeof(*buf) || tlv->len < SDC_TELEMETRY_TLV_MDATA_SZ ||
	    !tlv->value || buf->len > max_len || tlv->len > max_len - buf->len) {
	       return false;
	}

	/*
	 * Copy TLV header first.
	 */
	uint8_t *data_ptr =(uint8_t *)buf + buf->len;
	memcpy(data_ptr, tlv, SDC_TELEMETRY_TLV_MDATA_SZ);

	/*
	 * Increment the total buffer len by the tlv header size.
	 */
	buf->len += SDC_TELEMETRY_TLV_MDATA_SZ;

	/*
	 * Write the Data from TLV into the telemetry buffer.
	 */
	data_ptr = (uint8_t *)buf + buf->len;
	tlv_payload_sz = tlv->len - SDC_TELEMETRY_TLV_MDATA_SZ;

	memcpy(data_ptr, tlv->value, tlv_payload_sz);
	buf->len += tlv_payload_sz;

	return true;
}

bool sdc_telemetry_enqueue(struct sdc_telemetry_ctx *ctx, struct sdc_telemetry_buf *buf)
{
	bool can_flush = false;

	if (!buf || buf->len < sizeof(*buf) || buf->len > ctx->mmap_size)
		return false;

	spin_lock_bh(&ctx->lock);

	int next_head = (ctx->head + 1) % SDC_TELEMETRY_Q_MAX;
	/*
	 * QUEUE FULL case.
	 * TODO: Check if we can backpressure and maybe stop the packet filer all together.
	 */
	if (next_head == ctx->tail) {
		spin_unlock_bh(&ctx->lock);
		return false;
	}

	ctx->queue[ctx->head] = buf;
	ctx->head = next_head;

	/*
	 * Try to see if we can write the data to mmap.
	 * If there is no pending data to be read by the userspace we can go ahead
	 * and write to it and it will raise an interrupt.
	 *
	 * If its full, we just return withouth queuing the work unit.
	 * When we get an interrupt from the userspace, we go ahead and queue the work unit.
	 */
	if (ctx->mmap_available) {
		can_flush = true;
	}

	spin_unlock_bh(&ctx->lock);

	if (can_flush) {
		queue_work(system_wq, &ctx->work);
	}

	return true;
}

/*
 * sdc_telemetry_notifier_call
 *
 * SDC notifier callback function
 */
static int sdc_telemetry_notifier_call(struct notifier_block *nb, unsigned long action, void *data)
{
	int ret;
	struct sdc_telemetry_msg_req *req = (struct sdc_telemetry_msg_req *)data;

	DEBUG_TRACE("SDC Notifier function\n");
	switch (req->msg_type) {
	case SDC_TELEMETRY_MSG_ADDIF:
		DEBUG_INFO("sdc_telemetry_notifier_call: add intf_name %s\n", req->msg.add_del_if.ifname);
		ret = sdc_add_tracked_if_by_name(req->msg.add_del_if.ifname);
		if (ret)
			DEBUG_ERR("Failed to track if %s. Err: %d\n", req->msg.add_del_if.ifname, ret);

		break;

	case SDC_TELEMETRY_MSG_DELIF:
		DEBUG_INFO("sdc_telemetry_notifier_call: del intf_name %s\n", req->msg.add_del_if.ifname);
		sdc_del_tracked_if_by_name(req->msg.add_del_if.ifname);
		break;

	case SDC_TELEMETRY_MSG_CLEAR:
		DEBUG_INFO("Clear all tracked interfaces\n");
		sdc_clear_tracked_if();
		break;

	case SDC_TELEMETRY_MSG_RESET:
		DEBUG_TRACE("Write region read by userspace, reset write bit.\n");
		spin_lock_bh(&sdc_ctx.tele_ctx.lock);
		sdc_ctx.tele_ctx.mmap_available = true;
		spin_unlock_bh(&sdc_ctx.tele_ctx.lock);
		queue_work(system_wq, &sdc_ctx.tele_ctx.work);

		break;

	default:
		DEBUG_WARN("Not a valid command %d\n", req->msg_type);
		break;

	}

	return NOTIFY_OK;
}

/*
 * sdc_notifier
 *
 * Define a notifier block
 */
static struct notifier_block sdc_notifier = {
	.notifier_call = sdc_telemetry_notifier_call,
};

int sdc_telemetry_init(struct sdc_telemetry_ctx *ctx)
{
	int ret;

	ctx->mmap_buf = mmap_telemetry_alloc_mem(MMAP_TELEMETRY_UIO_DEV_CATEGORY_SXC,
						MMAP_TELEMETRY_MEM_TYPE_SDC,
						SDC_TELEMETRY_BUF_SZ , false);
	if (!ctx->mmap_buf) {
		return -ENOMEM;
	}

	ctx->mmap_size = SDC_TELEMETRY_BUF_SZ;
	ctx->mmap_available = true;

	ctx->head = 0;
	ctx->tail = 0;

	spin_lock_init(&ctx->lock);

	/*
	 * POLL waitqueue.
	 */
	init_waitqueue_head(&ctx->waitq);
	INIT_WORK(&ctx->work, sdc_telemetry_work_handler);
	ret = misc_register(&sdc_telemetry_miscdev);
	if (ret)
		goto free_mem;
	ret = mmap_telemetry_register_notifier(&sdc_notifier,
		MMAP_TELEMETRY_UIO_DEV_CATEGORY_SXC, MMAP_TELEMETRY_MEM_TYPE_SDC);
	if (ret) {
		misc_deregister(&sdc_telemetry_miscdev);
		cancel_work_sync(&ctx->work);
		goto free_mem;
	}
	printk("Allocated mmap of size %u for SDC\n", ctx->mmap_size);
	return 0;

free_mem:
	mmap_telemetry_free_mem(MMAP_TELEMETRY_UIO_DEV_CATEGORY_SXC, MMAP_TELEMETRY_MEM_TYPE_SDC);
	return ret;
}

void sdc_telemetry_quiesce(void)
{
	mmap_telemetry_unregister_notifier(&sdc_notifier, MMAP_TELEMETRY_UIO_DEV_CATEGORY_SXC, MMAP_TELEMETRY_MEM_TYPE_SDC);
	misc_deregister(&sdc_telemetry_miscdev);
}

void sdc_telemetry_deinit(struct sdc_telemetry_ctx *ctx)
{
	int tail;
	int head;
	cancel_work_sync(&ctx->work);

	/*
	 * Drain the queue.
	 */
	spin_lock_bh(&ctx->lock);
	head = ctx->head;
	tail = ctx->tail;
	while (tail != head) {
		if (ctx->queue[tail]) {
			kfree(ctx->queue[tail]);
		}

		tail = (tail + 1) % SDC_TELEMETRY_Q_MAX;
	}
	spin_unlock_bh(&ctx->lock);

	/*
	 * Free MMAP memory.
	 */
	mmap_telemetry_free_mem(MMAP_TELEMETRY_UIO_DEV_CATEGORY_SXC, MMAP_TELEMETRY_MEM_TYPE_SDC);
}
