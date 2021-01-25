#include "qemu/osdep.h"
#include "hw/irq.h"
#include "migration/vmstate.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "trace.h"
#include "hw/sysbus.h"
#include "hw/pci/msi.h"
#include "crypto/hash.h"
#include "cpu.h"
#include "sysemu/cpus.h"

#define TYPE_SEP          "sep"

#define IDLE_STATUS_OFFSET                0x8000
#define MAILBOX_SET_OFFSET                0x8100
#define INBOX_OFFSET                      0x8800
#define OUTBOX_OFFSET                     0x8830
#define INBOX_CTRL_OFFSET                 0x8110
# define INBOX_CTRL_ENABLE_MASK        (1 << 0)
# define INBOX_CTRL_FULL_MASK          (1 << 16)
# define INBOX_CTRL_EMPTY_MASK         (1 << 17)
#define OUTBOX_CTRL_OFFSET                0x8114
# define OUTBOX_CTRL_ENABLE_MASK       (1 << 0)
# define OUTBOX_CTRL_FULL_MASK         (1 << 16)
# define OUTBOX_CTRL_EMPTY_MASK        (1 << 17)
# define OUTBOX_CTRL_OVFL_MASK         (1 << 18)
# define OUTBOX_CTRL_UDFL_MASK         (1 << 19)
# define OUTBOX_CTRL_PENDING_MASK      (0xf << 20)
#define BOX_LEN                           0x0030

#define CMD_INVALIDATE_HMAC     0x001b00ff
#define CMD_GET_STATUS          0x000200ff
#define CMD_START_BOOTTZ0       0x000500ff
#define CMD_BOOT_IMG4           0x000600ff
#define CMD_SET_SHMBUF          0x001000fe
#define CMD_SECMODE_REQUEST     0x00140000
#define CMD_SKS_SET_OOL_IN_ADDR    0x07020000
#define CMD_SKS_SET_OOL_IN_SIZE    0x07040000
#define CMD_SCRD_SET_OOL_IN_ADDR   0x0a020000
#define CMD_SCRD_SET_OOL_IN_SIZE   0x0a040000
#define CMD_SKS_SET_OOL_OUT_ADDR    0x07030000
#define CMD_SKS_SET_OOL_OUT_SIZE    0x07050000
#define CMD_SCRD_SET_OOL_OUT_ADDR   0x0a030000
#define CMD_SCRD_SET_OOL_OUT_SIZE   0x0a050000

#define OP_SET_OOL_IN_ADDR      0x02
#define OP_SET_OOL_OUT_ADDR     0x03
#define OP_SET_OOL_IN_SIZE      0x04
#define OP_SET_OOL_OUT_SIZE     0x05

#define MSG_ENDPOINT_BOOTSTRAP  0xff
#define MSG_ENDPOINT_DISCOVERY  0xfd
#define MSG_ENDPOINT_MAX        0x1f

#define MSG_OP_RESET          0x1b
#define MSG_OP_UKN1           0x15
#define MSG_OP_ENDPOINT       0x0f /* message to endpoint */
#define MSG_OP_PING_REPLY     0x65
#define MSG_OP_STATUS         0x66
#define MSG_OP_SEPROM_RSP1    0x67
#define MSG_OP_SEPROM_RSP2    0x68
#define MSG_OP_OK_TZ0         0x69
#define MSG_OP_OK_IMG4        0x6a
#define MSG_OP_OK_SEPART      0x6b
#define MSG_OP_RESUMED        0x6c
#define MSG_OP_BOOTING        0xc9
#define MSG_OP_BOOTED_UP      0xca
#define MSG_OP_DISCOVERY_NEWID   0x00
#define MSG_OP_DISCOVERY_NEWSVC  0x01

#define MSG_HINT_END_OF_BULK    0x100000

#define EP_SKS  0x7
#define EP_SCRD  0xa

#define SKS_IPC_GET_DEVICE_STATE    0x19
#define SKS_IPC_CLIENT_TERMINATE_V1 0x1b
#define SKS_IPC_PERFORM_OPERATION   0x22
#define SKS_IPC_SET_ENV             0x2a
#define SKS_IPC_FV_UNWRAP_VEK       0x41
#define SKS_IPC_FV_GET_SIZE         0x44
#define SKS_IPC_GET_CAPABILITIES    0x4d

struct boxmsg {
    uint8_t endpoint;
    uint8_t tag;
    uint8_t op;
    uint8_t param;
    uint32_t data;
    uint32_t unknown1;
    uint32_t hint;
} __attribute__((packed));

struct scrdmsg {
    uint8_t endpoint;
    uint8_t tag;
    uint16_t len;
    uint32_t error;
    uint32_t unk3;
    uint32_t unk4;
} __attribute__((packed));

struct sksmsg {
    uint8_t endpoint;
    uint8_t msgid;
    uint8_t tag;
    uint8_t error;
    uint16_t handle;
    uint16_t len;
    uint32_t unk4;
    uint32_t unk5;
} __attribute__((packed));

#define EXTRA_LEN_V1 0x20
#define EXTRA_LEN_V2 0x28

struct sksool_header {
    uint8_t sha256[16];  /* 0x00 */
    uint32_t version;    /* 0x10 - 1 or 2 */
    uint64_t unk3;       /* 0x14 */
    uint32_t unk4;       /* 0x1c */
    uint64_t unk5;       /* 0x20 */
    uint64_t v1_unk6[4]; /* 0x28 */
} __attribute__((packed));

struct sksool {
    uint32_t hdr_len;
    struct sksool_header hdr;
    char data[512];
} __attribute__((packed));

struct sks_caps {
    uint32_t unk1; /* must be 0 */
    uint64_t version;

    uint32_t cap_size; /* length of payload (4) */
    uint32_t cap;
} __attribute__((packed));

struct key_create {
    uint64_t unk1;
    uint64_t unk2;
    uint64_t unk3; /* param_4 */
    uint64_t unk4;
    uint64_t unk5; /* param_3 */
} __attribute__((packed));

struct sks_perform_operation {
    uint32_t unk1; /* must be 0 */

    uint32_t blob_size; /* length of payload */
    struct key_create blob;
} __attribute__((packed));

struct sks_set_env {
    uint32_t unk1; /* must be 0 */
} __attribute__((packed));

struct sks_fv_get_size {
    uint32_t unk1; /* must be 0 */

    uint64_t size;
} __attribute__((packed));

struct sks_get_device_state {
    uint32_t unk1; /* must be 0 */

    uint32_t blob_size; /* length of payload (4?) */
    uint32_t blob;
} __attribute__((packed));

union box {
    struct boxmsg msg;
    uint32_t u32[4];
};

struct sepbox {
    union box inbox;
    union box outbox[16];
    uint32_t inbox_ctrl;
    uint32_t outbox_ctrl;
    uint32_t status;
    uint32_t shmbuf_addr;
    uint32_t shmbuf_offs;
    uint32_t sks_ool_in_addr;
    uint32_t sks_ool_in_size;
    uint32_t sks_ool_in_offs;
    uint32_t scrd_ool_in_addr;
    uint32_t scrd_ool_in_size;
    uint32_t scrd_ool_in_offs;
    uint32_t sks_ool_out_addr;
    uint32_t sks_ool_out_size;
    uint32_t sks_ool_out_offs;
    uint32_t scrd_ool_out_addr;
    uint32_t scrd_ool_out_size;
    uint32_t scrd_ool_out_offs;
};

typedef struct SEPState {
    /* Private */
    SysBusDevice parent_obj;

    /* Public */
    qemu_irq irq[4];
    MemoryRegion iomem[3];
    struct sepbox asc;
    struct sepbox box1;
    struct sepbox box2;
} SEPState;

OBJECT_DECLARE_SIMPLE_TYPE(SEPState, SEP)

static void sep_raise_irq(SEPState *s, struct sepbox *box)
{
    //qemu_irq irq = box2irq(s, box);
    qemu_irq_pulse(s->irq[0]);
    qemu_irq_pulse(s->irq[1]);
    qemu_irq_pulse(s->irq[2]);
    qemu_irq_pulse(s->irq[3]);
}

static void outbox_append(SEPState *s, struct sepbox *box, struct boxmsg *msg)
{
    int i;
    int nr = (box->outbox_ctrl & 0xf00000) >> 20;

    /* Clear inbox */
    box->inbox.u32[0] = 0;

    for (i = 0; i < ARRAY_SIZE(box->outbox); i++) {
        if (!box->outbox[i].u32[0]) {
            box->outbox[i].msg = *msg;
            nr++;
            box->outbox_ctrl &= ~0xf00000 | OUTBOX_CTRL_EMPTY_MASK;
            box->outbox_ctrl |= nr << 20;
            sep_raise_irq(s, box);
            return;
        }
    }

    /* No free slot */
    box->outbox_ctrl |= OUTBOX_CTRL_OVFL_MASK;
    sep_raise_irq(s, box);
}

static void outbox_pop(SEPState *s, struct sepbox *box)
{
    int nr = (box->outbox_ctrl & 0xf00000) >> 20;

    if (!nr) {
        return;
    }

    memmove(&box->outbox[0], &box->outbox[1],
            sizeof(box->outbox) - sizeof(box->outbox[0]));
    box->outbox[ARRAY_SIZE(box->outbox) - 1] = (union box){};
    nr--;
    box->outbox_ctrl &= ~0xf00000;
    box->outbox_ctrl |= nr << 20;

    if (!nr) {
        box->outbox_ctrl |= OUTBOX_CTRL_EMPTY_MASK;
    }
    box->inbox_ctrl &= ~INBOX_CTRL_FULL_MASK;
    box->inbox_ctrl |= INBOX_CTRL_EMPTY_MASK;
}

static void sep_reply(SEPState *s, struct sepbox *box, uint32_t param,
                      uint32_t data)
{
    struct boxmsg *in = &box->inbox.msg;
    struct boxmsg msg = {
        .endpoint = in->endpoint,
        .tag = in->tag,
        .op = in->op + 100,
        .param = param,
        .hint = 0,
        .data = data,
        .unknown1 = 0,
    };

    outbox_append(s, box, &msg);
}

static int sks_reply(SEPState *s, struct sepbox *box,
                     struct sksmsg *in, struct sksool *out,
                     uint32_t *out_len)
{
    int r = 0;
    char *data;
    bool stop = false; //true;

    *out_len = offsetof(struct sksool, data);
    data = (char *)out + *out_len;

    switch (in->msgid) {
    case SKS_IPC_GET_CAPABILITIES:
        *(struct sks_caps *)data = (struct sks_caps) {
            .version = 1,
            .cap_size = sizeof(uint32_t),
            .cap = 0xdeadb00a,
        };
        *out_len += sizeof(struct sks_caps);
        r = 0;
        break;

    case SKS_IPC_PERFORM_OPERATION:
        *(struct sks_perform_operation *)data = (struct sks_perform_operation) {
            .blob_size = sizeof(struct key_create),
            .blob = { },
        };
        *out_len += sizeof(struct sks_perform_operation);
        r = 0;
        break;

    case SKS_IPC_SET_ENV:
        *(struct sks_set_env *)data = (struct sks_set_env) { };
        *out_len += sizeof(struct sks_set_env);
        r = 0;
        break;

    case SKS_IPC_FV_GET_SIZE:
        *(struct sks_fv_get_size *)data = (struct sks_fv_get_size) {
            .size = 0x1000,
        };
        *out_len += sizeof(struct sks_fv_get_size);
        r = 0;
        break;

    case SKS_IPC_GET_DEVICE_STATE:
        *(struct sks_get_device_state *)data = (struct sks_get_device_state) {
            .blob_size = sizeof(uint32_t),
            .blob = 1,
        };
        *out_len += sizeof(struct sks_get_device_state);
        r = 0;
        stop = false;
        break;

    default:
        *(struct sks_set_env *)data = (struct sks_set_env) { };
        *out_len += sizeof(struct sks_set_env);
        printf("XXX %s:%d Unknown IPC call %02x\n", __func__, __LINE__, in->msgid);
        r = 0;
        stop = false;

        break;
    }

if (stop) {
//current_cpu->stop = true;
void tb_flush(CPUState *cpu);
tb_flush(current_cpu);
cpu_handle_guest_debug(current_cpu);
sep_raise_irq(s, box);
}

    return r;
}

/*
 * AKS:
 * uint16_t OOL len at offset 7, only for "calls", not for notifications
 * second byte: message id
 * 3rd byte: tag
 * 4th byte: error
 */
static void sks_handle_msg(SEPState *s, struct sepbox *box)
{
    struct boxmsg *in = &box->inbox.msg;
    struct sksmsg *sks = (struct sksmsg *)in;
    int ep = in->endpoint;
    uint64_t base, addr, out_addr;
    uint8_t ool_in[4096] = { };
    struct sksool ool_out = { };
    uint32_t ool_in_len = sks->len;
    uint32_t ool_out_len = in->tag;
    int i;
    struct sksmsg msg = {
        .endpoint = ep,
        .msgid = sks->msgid | 0x80, /* state on return */
        .tag = sks->tag,
        .error = 0x0,
        .len = 0x10,
        .handle = 0x0,
        .unk4 = 0x0,
        .unk5 = 0x0,
    };

    base = box->sks_ool_in_addr;
    addr = base + box->sks_ool_in_offs;
    out_addr = box->sks_ool_out_addr + box->sks_ool_out_offs;

    printf("XXX %s:%d: SKS cmd ep=%02x tag=%02x op=%02x param=%02x data=%08x unk1=%08x hint=%08x\n", __func__, __LINE__, in->endpoint, in->tag, in->op, in->param, in->data, in->unknown1, in->hint);

    if (!base) {
        return;
    }

    if (ool_in_len < sizeof(ool_in)) {
        cpu_physical_memory_read(addr, ool_in, ool_in_len);

        printf("XXX %s:%d OOL buffer: ", __func__, __LINE__);
        for (i = 0; i < ool_in_len; i++) {
            printf("%02x", ool_in[i]);
        }
        printf("\n");
    }

/*

  __stubs::_ccdigest_init(ccsha256_di,ptr);
  __stubs::_ccdigest_update(ccsha256_di,ptr,4,payload + 0x10);
  __stubs::_ccdigest_update(ccsha256_di,ptr,8,payload + 0x14);
  __stubs::_ccdigest_update(ccsha256_di,ptr,4,payload + 0x1c);
  __stubs::_ccdigest_update(ccsha256_di,ptr,8,payload + 0x20);
  __stubs::_ccdigest_update(ccsha256_di,ptr,extra_header_len,payload + 0x28);
  __stubs::_ccdigest_update(ccsha256_di,ptr,data_len,dataptr);

 */

    msg.error = sks_reply(s, box, sks, &ool_out, &ool_out_len);
    msg.len = ool_out_len;

    ool_out.hdr.version = 1;
    ool_out.hdr_len = offsetof(struct sksool, data) -
                      offsetof(struct sksool, hdr);

    g_autofree uint8_t *sha256;
    size_t sha256_len = 0;
    qcrypto_hash_bytes(QCRYPTO_HASH_ALG_SHA256,
                       (char *)&ool_out.hdr.version, ool_out_len -
                       offsetof(struct sksool, hdr.version),
                       &sha256, &sha256_len, NULL);
    memcpy(ool_out.hdr.sha256, sha256, sizeof(ool_out.hdr.sha256));

    cpu_physical_memory_write(out_addr, &ool_out, ool_out_len);

    printf("XXX %s:%d OOL out buffer: ", __func__, __LINE__);
    for (i = 0; i < ool_out_len; i++) {
        printf("%02x", ((uint8_t *)&ool_out)[i]);
    }
    printf("\n");

    outbox_append(s, box, (struct boxmsg *)&msg);
}

static void scrd_handle_msg(SEPState *s, struct sepbox *box)
{
    struct boxmsg *in = &box->inbox.msg;
    struct scrdmsg *scrd = (struct scrdmsg *)in;
    int ep = in->endpoint;
    uint64_t base;
    uint64_t addr;
    char ool_in[256] = { };
    struct scrdmsg msg;
    uint32_t ool_in_len = scrd->len;
    int i;
    int tag = scrd->tag;

    base = box->scrd_ool_in_addr;
    addr = base + box->scrd_ool_in_offs;

    printf("XXX %s:%d: SCRD cmd ep=%02x tag=%02x op=%02x param=%02x data=%08x unk1=%08x hint=%08x\n", __func__, __LINE__, in->endpoint, in->tag, in->op, in->param, in->data, in->unknown1, in->hint);

    if (!base) {
        return;
    }

    cpu_physical_memory_read(addr, ool_in, ool_in_len);

    printf("XXX %s:%d OOL buffer: ", __func__, __LINE__);
    for (i = 0; i < ool_in_len; i++) {
        printf("%02x", ool_in[i]);
    }
    printf("\n");

    msg = (struct scrdmsg) {
        .endpoint = ep,
        .tag = tag,
        .len = 0x0,
        .error = 0x0,
        .unk3 = 0x0,
        .unk4 = 0x0,
    };
    outbox_append(s, box, (struct boxmsg *)&msg);
}

static const char *box2str(SEPState *s, struct sepbox *box)
{
    if (box == &s->asc) {
        return "asc";
    } else if (box == &s->box1) {
        return "box1";
    } else if (box == &s->box2) {
        return "box2";
    }

    return "XXX";
}

__attribute__ ((unused)) static qemu_irq box2irq(SEPState *s, struct sepbox *box)
{
    if (box == &s->asc) {
        return s->irq[0];
    } else if (box == &s->box1) {
        return s->irq[1];
    } else if (box == &s->box2) {
        return s->irq[2];
    }

    return NULL;
}

static void sep_send_status(SEPState *s, struct sepbox *box, int tag)
{
    struct boxmsg msg;

    msg = (struct boxmsg) {
        .endpoint = MSG_ENDPOINT_BOOTSTRAP,
        .tag = tag,
        .op = MSG_OP_STATUS,
        .param = 0x00,
        .hint = 0,
        .data = box->status,
    };
    outbox_append(s, box, &msg);
}

static void sep_update(SEPState *s, struct sepbox *box)
{
    const char *name = box2str(s, box);
    struct boxmsg msg;

    if (!(box->inbox_ctrl & INBOX_CTRL_ENABLE_MASK)) {
        return;
    }

    switch (box->inbox.msg.endpoint) {
    case EP_SKS:
        sks_handle_msg(s, box);
        return;
    case EP_SCRD:
        scrd_handle_msg(s, box);
        return;
    }

    switch (box->inbox.u32[0] & 0xffff00ff) {
    case CMD_INVALIDATE_HMAC:
        box->inbox_ctrl &= ~INBOX_CTRL_FULL_MASK;
        box->inbox_ctrl |= INBOX_CTRL_EMPTY_MASK;
        box->outbox_ctrl &= ~OUTBOX_CTRL_EMPTY_MASK;
        box->outbox[0].u32[0] = 0x7f00ff;
        box->inbox.u32[0] = 0;
        printf("XXX %s:%d %s Processed command CMD_INVALIDATE_HMAC\n", __func__, __LINE__, name);
        sep_raise_irq(s, box);
        break;
    case CMD_GET_STATUS:
        sep_send_status(s, box, box->inbox.msg.tag);

        if (box->status == 1) {
            msg = (struct boxmsg) {
                .endpoint = MSG_ENDPOINT_BOOTSTRAP,
                .tag = box->inbox.msg.tag,
                .op = MSG_OP_SEPROM_RSP1,
                .param = 0x00,
                .hint = MSG_HINT_END_OF_BULK,
                .data = 0xf00db4dd,
                .unknown1 = 0xdeadbeef,
            };
            outbox_append(s, box, &msg);
        }
        printf("XXX %s:%d %s Processed command CMD_GET_STATUS\n", __func__, __LINE__, name);
        break;
    case CMD_START_BOOTTZ0:
        if (box->status == 1) {
            box->status++;
        }
        sep_send_status(s, box, box->inbox.msg.tag);

        msg = (struct boxmsg) {
            .endpoint = MSG_ENDPOINT_BOOTSTRAP,
            .tag = box->inbox.msg.tag,
            .op = MSG_OP_OK_TZ0,
            .param = 0x00,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x0,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);
        printf("XXX %s:%d %s Processed command CMD_START_BOOTTZ0\n", __func__, __LINE__, name);
        break;
    case CMD_BOOT_IMG4:
        if (box->status == 2) {
            box->status++;
        }
        sep_send_status(s, box, box->inbox.msg.tag);

        msg = (struct boxmsg) {
            .endpoint = MSG_ENDPOINT_BOOTSTRAP,
            .tag = box->inbox.msg.tag,
            .op = MSG_OP_OK_IMG4,
            .param = 0x00,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x0,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);
        printf("XXX %s:%d %s Processed command CMD_BOOT_IMG4\n", __func__, __LINE__, name);
        break;
    case CMD_SET_SHMBUF:
        box->shmbuf_addr = box->inbox.msg.data << 12;
        msg = (struct boxmsg) {
            .endpoint = 0x0,
            .tag = 0,
            .op = 0xd,
            .param = 0x00,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x0,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);

        msg = (struct boxmsg) {
            .endpoint = 0xff,
            .tag = 0,
            .op = MSG_OP_BOOTED_UP,
            .param = 0x00,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x0,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);

        /* Expose Secure Key Storage endpoint */

        msg = (struct boxmsg) {
            .endpoint = MSG_ENDPOINT_DISCOVERY,
            .tag = 0,
            .op = MSG_OP_DISCOVERY_NEWID,
            .param = EP_SKS,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x736b7300,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);

        msg = (struct boxmsg) {
            .endpoint = MSG_ENDPOINT_DISCOVERY,
            .tag = 0,
            .op = MSG_OP_DISCOVERY_NEWSVC,
            .param = EP_SKS,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x736b7300,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);

        /* Expose Secure Credential Manager endpoint */

        msg = (struct boxmsg) {
            .endpoint = MSG_ENDPOINT_DISCOVERY,
            .tag = 0,
            .op = MSG_OP_DISCOVERY_NEWID,
            .param = EP_SCRD,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x73637264,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);

        msg = (struct boxmsg) {
            .endpoint = MSG_ENDPOINT_DISCOVERY,
            .tag = 0,
            .op = MSG_OP_DISCOVERY_NEWSVC,
            .param = EP_SCRD,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x73637264,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);

        printf("XXX %s:%d %s Processed command CMD_SET_SHMBUF\n", __func__, __LINE__, name);
        break;

    case CMD_SECMODE_REQUEST:
        sep_reply(s, box, 0, 0);

        printf("XXX %s:%d %s Processed command CMD_SECMODE_REQUEST\n", __func__, __LINE__, name);
        break;

    case CMD_SKS_SET_OOL_IN_ADDR:
        box->sks_ool_in_addr = box->inbox.msg.data << 12;
        sep_reply(s, box, 0, 0);

        printf("XXX %s:%d %s Processed command CMD_SKS_SET_OOL_IN_ADDR\n", __func__, __LINE__, name);
        break;

    case CMD_SKS_SET_OOL_IN_SIZE:
        box->sks_ool_in_size = box->inbox.msg.data;
        sep_reply(s, box, 0, 0);

        printf("XXX %s:%d %s Processed command CMD_SKS_SET_OOL_IN_SIZE\n", __func__, __LINE__, name);
        break;

    case CMD_SKS_SET_OOL_OUT_ADDR:
        box->sks_ool_out_addr = box->inbox.msg.data << 12;
        sep_reply(s, box, 0, 0);

        printf("XXX %s:%d %s Processed command CMD_SKS_SET_OOL_OUT_ADDR\n", __func__, __LINE__, name);
        break;

    case CMD_SKS_SET_OOL_OUT_SIZE:
        box->sks_ool_out_size = box->inbox.msg.data;
        sep_reply(s, box, 0, 0);

        printf("XXX %s:%d %s Processed command CMD_SKS_SET_OOL_OUT_SIZE\n", __func__, __LINE__, name);
        break;

    case CMD_SCRD_SET_OOL_IN_ADDR:
        box->scrd_ool_in_addr = box->inbox.msg.data << 12;
        sep_reply(s, box, 0, 0);

        printf("XXX %s:%d %s Processed command CMD_SCRD_SET_OOL_IN_ADDR\n", __func__, __LINE__, name);
        break;

    case CMD_SCRD_SET_OOL_IN_SIZE:
        box->scrd_ool_in_size = box->inbox.msg.data;
        sep_reply(s, box, 0, 0);

        printf("XXX %s:%d %s Processed command CMD_SCRD_SET_OOL_IN_SIZE\n", __func__, __LINE__, name);
        break;

    case CMD_SCRD_SET_OOL_OUT_ADDR:
        box->scrd_ool_out_addr = box->inbox.msg.data << 12;
        sep_reply(s, box, 0, 0);

        printf("XXX %s:%d %s Processed command CMD_SCRD_SET_OOL_OUT_ADDR\n", __func__, __LINE__, name);
        break;

    case CMD_SCRD_SET_OOL_OUT_SIZE:
        box->scrd_ool_out_size = box->inbox.msg.data;
        sep_reply(s, box, 0, 0);

        printf("XXX %s:%d %s Processed command CMD_SCRD_SET_OOL_OUT_SIZE\n", __func__, __LINE__, name);
        break;

    case 0:
        /* No command yet, wait for one */
        break;

    default:
        printf("XXX %s:%d %s Unknown command %08x [ep=%#02x tag=%#02x op=%#02x param=%#02x data=%#08x]\n", __func__, __LINE__, name, box->inbox.u32[0], box->inbox.msg.endpoint, box->inbox.msg.tag, box->inbox.msg.op, box->inbox.msg.param, box->inbox.msg.data);
        break;
    }
}

static uint64_t sep_read(SEPState *s, struct sepbox *box, hwaddr offset, unsigned size)
{
    const char *name = box2str(s, box);
    uint64_t res = 0;

    switch (offset) {
    case INBOX_OFFSET ... INBOX_OFFSET + BOX_LEN - 1:
        res = box->inbox.u32[(offset - INBOX_OFFSET) / 4];
        break;
    case OUTBOX_OFFSET:
    case OUTBOX_OFFSET + 0x4:
    case OUTBOX_OFFSET + 0x8:
        res = box->outbox[0].u32[(offset - OUTBOX_OFFSET) / 4];
        break;
    case OUTBOX_OFFSET + 0xc:
        res = box->outbox[0].u32[(offset - OUTBOX_OFFSET) / 4];
        outbox_pop(s, box);
        break;
    case INBOX_CTRL_OFFSET:
        res = box->inbox_ctrl;
        break;
    case OUTBOX_CTRL_OFFSET:
        res = box->outbox_ctrl;
        break;
    default:
        printf("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
        return 0;
    }

    printf("%s: %s read(%"HWADDR_PRIx") = %"PRIx64"\n", __func__, name, offset, res);
    return res;
}

static void sep_write(SEPState *s, struct sepbox *box, hwaddr offset,
                      uint64_t val, unsigned size)
{
    const char *name = box2str(s, box);

    printf("%s: %s write(%"HWADDR_PRIx ", %"PRIx64")\n", __func__, name, offset, val);

    switch (offset) {
    case INBOX_OFFSET:
    case INBOX_OFFSET + 0x4:
    case INBOX_OFFSET + 0x8:
        box->inbox.u32[(offset - INBOX_OFFSET) / 4] = val;
        box->inbox_ctrl &= ~INBOX_CTRL_EMPTY_MASK;
        break;
    case INBOX_OFFSET + 0xc:
        box->inbox.u32[(offset - INBOX_OFFSET) / 4] = val;
        box->inbox_ctrl &= ~INBOX_CTRL_EMPTY_MASK;
        box->inbox_ctrl |= INBOX_CTRL_FULL_MASK;

        sep_update(s, box);
        break;
    case OUTBOX_OFFSET ... OUTBOX_OFFSET + BOX_LEN - 1:
        box->outbox[0].u32[(offset - OUTBOX_OFFSET) / 4] = val;
        break;
    case INBOX_CTRL_OFFSET:
        box->inbox_ctrl = val;
        break;
    case OUTBOX_CTRL_OFFSET:
        box->outbox_ctrl = val;
        break;
    default:
        printf("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
        return;
    }
}

static uint64_t sep_ascwrap_read(void *opaque, hwaddr offset, unsigned size)
{
    SEPState *s = opaque;

    return sep_read(s, &s->asc, offset, size);
}

static void sep_ascwrap_write(void *opaque, hwaddr offset, uint64_t val,
                             unsigned size)
{
    SEPState *s = opaque;

    sep_write(s, &s->asc, offset, val, size);
}

static const MemoryRegionOps sep_ascwrap_ops = {
    .read = sep_ascwrap_read,
    .write = sep_ascwrap_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid = {
        .min_access_size = 4,
        .max_access_size = 8,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
};

static uint64_t sep_box1_read(void *opaque, hwaddr offset, unsigned size)
{
    SEPState *s = opaque;

    return sep_read(s, &s->box1, offset, size);
}

static void sep_box1_write(void *opaque, hwaddr offset, uint64_t val,
                             unsigned size)
{
    SEPState *s = opaque;

    sep_write(s, &s->box1, offset, val, size);
}

static const MemoryRegionOps sep_box1_ops = {
    .read = sep_box1_read,
    .write = sep_box1_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid = {
        .min_access_size = 4,
        .max_access_size = 8,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
};

static uint64_t sep_box2_read(void *opaque, hwaddr offset, unsigned size)
{
    SEPState *s = opaque;

    return sep_read(s, &s->box2, offset, size);
}

static void sep_box2_write(void *opaque, hwaddr offset, uint64_t val,
                             unsigned size)
{
    SEPState *s = opaque;

    sep_write(s, &s->box2, offset, val, size);
}

static const MemoryRegionOps sep_box2_ops = {
    .read = sep_box2_read,
    .write = sep_box2_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid = {
        .min_access_size = 4,
        .max_access_size = 8,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
};

static void sep_reset(DeviceState *d)
{
    struct sepbox resetbox = {
        .outbox_ctrl = OUTBOX_CTRL_EMPTY_MASK | OUTBOX_CTRL_ENABLE_MASK,
        .inbox_ctrl = INBOX_CTRL_EMPTY_MASK | INBOX_CTRL_ENABLE_MASK,
        .status = 1,
    };
    SEPState *s = SEP(d);

    s->asc = resetbox;
    s->box1 = resetbox;
    s->box2 = resetbox;
}

static void sep_init(Object *obj)
{
    SEPState *s = SEP(obj);

    memory_region_init_io(&s->iomem[0], obj, &sep_box1_ops, s, TYPE_SEP,
                          0x6c000);
    memory_region_init_io(&s->iomem[1], obj, &sep_box2_ops, s, TYPE_SEP,
                          0x60000);
    memory_region_init_io(&s->iomem[2], obj, &sep_ascwrap_ops, s, TYPE_SEP,
                          0x6c000);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->iomem[0]);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->iomem[1]);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->iomem[2]);
    sysbus_init_irq(SYS_BUS_DEVICE(s), &s->irq[0]);
    sysbus_init_irq(SYS_BUS_DEVICE(s), &s->irq[1]);
    sysbus_init_irq(SYS_BUS_DEVICE(s), &s->irq[2]);
    sysbus_init_irq(SYS_BUS_DEVICE(s), &s->irq[3]);
}

static void sep_realize(DeviceState *dev, Error **errp)
{
    msi_nonbroken = true;
}

static void sep_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->reset = sep_reset;
    dc->realize = sep_realize;
}

static TypeInfo sep_info = {
    .name          = TYPE_SEP,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(SEPState),
    .class_init    = sep_class_init,
    .instance_init = sep_init,
};

static void sep_register_types(void)
{
    type_register_static(&sep_info);
}

type_init(sep_register_types)
