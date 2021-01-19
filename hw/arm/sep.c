#include "qemu/osdep.h"
#include "hw/irq.h"
#include "migration/vmstate.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "trace.h"
#include "hw/sysbus.h"
#include "hw/pci/msi.h"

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

#define CMD_INVALIDATE_HMAC 0x001b00ff
#define CMD_GET_STATUS      0x000200ff
#define CMD_START_BOOTTZ0   0x000500ff
#define CMD_BOOT_IMG4       0x000600ff
#define CMD_SET_SHMBUF      0x001000fe
#define CMD_UPDATE_DT       0x00140000
#define CMD_SKS_UNK1        0x02040000
#define CMD_SCRD_UNK1       0x03040000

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

#define EP_SKS  0x2
#define EP_SCRD  0x3

struct boxmsg {
    uint8_t endpoint;
    uint8_t tag;
    uint8_t op;
    uint8_t param;
    uint32_t data;
    uint32_t unknown1;
    uint32_t hint;
};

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
    uint32_t shmbuf;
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

static qemu_irq box2irq(SEPState *s, struct sepbox *box)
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
        box->shmbuf = box->inbox.msg.data;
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
#if 0
{
    extern void qemu_system_debug_request(void);
    qemu_system_debug_request();
}
#endif
        break;

    case CMD_UPDATE_DT:
        box->shmbuf = box->inbox.msg.data;
        msg = (struct boxmsg) {
            .endpoint = 0x0,
            .tag = box->inbox.msg.tag,
            .op = 0xd,
            .param = 0x00,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x0,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);

        printf("XXX %s:%d %s Processed command CMD_UPDATE_DT\n", __func__, __LINE__, name);
        break;

    case CMD_SKS_UNK1:
        box->shmbuf = box->inbox.msg.data;
        msg = (struct boxmsg) {
            .endpoint = EP_SKS,
            .tag = box->inbox.msg.tag,
            .op = 0x04,
            .param = 0x00,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x0,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);

        printf("XXX %s:%d %s Processed command CMD_SKS_UNK1\n", __func__, __LINE__, name);
        break;

    case CMD_SCRD_UNK1:
        box->shmbuf = box->inbox.msg.data;
        msg = (struct boxmsg) {
            .endpoint = EP_SCRD,
            .tag = box->inbox.msg.tag,
            .op = 0x04,
            .param = 0x00,
            .hint = MSG_HINT_END_OF_BULK,
            .data = 0x0,
            .unknown1 = 0x0,
        };
        outbox_append(s, box, &msg);

        printf("XXX %s:%d %s Processed command CMD_SCRD_UNK1\n", __func__, __LINE__, name);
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
        box->inbox_ctrl |= INBOX_CTRL_FULL_MASK;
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
