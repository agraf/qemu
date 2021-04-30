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

void tb_flush(CPUState *cpu);

#define TYPE_AES          "apple-aes"

typedef struct AESState {
    /* Private */
    SysBusDevice parent_obj;

    /* Public */
    qemu_irq irq;
    MemoryRegion iomem;
} AESState;

OBJECT_DECLARE_SIMPLE_TYPE(AESState, AES)

#define REG_DPA_SEEDED        0xc
#define REG_UNK1              0x24

/* Second window */
#define REG_4000_UNK1         0x4000

static void aes_raise_irq(AESState *s)
{
    qemu_irq_pulse(s->irq);
}

static uint64_t aes_read(void *opaque, hwaddr offset, unsigned size)
{
    AESState *s = opaque;
    uint64_t res = 0;
    bool stop = false;

    switch (offset) {
    case REG_DPA_SEEDED:
        res = 0xfff0;
        break;

    case REG_UNK1:
        res = 0;
        break;

    case REG_4000_UNK1:
        res = 0;
        break;

    default:
        printf("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
        stop = true;
        break;
    }

    printf("%s: read(%"HWADDR_PRIx") = %"PRIx64"\n", __func__, offset, res);

    if (stop) {
        tb_flush(current_cpu);
        cpu_handle_guest_debug(current_cpu);
    }

    return res;
}

static void aes_write(void *opaque, hwaddr offset, uint64_t val, unsigned size)
{
    AESState *s = opaque;

    printf("%s: write(%"HWADDR_PRIx ", %"PRIx64")\n", __func__, offset, val);

    switch (offset) {
    default:
        printf("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
        return;
    }
}

static const MemoryRegionOps aes_ops = {
    .read = aes_read,
    .write = aes_write,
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

static void aes_reset(DeviceState *d)
{
}

static void aes_init(Object *obj)
{
    AESState *s = AES(obj);

    memory_region_init_io(&s->iomem, obj, &aes_ops, s, TYPE_AES,
                          0x8000);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->iomem);
    sysbus_init_irq(SYS_BUS_DEVICE(s), &s->irq);
}

static void aes_realize(DeviceState *dev, Error **errp)
{
}

static void aes_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->reset = aes_reset;
    dc->realize = aes_realize;
}

static TypeInfo aes_info = {
    .name          = TYPE_AES,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(AESState),
    .class_init    = aes_class_init,
    .instance_init = aes_init,
};

static void aes_register_types(void)
{
    type_register_static(&aes_info);
}

type_init(aes_register_types)
