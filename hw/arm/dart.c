#include "qemu/osdep.h"
#include "hw/irq.h"
#include "migration/vmstate.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "trace.h"
#include "hw/sysbus.h"
#include "hw/pci/msi.h"

#define TYPE_DART          "dart"

typedef struct DARTState {
    /* Private */
    SysBusDevice parent_obj;

    /* Public */
    qemu_irq irq;
    MemoryRegion iomem;
} DARTState;

OBJECT_DECLARE_SIMPLE_TYPE(DARTState, DART)

/* Update interrupts.  */
static void dart_update(DARTState *s)
{
    bool set = false;

    qemu_set_irq(s->irq, set);
}

static uint64_t dart_read(void *opaque, hwaddr offset, unsigned size)
{
    DARTState *s = opaque;
    uint64_t res = 0;

    (void)s;
    switch (offset) {
    case 0x0: /* CFG */
#define CFG_EDT       0x80000000
#define CFG_PAGE_4K   0xc000000
        res = CFG_EDT | CFG_PAGE_4K;
        break;
    case 0x4: /* CFG2 */
#define CFG2_SOMETHING_ENABLED  0x0000001
#define CFG2_APF_MASK  0x000ff00
        break;
    case 0x80: /* SID_0123_REMAP */
        res = 0x03020100;
        break;
    case 0x84: /* SID_4567_REMAP */
        res = 0x07060504;
        break;
    case 0x88: /* SID_89ab_REMAP */
        res = 0x0b0a0908;
        break;
    case 0x8c: /* SID_cdef_REMAP */
        res = 0x0f0e0d0c;
        break;
    default:
        printf("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
        return 0;
    }

    printf("%s: read(%"HWADDR_PRIx") = %"PRIx64"\n", __func__, offset, res);
    return res;
}

static void dart_write(void *opaque, hwaddr offset, uint64_t val,
                             unsigned size)
{
    DARTState *s = opaque;

    printf("%s: write(%"HWADDR_PRIx ", %"PRIx64")\n", __func__, offset, val);

    switch (offset) {
    default:
        printf("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
        return;
    }
    dart_update(s);
}

static const MemoryRegionOps dart_ops = {
    .read = dart_read,
    .write = dart_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid.min_access_size = 4,
    .valid.max_access_size = 4,
};

static void dart_reset(DeviceState *d)
{
}

static void dart_init(Object *obj)
{
    DARTState *s = DART(obj);

    memory_region_init_io(&s->iomem, obj, &dart_ops, s, TYPE_DART,
                          0x4000);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->iomem);
    sysbus_init_irq(SYS_BUS_DEVICE(s), &s->irq);
}

static void dart_realize(DeviceState *dev, Error **errp)
{
    msi_nonbroken = true;
}

static void dart_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->reset = dart_reset;
    dc->realize = dart_realize;
}

static TypeInfo dart_info = {
    .name          = TYPE_DART,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(DARTState),
    .class_init    = dart_class_init,
    .instance_init = dart_init,
};

static void dart_register_types(void)
{
    type_register_static(&dart_info);
}

type_init(dart_register_types)
