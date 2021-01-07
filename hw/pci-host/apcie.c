#include "qemu/osdep.h"
#include "qapi/error.h"
#include "hw/irq.h"
#include "hw/pci-host/gpex.h"
#include "hw/qdev-properties.h"
#include "migration/vmstate.h"
#include "qemu/module.h"

#define TYPE_APCIE_HOST       "apcie"

typedef struct APCIEHost {
    GPEXHost parent_obj;

    MemoryRegion iomem;

    uint32_t phy[1];
    uint32_t unknown1;

    struct {
        uint32_t unknown2;
        uint32_t unknown3;
    } ports[3];
} APCIEHost;

OBJECT_DECLARE_SIMPLE_TYPE(APCIEHost, APCIE_HOST)

static void (*gpex_host_realize)(DeviceState *dev, Error **errp);

static uint64_t apcie_read(void *opaque, hwaddr offset, unsigned size)
{
    APCIEHost *s = opaque;
    uint64_t res = 0;
    int port = (offset >> 20) - 1;

    /* Catch all ports through a single case */
    if (offset & ~0xfffff) {
        offset &= 0xfffff;
        offset |= 0x100000;
    }

    switch (offset) {
    case 0x58:
        if (s->unknown1 & 1) {
            res |= 1;
        }
        break;
    case 0x28:
        /* waitForRefclkGood */
        res = 1 << 4;
        break;
    case 0x40000:
        /* ReadPhy(0) */
        res = s->phy[0];
        break;
    case 0x109000:
        /* readPhyGlueLaneReg - really follows the ReadPhy() logic */
        res = s->ports[port].unknown3; //(1 << 3) | (1 << 2) | (1 << 1);
        break;
    case 0x100208: /* linksts */
#define LINKSTS_PORT_ENABLED (1 << 0)
        res = (s->ports[port].unknown2 & 0x100) ? 0 : 0xfffffffb;
        break;
    case 0x100100: /* pcielint */
    case 0x100210: /* linkcdmsts */
        break;
    case 0x100800:
        /* initializeRootComplex() */
        res = s->ports[port].unknown2;
        break;
    case 0x100804:
        /* enablePortHardware() */
        if (s->ports[port].unknown2 & 1) {
            res |= 1;
        }
        break;
    default:
        printf("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
        return 0;
    }

    printf("%s: read(%"HWADDR_PRIx") = %"PRIx64"\n", __func__, offset, res);
    return res;
}

static void apcie_write(void *opaque, hwaddr offset, uint64_t val,
                        unsigned size)
{
    APCIEHost *s = opaque;
    int port = (offset >> 20) - 1;

    /* Catch all ports through a single case */
    if (offset & ~0xfffff) {
        offset &= 0xfffff;
        offset |= 0x100000;
    }

    printf("%s: write(%"HWADDR_PRIx ", %"PRIx64")\n", __func__, offset, val);

    switch (offset) {
    case 0x50:
        s->unknown1 = val;
        break;
    case 0x100800:
        s->ports[port].unknown2 = val;
        break;
    case 0x109000:
        /* RefClockBuffer */
        if (val & 0x1) {
            val |= 0x4;
        }
        if (val & 0x2) {
            val |= 0x2;
        }
        s->ports[port].unknown3 = val;
        break;
    case 0x40000:
        /* WritePhy(0) */
        if (val & 0x1) {
            val |= 0x4;
        }
        if (val & 0x2) {
            val |= 0x8;
        }
        s->phy[0] = val;
        break;
    default:
        printf("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
        return;
    }
}

static const MemoryRegionOps apcie_ops = {
    .read = apcie_read,
    .write = apcie_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid.min_access_size = 4,
    .valid.max_access_size = 4,
};

static void apcie_host_realize(DeviceState *dev, Error **errp)
{
    APCIEHost *s = APCIE_HOST(dev);

    gpex_host_realize(dev, errp);
    memory_region_init_io(&s->iomem, OBJECT(s), &apcie_ops, s, TYPE_APCIE_HOST,
                          0x400000);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->iomem);
}

static void apcie_host_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    gpex_host_realize = dc->realize;
    dc->realize = apcie_host_realize;
}

static const TypeInfo apcie_host_info = {
    .name       = TYPE_APCIE_HOST,
    .parent     = TYPE_GPEX_HOST,
    .instance_size = sizeof(APCIEHost),
    .class_init = apcie_host_class_init,
};

static void apcie_register(void)
{
    type_register_static(&apcie_host_info);
}

type_init(apcie_register)
