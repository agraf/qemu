#include "qemu/osdep.h"
#include "hw/irq.h"
#include "migration/vmstate.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "trace.h"
#include "hw/sysbus.h"
#include "hw/pci/msi.h"

#define TYPE_AIC          "aic"
#define AIC_MAX_IRQS      64
#define AIC_MAX_MSI       0x100

typedef struct AICState {
    /* Private */
    SysBusDevice parent_obj;

    /* Public */
    qemu_irq irq;
    MemoryRegion iomem;

    uint64_t glb_cfg;
    DECLARE_BITMAP(msi_pending, AIC_MAX_MSI);
} AICState;

OBJECT_DECLARE_SIMPLE_TYPE(AICState, AIC)

#define kAICAicRev                      (0x0000)
#define kAICAicCap0                     (0x0004)
#define kAICAicCap0Int(n)               ((n) & 0x3FF)
#define kAICAicCap0Proc(n)              ((((n) >> 16) & 0x1F) + 1)
#define kAICAicCap1                     (0x0008)
#define kAICAicRst                      (0x000C)
#define kAICGlbCfg                      (0x0010)
#define kAICMainTimLo                   (0x0020)
#define kAICMainTimHi                   (0x0028)
#define kAICIPINormalDbg                (0x0030)
#define kAICIPISelfDbg                  (0x0034)

#define kAICWhoAmI                      (0x2000)
#define kAICIack                        (0x2004)
#define kAICIackVecType(n)              (((n) >> 16) & 0x7)
#define kAICIackVecTypeSpurious         (0)
#define kAICIackVecTypeExtInt           (1)
#define kAICIackVecTypeIPI              (4)
#define kAICIackVecTypeTimer            (7)
#define kAICIackVecExtInt(n)            ((n) & 0x3FF)
#define kAICIackVecIPIType(n)           ((n) & 0x003)
#define kAICIackVecIPITypeNormal        (1)
#define kAICIackVecIPITypeSelf          (2)
#define kAICIPISet                      (0x2008)
#define kAICIPIClr                      (0x200C)
#define kAICIPIClrSelf                  (0x80000000)
#define kAICTmrCfg                      (0x2010)
#define kAICTmrCfgEn                    (1)
#define kAICTmrCfgFslPTI                (0 << 4)
#define kAICTmrCfgFslSGTI               (1 << 4)
#define kAICTmrCfgFslETI                (2 << 4)
#define kAICTmrCnt                      (0x2014)
#define kAICTmrIntStat                  (0x2018)
#define kAICTmrIntStatPct               (1)
#define kAICTmrStateSet                 (0x201C)
#define kAICTmrStateClr                 (0x2020)
#define kAICBankedCoreRegs              (0x2000)
#define kAICBankedCoreTmrCnt            (0x14)
#define kAICBankedCoreTmrIntStat        (0x18)

#define kAICTgtDst(n)                   (0x3000 + (n) * 4)
#define kAICSwGenSet(n)                 (0x4000 + (n) * 4)
#define kAICSwGenClr(n)                 (0x4080 + (n) * 4)
#define kAICIntMaskSet(n)               (0x4100 + (n) * 4)
#define kAICIntMaskClr(n)               (0x4180 + (n) * 4)
#define kAICHwIntMon(n)                 (0x4200 + (n) * 4)

#define kAICAliasWhoAmI(n)              (0x5000 + (n) * 0x80 + 0x00)
#define kAICAliasIack(n)                (0x5000 + (n) * 0x80 + 0x04)
#define kAICAliasIPISet(n)              (0x5000 + (n) * 0x80 + 0x08)
#define kAICAliasIPIClr(n)              (0x5000 + (n) * 0x80 + 0x0C)
#define kAICAliasTmrCfg(n)              (0x5000 + (n) * 0x80 + 0x10)
#define kAICAliasTmrCnt(n)              (0x5000 + (n) * 0x80 + 0x14)
#define kAICAliasTmrIntStat(n)          (0x5000 + (n) * 0x80 + 0x18)
#define kAICAliasTmrStateSet(n)         (0x5000 + (n) * 0x80 + 0x1C)
#define kAICAliasTmrStateClr(n)         (0x5000 + (n) * 0x80 + 0x20)

#define kAICExtIntShift                 (5)
#define kAICExtIntMask                  (0x1F)

//#define DPRINTF(...) printf(__VA_ARGS__)
#define DPRINTF(...) do { } while(0)

/* Update interrupts.  */
static void aic_update(AICState *s)
{
    bool set = false;

    /* MSI pending? Fire IRQ! */
    set = set || !bitmap_empty(s->msi_pending, AIC_MAX_MSI);

    if (!(s->glb_cfg & 0x700000)) {
        set = false;
    }

    qemu_set_irq(s->irq, set);
}

static void aic_set_irq(void *opaque, int irq, int level)
{
    AICState *s = opaque;

    /* Let's assume everything is edge based for now */
    if (level && (s->glb_cfg & 0x700000)) {
        set_bit(irq + 0x10, s->msi_pending);
        aic_update(s);
    }
}

static uint64_t aic_read(void *opaque, hwaddr offset, unsigned size)
{
    AICState *s = opaque;
    uint64_t res = 0;

    (void)s;
    switch (offset) {
    case kAICAicCap0:
        res = AIC_MAX_IRQS | 0x1f0000; /* 32 CPUs */
        break;
    case kAICIack:
        if (!bitmap_empty(s->msi_pending, AIC_MAX_MSI)) {
            uint64_t irq = find_first_bit(s->msi_pending, AIC_MAX_MSI);
            res = (kAICIackVecTypeExtInt << 16) | irq;
            clear_bit(irq, s->msi_pending);
            aic_update(s);
        }
        break;
    case kAICGlbCfg:
        res = s->glb_cfg;
        break;
    default:
        DPRINTF("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
    }

    DPRINTF("%s: read(%"HWADDR_PRIx") = %"PRIx64"\n", __func__, offset, res);
    return res;
}

static void aic_write(void *opaque, hwaddr offset, uint64_t val,
                             unsigned size)
{
    AICState *s = opaque;

    DPRINTF("%s: write(%"HWADDR_PRIx ", %"PRIx64")\n", __func__, offset, val);

    switch (offset) {
    case 0xc000: /* MSI window */
        if (val < AIC_MAX_MSI) {
            set_bit(val, s->msi_pending);
        }
        break;
    case kAICGlbCfg:
        s->glb_cfg = val;
        break;
    default:
        DPRINTF("%s: Bad offset %"HWADDR_PRIx"\n", __func__, offset);
        break;
    }

    aic_update(s);
}

static const MemoryRegionOps aic_ops = {
    .read = aic_read,
    .write = aic_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid.min_access_size = 4,
    .valid.max_access_size = 4,
};

static void aic_reset(DeviceState *d)
{
}

static void aic_init(Object *obj)
{
    AICState *s = AIC(obj);

    memory_region_init_io(&s->iomem, obj, &aic_ops, s, TYPE_AIC,
                          0xd000);
    sysbus_init_mmio(SYS_BUS_DEVICE(s), &s->iomem);

    qdev_init_gpio_in(DEVICE(s), aic_set_irq, AIC_MAX_IRQS);

    sysbus_init_irq(SYS_BUS_DEVICE(s), &s->irq);
}

static void aic_realize(DeviceState *dev, Error **errp)
{
    msi_nonbroken = true;
}

static void aic_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->reset = aic_reset;
    dc->realize = aic_realize;
}

static TypeInfo aic_info = {
    .name          = TYPE_AIC,
    .parent        = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(AICState),
    .class_init    = aic_class_init,
    .instance_init = aic_init,
};

static void aic_register_types(void)
{
    type_register_static(&aic_info);
}

type_init(aic_register_types)
