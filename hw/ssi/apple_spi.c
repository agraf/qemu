/*
 * QEMU model of the Apple SPI Controller
 */

#include "qemu/osdep.h"
#include "hw/sysbus.h"
#include "migration/vmstate.h"
#include "qemu/log.h"
#include "qemu/module.h"
#include "qemu/fifo8.h"

#include "hw/irq.h"
#include "hw/qdev-properties.h"
#include "hw/ssi/ssi.h"
#include "qom/object.h"

#if 0
#define DEBUG(...) do { \
    printf(": %s: ", __func__); \
    printf("" __VA_ARGS__); \
    } while(0)
#else
    #define DEBUG(...) do { } while(0)
#endif

#define REG(x) (x / 4)

#define REG_CLKCFG			REG(0x00)
#define  REG_CLKCFG_ENABLE		0xD
#define REG_CONFIG			REG(0x04)
#define  REG_CONFIG_AUTOTX		BIT(0)
#define  REG_CONFIG_PIOEN		BIT(5)
#define  REG_CONFIG_IE_RXRDY		BIT(7)
#define  REG_CONFIG_IE_TXEMPTY		BIT(8)
#define  REG_CONFIG_IE_COMPL		BIT(21)
#define  REG_CONFIG_SET			0x00040000
#define REG_STATUS			REG(0x08)
#define  REG_STATUS_RXRDY		BIT(0)
#define  REG_STATUS_TXEMPTY		BIT(1)
#define  REG_STATUS_COMPL		BIT(22)
#define REG_PIN				REG(0x0C)
#define  REG_PIN_CS			BIT(1)
#define REG_TXDATA			REG(0x10)
#define REG_RXDATA			REG(0x20)
#define REG_CLKDIV			REG(0x30)
#define  REG_CLKDIV_MAX			2047
#define REG_RXCNT			REG(0x34)
#define REG_CLKIDLE			REG(0x38)
#define REG_TXCNT			REG(0x4C)
#define REG_AVAIL			REG(0x10C)
#define  REG_AVAIL_TXFIFO_MASK		(255 << 8)
#define   REG_AVAIL_TXFIFO_SHIFT	8
#define  REG_AVAIL_RXFIFO_MASK		(255 << 24)
#define   REG_AVAIL_RXFIFO_SHIFT	24
#define REG_HWDLY_CFG			REG(0x150)
#define  REG_HWDLY_CFG_EN		BIT(24)
#define REG_SPCON			REG(0x154)
#define  REG_SPCON_MODE			BIT(8)
#define REG_HWDLY_PRE			REG(0x160)
#define  REG_HWDLY_PRE_EN		BIT(0)
#define  REG_HWDLY_PRE_MAGIC		0x823
#define  REG_HWDLY_PRE_SHIFT		16
#define REG_HWDLY_POST			REG(0x168)
#define  REG_HWDLY_POST_EN		BIT(0)
#define  REG_HWDLY_POST_MAGIC		0x423
#define  REG_HWDLY_POST_SHIFT		16
#define REG_HWDLY_POST_2		REG(0x194)

#define TIMEOUT_MS			1000

#define FIFO_SIZE			16

#define R_MAX (0x200 / 4)

#define TYPE_APPLE_SPI "apple-spi"
OBJECT_DECLARE_SIMPLE_TYPE(AppleSPI, APPLE_SPI)

struct AppleSPI {
    SysBusDevice parent_obj;

    MemoryRegion mmio;

    qemu_irq irq;
    int irqline;

    uint8_t num_cs;
    qemu_irq *cs_lines;

    SSIBus *spi;

    Fifo8 rx_fifo;
    Fifo8 tx_fifo;

    uint32_t regs[R_MAX];
};

static void txfifo_reset(AppleSPI *s)
{
    fifo8_reset(&s->tx_fifo);
}

static void rxfifo_reset(AppleSPI *s)
{
    fifo8_reset(&s->rx_fifo);
}

static void apple_spi_update_cs(AppleSPI *s)
{
    qemu_set_irq(s->cs_lines[0], false);
}

static void apple_spi_update_irq(AppleSPI *s)
{
    uint32_t pending = false;

    pending = pending || (s->regs[REG_AVAIL] & REG_AVAIL_RXFIFO_MASK);

    if (pending != s->irqline) {
        s->irqline = pending;
        qemu_set_irq(s->irq, pending);
    }

}

static void apple_spi_do_reset(AppleSPI *s)
{
    memset(s->regs, 0, sizeof s->regs);

    rxfifo_reset(s);
    txfifo_reset(s);

    apple_spi_update_irq(s);
    apple_spi_update_cs(s);

    s->regs[REG_AVAIL] = FIFO_SIZE << REG_AVAIL_TXFIFO_SHIFT;
}

static void apple_spi_reset(DeviceState *d)
{
    apple_spi_do_reset(APPLE_SPI(d));
}

static inline int spi_master_enabled(AppleSPI *s)
{
    return true;
}

enum rxtx {
    RX,
    TX,
};

static void spi_avail(AppleSPI *s, enum rxtx rxtx, int diff)
{
    uint32_t avail;

    switch (rxtx) {
    case RX:
        avail = (s->regs[REG_AVAIL] >> REG_AVAIL_RXFIFO_SHIFT) & 0xff;
        avail += diff;
        avail &= 0xff;
        s->regs[REG_AVAIL] &= ~REG_AVAIL_RXFIFO_MASK;
        s->regs[REG_AVAIL] |= avail << REG_AVAIL_RXFIFO_SHIFT;
        break;
    case TX:
        avail = (s->regs[REG_AVAIL] >> REG_AVAIL_TXFIFO_SHIFT) & 0xff;
        avail += diff;
        avail &= 0xff;
        s->regs[REG_AVAIL] &= ~REG_AVAIL_TXFIFO_MASK;
        s->regs[REG_AVAIL] |= avail << REG_AVAIL_TXFIFO_SHIFT;
        break;
    }
}

static void spi_flush_txfifo(AppleSPI *s)
{
    uint32_t tx;
    uint32_t rx;

    while (!fifo8_is_empty(&s->tx_fifo)) {
        tx = (uint32_t)fifo8_pop(&s->tx_fifo);
        spi_avail(s, TX, 1);
        DEBUG("data tx:%x\n", tx);
        s->regs[REG_TXCNT]++;
        rx = ssi_transfer(s->spi, tx);
        DEBUG("data rx:%x\n", rx);
        if (fifo8_is_full(&s->rx_fifo)) {
        } else {
            fifo8_push(&s->rx_fifo, (uint8_t)rx);
            spi_avail(s, RX, 1);
            s->regs[REG_STATUS] |= REG_STATUS_RXRDY;
            s->regs[REG_RXCNT]++;
            if (fifo8_is_full(&s->rx_fifo)) {
            }
        }

        s->regs[REG_STATUS] |= REG_STATUS_TXEMPTY;
    }
}

static uint64_t
spi_read(void *opaque, hwaddr addr, unsigned int size)
{
    AppleSPI *s = opaque;
    uint32_t r = 0;

    addr >>= 2;
    switch (addr) {
    case REG_RXDATA:
        if (fifo8_is_empty(&s->rx_fifo)) {
            DEBUG("Read from empty FIFO!\n");
            return 0xdeadbeef;
        }

        spi_avail(s, RX, -1);
        r = fifo8_pop(&s->rx_fifo);
        if (fifo8_is_empty(&s->rx_fifo)) {
            s->regs[REG_STATUS] &= ~REG_STATUS_RXRDY;
        }
        break;

    default:
        if (addr < ARRAY_SIZE(s->regs)) {
            r = s->regs[addr];
        }
        break;

    }
    DEBUG("addr=" TARGET_FMT_plx " = %x\n", addr * 4, r);
    apple_spi_update_irq(s);
    return r;
}

static void
spi_write(void *opaque, hwaddr addr,
            uint64_t val64, unsigned int size)
{
    AppleSPI *s = opaque;
    uint32_t value = val64;

    DEBUG("addr=" TARGET_FMT_plx " = %x\n", addr, value);
    addr >>= 2;
    switch (addr) {
    case REG_TXDATA:
        s->regs[REG_STATUS] &= ~REG_STATUS_TXEMPTY;
        if (fifo8_is_full(&s->tx_fifo)) {
            break;
        }
        spi_avail(s, TX, -1);
        fifo8_push(&s->tx_fifo, (uint8_t)value);
        if (fifo8_is_full(&s->tx_fifo)) {
        }
        spi_flush_txfifo(s);
        break;

    case REG_STATUS:
        /* Toggle the bits.  */
        s->regs[addr] ^= value;
        break;

    case REG_PIN:
        qemu_set_irq(s->cs_lines[0], true);
        qemu_set_irq(s->cs_lines[0], false);
        break;

    default:
        if (addr < ARRAY_SIZE(s->regs)) {
            s->regs[addr] = value;
        }
        break;
    }

done:
    apple_spi_update_irq(s);
}

static const MemoryRegionOps spi_ops = {
    .read = spi_read,
    .write = spi_write,
    .endianness = DEVICE_NATIVE_ENDIAN,
    .valid = {
        .min_access_size = 4,
        .max_access_size = 4
    }
};

static void apple_spi_realize(DeviceState *dev, Error **errp)
{
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);
    AppleSPI *s = APPLE_SPI(dev);
    int i;

    DEBUG("\n");

    s->spi = ssi_create_bus(dev, "spi");

    sysbus_init_irq(sbd, &s->irq);
    s->cs_lines = g_new0(qemu_irq, s->num_cs);
    for (i = 0; i < s->num_cs; ++i) {
        sysbus_init_irq(sbd, &s->cs_lines[i]);
    }

    memory_region_init_io(&s->mmio, OBJECT(s), &spi_ops, s,
                          "apple-spi", R_MAX * 4);
    sysbus_init_mmio(sbd, &s->mmio);

    s->irqline = -1;

    fifo8_create(&s->tx_fifo, FIFO_SIZE);
    fifo8_create(&s->rx_fifo, FIFO_SIZE);
}

static const VMStateDescription vmstate_apple_spi = {
    .name = "apple_spi",
    .version_id = 1,
    .minimum_version_id = 1,
    .fields = (VMStateField[]) {
        VMSTATE_FIFO8(tx_fifo, AppleSPI),
        VMSTATE_FIFO8(rx_fifo, AppleSPI),
        VMSTATE_UINT32_ARRAY(regs, AppleSPI, R_MAX),
        VMSTATE_END_OF_LIST()
    }
};

static Property apple_spi_properties[] = {
    DEFINE_PROP_UINT8("num-ss-bits", AppleSPI, num_cs, 1),
    DEFINE_PROP_END_OF_LIST(),
};

static void apple_spi_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);

    dc->realize = apple_spi_realize;
    dc->reset = apple_spi_reset;
    device_class_set_props(dc, apple_spi_properties);
    dc->vmsd = &vmstate_apple_spi;
}

static const TypeInfo apple_spi_info = {
    .name           = TYPE_APPLE_SPI,
    .parent         = TYPE_SYS_BUS_DEVICE,
    .instance_size  = sizeof(AppleSPI),
    .class_init     = apple_spi_class_init,
};

static void apple_spi_register_types(void)
{
    type_register_static(&apple_spi_info);
}

type_init(apple_spi_register_types)
