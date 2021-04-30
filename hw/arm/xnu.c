/*
 * ARM mach-virt emulation
 *
 * Copyright (c) 2013 Linaro Limited
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms and conditions of the GNU General Public License,
 * version 2 or later, as published by the Free Software Foundation.
 *
 * This program is distributed in the hope it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
 * FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * this program.  If not, see <http://www.gnu.org/licenses/>.
 *
 * Emulate a virtual board which works by passing Linux all the information
 * it needs about what devices are present via the device tree.
 * There are some restrictions about what we can do here:
 *  + we can only present devices whose Linux drivers will work based
 *    purely on the device tree with no platform data at all
 *  + we want to present a very stripped-down minimalist platform,
 *    both because this reduces the security attack surface from the guest
 *    and also because it reduces our exposure to being broken when
 *    the kernel updates its device tree bindings and requires further
 *    information in a device binding that we aren't providing.
 * This is essentially the same approach kvmtool uses.
 */

#include "qemu/osdep.h"
#include "qemu-common.h"
#include "qemu/units.h"
#include "qemu/option.h"
#include "monitor/qdev.h"
#include "qapi/error.h"
#include "hw/sysbus.h"
#include "hw/boards.h"
#include "hw/arm/boot.h"
#include "hw/arm/primecell.h"
#include "hw/block/flash.h"
#include "hw/vfio/vfio-calxeda-xgmac.h"
#include "hw/vfio/vfio-amd-xgbe.h"
#include "hw/display/ramfb.h"
#include "net/net.h"
#include "sysemu/device_tree.h"
#include "sysemu/numa.h"
#include "sysemu/runstate.h"
#include "sysemu/sysemu.h"
#include "sysemu/tpm.h"
#include "sysemu/kvm.h"
#include "sysemu/reset.h"
#include "hw/loader.h"
#include "exec/address-spaces.h"
#include "qemu/bitops.h"
#include "qemu/error-report.h"
#include "qemu/module.h"
#include "hw/pci-host/gpex.h"
#include "hw/virtio/virtio-pci.h"
#include "hw/arm/sysbus-fdt.h"
#include "hw/platform-bus.h"
#include "hw/qdev-properties.h"
#include "hw/arm/fdt.h"
#include "hw/intc/arm_gic.h"
#include "hw/intc/arm_gicv3_common.h"
#include "hw/irq.h"
#include "kvm_arm.h"
#include "hw/firmware/smbios.h"
#include "qapi/visitor.h"
#include "qapi/qapi-visit-common.h"
#include "standard-headers/linux/input.h"
#include "hw/arm/smmuv3.h"
#include "hw/acpi/acpi.h"
#include "target/arm/internals.h"
#include "hw/mem/pc-dimm.h"
#include "hw/mem/nvdimm.h"
#include "hw/acpi/generic_event_device.h"
#include "hw/virtio/virtio-iommu.h"
#include "hw/char/pl011.h"
#include "qemu/guest-random.h"
#include "hw/char/serial.h"
#include "hw/ssi/ssi.h"

#include "m1.trustcache.inc"

#define PHANDLE_AIC		0x42
#define PHANDLE_DART		0x43
#define PHANDLE_DART_SLOT0	0x44

#define XNUFB_VRAM_SIZE 0x01000000

#define NUM_GICV2M_SPIS       64
#define NUM_VIRTIO_TRANSPORTS 32
#define NUM_SMMU_IRQS          4

#define ARCH_GIC_MAINT_IRQ  9

#define ARCH_TIMER_VIRT_IRQ   11
#define ARCH_TIMER_S_EL1_IRQ  13
#define ARCH_TIMER_NS_EL1_IRQ 14
#define ARCH_TIMER_NS_EL2_IRQ 10

#define VIRTUAL_PMU_IRQ 7

#define PPI(irq) ((irq) + 16)

/* See Linux kernel arch/arm64/include/asm/pvclock-abi.h */
#define PVTIME_SIZE_PER_CPU 64

enum {
    VIRT_MEM,
    VIRT_ARM_IO,
    VIRT_MCC,
    VIRT_DART,
    VIRT_AIC,
    VIRT_AIC_TIMEBASE,
    VIRT_CPUPERIPHS,
    VIRT_FB,
    VIRT_UART,
    VIRT_RTC,
    VIRT_FW_CFG,
    VIRT_SEP,
    VIRT_SEP_1,
    VIRT_SEP_2,
    VIRT_SEP_3,
    VIRT_SEP_4,
    VIRT_SPI,
    VIRT_AES,
    VIRT_PCIE,
    VIRT_PCIE_1,
    VIRT_PCIE_2,
    VIRT_PCIE_3,
    VIRT_PCIE_MMIO,
    VIRT_PCIE_MMIO64,
    VIRT_PCIE_PIO,
    VIRT_PCIE_ECAM,
    VIRT_LOWMEMMAP_LAST,
};

struct XnuMachineClass {
    MachineClass parent;
    bool disallow_affinity_adjustment;
    bool no_its;
    bool claim_edge_triggered_timers;
    bool smbios_old_sys_ver;
    bool no_highmem_ecam;
    bool acpi_expose_flash;
};

struct XnuMachineState {
    MachineState parent;
    Notifier machine_done;
    DeviceState *platform_bus_dev;
    FWCfgState *fw_cfg;
    bool virt;
    struct arm_boot_info bootinfo;
    const MemMapEntry *memmap;
    char *pciehb_nodename;
    const int *irqmap;
    int smp_cpus;
    void *fdt;
    int fdt_size;
    hwaddr highest_gpa;
    DeviceState *aic;
    DeviceState *apcie;
    MemoryRegion mem_vram;
    QemuConsole *con;

    uint64_t unknown1;
    uint64_t unknown2;
    uint64_t unknown3;
    uint64_t unknown4;
    uint64_t unknown5;
    uint64_t unknown6;
    uint64_t apsts_el1;
    uint64_t apctl_el1;
    uint64_t kernelkeylo_el1;
    uint64_t kernelkeyhi_el1;
    uint64_t hid0;
    uint64_t ehid0;
    uint64_t hid1;
    uint64_t ehid1;
    uint64_t hid2;
    uint64_t ehid2;
    uint64_t hid3;
    uint64_t ehid3;
    uint64_t hid4;
    uint64_t ehid4;
    uint64_t hid5;
    uint64_t ehid5;
    uint64_t hid6;
    uint64_t hid7;
    uint64_t hid8;
    uint64_t hid9;
    uint64_t hid10;
    uint64_t ehid10;
    uint64_t hid11;
    uint64_t ehid11;
    uint64_t hid13;
    uint64_t hid14;
    uint64_t hid16;
    uint64_t cyc_ovrd;
    uint64_t maybe_cpuidx;
    uint64_t pmc0;
    uint64_t pmc1;
    uint64_t pmc2;
    uint64_t pmc3;
    uint64_t pmc4;
    uint64_t pmc5;
    uint64_t pmc6;
    uint64_t pmc7;
    uint64_t pmcr0;
    uint64_t pmcr1;
    uint64_t pmcr2;
    uint64_t pmcr3;
    uint64_t pmcr4;
    uint64_t cyc_cfg;
    uint64_t unknown7; // something about JIT / VMSA
    uint64_t vmsa_lockdown_el1;
    uint64_t unknown_ppl1;
    uint64_t unknown_ppl2;
    uint64_t unknown_ppl3;
    uint64_t tlbi_rvae1is; // really is a sys, not a sysreg
    uint64_t unknown_pan1;
    uint64_t ipi_rr_local;
    uint64_t ipi_rr_global;
    uint64_t ipi_sr;
    uint64_t ipi_cr;
    uint64_t aprr0_el1;
    uint64_t aprr1_el1;
    uint64_t ktrr_lock_el1;
    uint64_t ktrr_lower_el1;
    uint64_t ktrr_upper_el1;
    uint64_t ktrr_unknown;
    uint64_t aprr_mask_en_el1;
    uint64_t aprr_mask_el0;

    uint64_t upmcr0;
    uint64_t upmc8;
    uint64_t upmesr0;
    uint64_t upmc9;
    uint64_t upmc10;
    uint64_t upmecm0;
    uint64_t upmc11;
    uint64_t upmecm1;
    uint64_t upmc12;
    uint64_t upmpcm;
    uint64_t upmc13;
    uint64_t upmsr;
    uint64_t upmc14;
    uint64_t upmc0;
    uint64_t upmc15;
    uint64_t upmc1;
    uint64_t upmecm2;
    uint64_t upmc2;
    uint64_t upmecm3;
    uint64_t upmc3;
    uint64_t upmc4;
    uint64_t upmesr1;
    uint64_t upmc5;
    uint64_t upmc6;
    uint64_t upmc7;
};

#define TYPE_XNU_MACHINE   MACHINE_TYPE_NAME("xnu")
OBJECT_DECLARE_TYPE(XnuMachineState, XnuMachineClass, XNU_MACHINE)

#define DEFINE_XNU_MACHINE_LATEST(major, minor, latest) \
    static void virt_##major##_##minor##_class_init(ObjectClass *oc, \
                                                    void *data) \
    { \
        MachineClass *mc = MACHINE_CLASS(oc); \
        xnu_machine_##major##_##minor##_options(mc); \
        mc->desc = "QEMU " # major "." # minor " ARM Virtual Machine"; \
        if (latest) { \
            mc->alias = "xnu"; \
        } \
    } \
    static const TypeInfo machvirt_##major##_##minor##_info = { \
        .name = MACHINE_TYPE_NAME("xnu-" # major "." # minor), \
        .parent = MACHINE_TYPE_NAME("xnu"), \
        .class_init = virt_##major##_##minor##_class_init, \
    }; \
    static void machxnu_machine_##major##_##minor##_init(void) \
    { \
        type_register_static(&machvirt_##major##_##minor##_info); \
    } \
    type_init(machxnu_machine_##major##_##minor##_init);

#define DEFINE_XNU_MACHINE_AS_LATEST(major, minor) \
    DEFINE_XNU_MACHINE_LATEST(major, minor, true)
#define DEFINE_XNU_MACHINE(major, minor) \
    DEFINE_XNU_MACHINE_LATEST(major, minor, false)


/* Number of external interrupt lines to configure the GIC with */
#define NUM_IRQS 256

#define PLATFORM_BUS_NUM_IRQS 64

/* Legacy RAM limit in GB (< version 4.0) */
#define LEGACY_RAMLIMIT_GB 255
#define LEGACY_RAMLIMIT_BYTES (LEGACY_RAMLIMIT_GB * GiB)

/* Addresses and sizes of our components.
 * 0..128MB is space for a flash device so we can run bootrom code such as UEFI.
 * 128MB..256MB is used for miscellaneous device I/O.
 * 256MB..1GB is reserved for possible future PCI support (ie where the
 * PCI memory window will go if we add a PCI host controller).
 * 1GB and up is RAM (which may happily spill over into the
 * high memory region beyond 4GB).
 * This represents a compromise between how much RAM can be given to
 * a 32 bit VM and leaving space for expansion and in particular for PCI.
 * Note that devices should generally be placed at multiples of 0x10000,
 * to accommodate guests using 64K pages.
 */
static const MemMapEntry base_memmap[] = {
    [VIRT_ARM_IO] =             { 0x01000000, 0x3e000000 },
    [VIRT_AIC] =                { 0x02000000, 0x0000d000 },
    [VIRT_AIC_TIMEBASE] =       { 0x02010000, 0x00001000 },
    [VIRT_MCC] =                { 0x02100000, 0x00400000 },
    [VIRT_SEP] =                { 0x03000000, 0x01400000 },
    [VIRT_CPUPERIPHS] =         { 0x08100000, 0x00020000 },
    [VIRT_UART] =               { 0x09000000, 0x00001000 },
    [VIRT_RTC] =                { 0x09010000, 0x00001000 },
    [VIRT_FW_CFG] =             { 0x09020000, 0x00000018 },
    [VIRT_DART] =               { 0x09030000, 0x00004000 },
    [VIRT_SPI] =                { 0x09040000, 0x00004000 },
    [VIRT_AES] =                { 0x09050000, 0x00008000 },
    [VIRT_PCIE] =               { 0x09100000, 0x00400000 },
    [VIRT_PCIE_ECAM] =          { 0x0a000000, 0x01000000 },
    [VIRT_PCIE_MMIO] =          { 0x10000000, 0x10000000 },
    [VIRT_PCIE_MMIO64] =        { 0x21000000, 0x1e000000 },
    [VIRT_FB] =                 { 0x3f000000, 0x01000000 },
//    [VIRT_PCIE_PIO] =           { 0x3eff0000, 0x00010000 },
    /* Actual RAM size depends on initial RAM and device memory settings */
    [VIRT_MEM] =                { GiB, LEGACY_RAMLIMIT_BYTES },
};

static const int a15irqmap[] = {
    [VIRT_UART]   = 0x01,
    [VIRT_RTC]    = 0x02,
    [VIRT_PCIE_1] = 0x03,
    [VIRT_PCIE_2] = 0x04,
    [VIRT_PCIE_3] = 0x05,
    [VIRT_DART]   = 0x06,
    [VIRT_SEP_1]  = 0x07,
    [VIRT_SEP_2]  = 0x08,
    [VIRT_SEP_3]  = 0x09,
    [VIRT_SEP_4]  = 0x0a,
    [VIRT_SPI]    = 0x0b,
    [VIRT_AES]    = 0x0c,
};

static const char *valid_cpus[] = {
    ARM_CPU_TYPE_NAME("host"),
    ARM_CPU_TYPE_NAME("max"),
};

static bool cpu_type_valid(const char *cpu)
{
    int i;

    for (i = 0; i < ARRAY_SIZE(valid_cpus); i++) {
        if (strcmp(cpu, valid_cpus[i]) == 0) {
            return true;
        }
    }
    return false;
}

#define XNU_CPREG_FUNCS(name) \
static uint64_t xnu_cpreg_read_##name(CPUARMState *env, \
                                      const ARMCPRegInfo *ri) \
{ \
    XnuMachineState *xms = (XnuMachineState *)ri->opaque; \
    return xms->name; \
} \
static void xnu_cpreg_write_##name(CPUARMState *env, const ARMCPRegInfo *ri, \
                                   uint64_t value) \
{ \
    XnuMachineState *xms = (XnuMachineState *)ri->opaque; \
    xms->name = value; \
}

#define XNU_CPREG_DEF(p_name, p_op0, p_op1, p_crn, p_crm, p_op2, p_access) \
    { .cp = CP_REG_ARM64_SYSREG_CP, \
      .name = #p_name, .opc0 = p_op0, .crn = p_crn, .crm = p_crm, \
      .opc1 = p_op1, .opc2 = p_op2, .access = p_access, .type = ARM_CP_IO, \
      .state = ARM_CP_STATE_AA64, .readfn = xnu_cpreg_read_##p_name, \
      .writefn = xnu_cpreg_write_##p_name }

XNU_CPREG_FUNCS(unknown1)
XNU_CPREG_FUNCS(unknown2)
XNU_CPREG_FUNCS(unknown3)
XNU_CPREG_FUNCS(unknown4)
XNU_CPREG_FUNCS(unknown5)
XNU_CPREG_FUNCS(unknown6)
XNU_CPREG_FUNCS(apsts_el1)
XNU_CPREG_FUNCS(apctl_el1)
XNU_CPREG_FUNCS(kernelkeylo_el1)
XNU_CPREG_FUNCS(kernelkeyhi_el1)
XNU_CPREG_FUNCS(hid0)
XNU_CPREG_FUNCS(ehid0)
XNU_CPREG_FUNCS(hid1)
XNU_CPREG_FUNCS(ehid1)
XNU_CPREG_FUNCS(hid2)
XNU_CPREG_FUNCS(ehid2)
XNU_CPREG_FUNCS(hid3)
XNU_CPREG_FUNCS(ehid3)
XNU_CPREG_FUNCS(hid4)
XNU_CPREG_FUNCS(ehid4)
XNU_CPREG_FUNCS(hid5)
XNU_CPREG_FUNCS(ehid5)
XNU_CPREG_FUNCS(hid6)
XNU_CPREG_FUNCS(hid7)
XNU_CPREG_FUNCS(hid8)
XNU_CPREG_FUNCS(hid9)
XNU_CPREG_FUNCS(hid10)
XNU_CPREG_FUNCS(ehid10)
XNU_CPREG_FUNCS(hid11)
XNU_CPREG_FUNCS(ehid11)
XNU_CPREG_FUNCS(hid13)
XNU_CPREG_FUNCS(hid14)
XNU_CPREG_FUNCS(hid16)
XNU_CPREG_FUNCS(cyc_ovrd)
XNU_CPREG_FUNCS(maybe_cpuidx)
XNU_CPREG_FUNCS(pmc0)
XNU_CPREG_FUNCS(pmc1)
XNU_CPREG_FUNCS(pmc2)
XNU_CPREG_FUNCS(pmc3)
XNU_CPREG_FUNCS(pmc4)
XNU_CPREG_FUNCS(pmc5)
XNU_CPREG_FUNCS(pmc6)
XNU_CPREG_FUNCS(pmc7)
XNU_CPREG_FUNCS(pmcr0)
XNU_CPREG_FUNCS(pmcr1)
XNU_CPREG_FUNCS(pmcr2)
XNU_CPREG_FUNCS(pmcr3)
XNU_CPREG_FUNCS(pmcr4)
XNU_CPREG_FUNCS(cyc_cfg)
XNU_CPREG_FUNCS(unknown7)
XNU_CPREG_FUNCS(vmsa_lockdown_el1)
XNU_CPREG_FUNCS(unknown_ppl1)
XNU_CPREG_FUNCS(unknown_ppl2)
XNU_CPREG_FUNCS(tlbi_rvae1is)
XNU_CPREG_FUNCS(unknown_pan1)
XNU_CPREG_FUNCS(unknown_ppl3)
XNU_CPREG_FUNCS(ipi_sr)
XNU_CPREG_FUNCS(ipi_cr)
XNU_CPREG_FUNCS(ipi_rr_local)
XNU_CPREG_FUNCS(ipi_rr_global)
XNU_CPREG_FUNCS(aprr0_el1)
XNU_CPREG_FUNCS(aprr1_el1)
XNU_CPREG_FUNCS(ktrr_lock_el1)
XNU_CPREG_FUNCS(ktrr_lower_el1)
XNU_CPREG_FUNCS(ktrr_upper_el1)
XNU_CPREG_FUNCS(ktrr_unknown)
XNU_CPREG_FUNCS(aprr_mask_en_el1)
XNU_CPREG_FUNCS(aprr_mask_el0)
XNU_CPREG_FUNCS(upmcr0)
XNU_CPREG_FUNCS(upmc8)
XNU_CPREG_FUNCS(upmesr0)
XNU_CPREG_FUNCS(upmc9)
XNU_CPREG_FUNCS(upmc10)
XNU_CPREG_FUNCS(upmecm0)
XNU_CPREG_FUNCS(upmc11)
XNU_CPREG_FUNCS(upmecm1)
XNU_CPREG_FUNCS(upmc12)
XNU_CPREG_FUNCS(upmpcm)
XNU_CPREG_FUNCS(upmc13)
XNU_CPREG_FUNCS(upmsr)
XNU_CPREG_FUNCS(upmc14)
XNU_CPREG_FUNCS(upmc0)
XNU_CPREG_FUNCS(upmc15)
XNU_CPREG_FUNCS(upmc1)
XNU_CPREG_FUNCS(upmecm2)
XNU_CPREG_FUNCS(upmc2)
XNU_CPREG_FUNCS(upmecm3)
XNU_CPREG_FUNCS(upmc3)
XNU_CPREG_FUNCS(upmc4)
XNU_CPREG_FUNCS(upmesr1)
XNU_CPREG_FUNCS(upmc5)
XNU_CPREG_FUNCS(upmc6)
XNU_CPREG_FUNCS(upmc7)

static const ARMCPRegInfo reginfo[] = {
    XNU_CPREG_DEF(unknown1, 3, 6, 15, 1, 0, PL1_RW),
    XNU_CPREG_DEF(unknown2, 3, 6, 15, 1, 6, PL1_RW),
    XNU_CPREG_DEF(unknown3, 3, 0, 15, 1, 2, PL1_RW),
    XNU_CPREG_DEF(unknown4, 3, 0, 15, 9, 1, PL1_RW),
    XNU_CPREG_DEF(unknown5, 3, 4, 15, 5, 0, PL1_RW),
    XNU_CPREG_DEF(unknown6, 3, 4, 15, 1, 4, PL1_RW),
    XNU_CPREG_DEF(apsts_el1, 3, 6, 15, 12, 4, PL1_RW),
    XNU_CPREG_DEF(apctl_el1, 3, 4, 15, 0, 4, PL1_RW),
    XNU_CPREG_DEF(kernelkeylo_el1, 3, 4, 15, 1, 0, PL1_RW),
    XNU_CPREG_DEF(kernelkeyhi_el1, 3, 4, 15, 1, 1, PL1_RW),
    XNU_CPREG_DEF(hid0, 3, 0, 15, 0, 0, PL1_RW),
    XNU_CPREG_DEF(ehid0, 3, 0, 15, 0, 1, PL1_RW),
    XNU_CPREG_DEF(hid1, 3, 0, 15, 1, 0, PL1_RW),
    XNU_CPREG_DEF(ehid1, 3, 0, 15, 1, 1, PL1_RW),
    XNU_CPREG_DEF(hid2, 3, 0, 15, 2, 0, PL1_RW),
    XNU_CPREG_DEF(ehid2, 3, 0, 15, 2, 1, PL1_RW),
    XNU_CPREG_DEF(hid3, 3, 0, 15, 3, 0, PL1_RW),
    XNU_CPREG_DEF(ehid3, 3, 0, 15, 3, 1, PL1_RW),
    XNU_CPREG_DEF(hid4, 3, 0, 15, 4, 0, PL1_RW),
    XNU_CPREG_DEF(ehid4, 3, 0, 15, 4, 1, PL1_RW),
    XNU_CPREG_DEF(hid5, 3, 0, 15, 5, 0, PL1_RW),
    XNU_CPREG_DEF(ehid5, 3, 0, 15, 5, 1, PL1_RW),
    XNU_CPREG_DEF(hid6, 3, 0, 15, 6, 0, PL1_RW),
    XNU_CPREG_DEF(hid7, 3, 0, 15, 7, 0, PL1_RW),
    XNU_CPREG_DEF(hid8, 3, 0, 15, 8, 0, PL1_RW),
    XNU_CPREG_DEF(hid9, 3, 0, 15, 9, 0, PL1_RW),
    XNU_CPREG_DEF(hid10, 3, 0, 15, 10, 0, PL1_RW),
    XNU_CPREG_DEF(ehid10, 3, 0, 15, 10, 1, PL1_RW),
    XNU_CPREG_DEF(hid11, 3, 0, 15, 11, 0, PL1_RW),
    XNU_CPREG_DEF(ehid11, 3, 0, 15, 11, 1, PL1_RW),
    XNU_CPREG_DEF(hid13, 3, 0, 15, 14, 0, PL1_RW),
    XNU_CPREG_DEF(hid14, 3, 0, 15, 15, 0, PL1_RW),
    XNU_CPREG_DEF(hid16, 3, 0, 15, 15, 2, PL1_RW),
    XNU_CPREG_DEF(cyc_ovrd, 3, 5, 15, 5, 0, PL1_RW),
    XNU_CPREG_DEF(maybe_cpuidx, 3, 4, 15, 10, 6, PL1_RW),
    XNU_CPREG_DEF(pmc0, 3, 2, 15, 0, 0, PL1_RW), // cycle counter
    XNU_CPREG_DEF(pmc1, 3, 2, 15, 1, 0, PL1_RW), // insn counter
    XNU_CPREG_DEF(pmc2, 3, 2, 15, 2, 0, PL1_RW),
    XNU_CPREG_DEF(pmc3, 3, 2, 15, 3, 0, PL1_RW),
    XNU_CPREG_DEF(pmc4, 3, 2, 15, 4, 0, PL1_RW),
    XNU_CPREG_DEF(pmc5, 3, 2, 15, 5, 0, PL1_RW),
    XNU_CPREG_DEF(pmc6, 3, 2, 15, 6, 0, PL1_RW),
    XNU_CPREG_DEF(pmc7, 3, 2, 15, 7, 0, PL1_RW),
    XNU_CPREG_DEF(pmcr0, 3, 1, 15, 0, 0, PL1_RW),
    XNU_CPREG_DEF(pmcr1, 3, 1, 15, 1, 0, PL1_RW),
    XNU_CPREG_DEF(pmcr2, 3, 1, 15, 2, 0, PL1_RW),
    XNU_CPREG_DEF(pmcr3, 3, 1, 15, 3, 0, PL1_RW),
    XNU_CPREG_DEF(pmcr4, 3, 1, 15, 4, 0, PL1_RW),
    XNU_CPREG_DEF(cyc_cfg, 3, 5, 15, 4, 0, PL1_RW),
    XNU_CPREG_DEF(unknown7, 3, 6, 15, 1, 5, PL1_RW),
    // bit 0x1 locks VBAR, bit 0x4 locks TCR, bit 0x10 locks TTBR1 and bit 0x8000000000000000 locks the M bit of SCTLR
    XNU_CPREG_DEF(vmsa_lockdown_el1, 3, 4, 15, 1, 2, PL1_RW),
    XNU_CPREG_DEF(unknown_ppl1, 3, 6, 15, 8, 0, PL1_RW),
    XNU_CPREG_DEF(unknown_ppl2, 3, 6, 15, 10, 1, PL1_RW),
    XNU_CPREG_DEF(tlbi_rvae1is, 1, 0, 8, 2, 1, PL1_RW),
    XNU_CPREG_DEF(unknown_pan1, 3, 4, 15, 1, 3, PL1_RW),
    XNU_CPREG_DEF(unknown_ppl3, 3, 6, 15, 3, 0, PL1_RW),
    XNU_CPREG_DEF(ipi_sr, 3, 5, 15, 1, 1, PL1_RW),
    XNU_CPREG_DEF(ipi_cr, 3, 5, 15, 3, 1, PL1_RW),
    XNU_CPREG_DEF(ipi_rr_local, 3, 5, 15, 0, 0, PL1_RW),
    XNU_CPREG_DEF(ipi_rr_global, 3, 5, 15, 0, 1, PL1_RW),
    XNU_CPREG_DEF(aprr0_el1, 3, 4, 15, 2, 0, PL1_RW), // 8020
    XNU_CPREG_DEF(aprr1_el1, 3, 4, 15, 2, 1, PL1_RW), // 8020
    XNU_CPREG_DEF(ktrr_lock_el1, 3, 4, 15, 2, 2, PL1_RW), // 8020
    XNU_CPREG_DEF(ktrr_lower_el1, 3, 4, 15, 2, 3, PL1_RW), // 8020
    XNU_CPREG_DEF(ktrr_upper_el1, 3, 4, 15, 2, 4, PL1_RW), // 8020
    XNU_CPREG_DEF(ktrr_unknown, 3, 4, 15, 2, 5, PL1_RW), // 8020
    XNU_CPREG_DEF(aprr_mask_en_el1, 3, 4, 15, 2, 6, PL1_RW), // 8020
    XNU_CPREG_DEF(aprr_mask_el0, 3, 4, 15, 2, 7, PL1_RW), // 8020

    XNU_CPREG_DEF(upmcr0, 3, 7, 15, 0, 4, PL1_RW),
    XNU_CPREG_DEF(upmc8, 3, 7, 15, 0, 5, PL1_RW),
    XNU_CPREG_DEF(upmesr0, 3, 7, 15, 1, 4, PL1_RW),
    XNU_CPREG_DEF(upmc9, 3, 7, 15, 1, 5, PL1_RW),
    XNU_CPREG_DEF(upmc10, 3, 7, 15, 2, 5, PL1_RW),
    XNU_CPREG_DEF(upmecm0, 3, 7, 15, 3, 4, PL1_RW),
    XNU_CPREG_DEF(upmc11, 3, 7, 15, 3, 5, PL1_RW),
    XNU_CPREG_DEF(upmecm1, 3, 7, 15, 4, 4, PL1_RW),
    XNU_CPREG_DEF(upmc12, 3, 7, 15, 4, 5, PL1_RW),
    XNU_CPREG_DEF(upmpcm, 3, 7, 15, 5, 4, PL1_RW),
    XNU_CPREG_DEF(upmc13, 3, 7, 15, 5, 5, PL1_RW),
    XNU_CPREG_DEF(upmsr, 3, 7, 15, 6, 4, PL1_RW),
    XNU_CPREG_DEF(upmc14, 3, 7, 15, 6, 5, PL1_RW),
    XNU_CPREG_DEF(upmc0, 3, 7, 15, 7, 4, PL1_RW),
    XNU_CPREG_DEF(upmc15, 3, 7, 15, 7, 5, PL1_RW),
    XNU_CPREG_DEF(upmc1, 3, 7, 15, 8, 4, PL1_RW),
    XNU_CPREG_DEF(upmecm2, 3, 7, 15, 8, 5, PL1_RW),
    XNU_CPREG_DEF(upmc2, 3, 7, 15, 9, 4, PL1_RW),
    XNU_CPREG_DEF(upmecm3, 3, 7, 15, 9, 5, PL1_RW),
    XNU_CPREG_DEF(upmc3, 3, 7, 15, 10, 4, PL1_RW),
    XNU_CPREG_DEF(upmc4, 3, 7, 15, 11, 4, PL1_RW),
    XNU_CPREG_DEF(upmesr1, 3, 7, 15, 11, 5, PL1_RW),
    XNU_CPREG_DEF(upmc5, 3, 7, 15, 12, 4, PL1_RW),
    XNU_CPREG_DEF(upmc6, 3, 7, 15, 13, 4, PL1_RW),
    XNU_CPREG_DEF(upmc7, 3, 7, 15, 14, 4, PL1_RW),

    REGINFO_SENTINEL,
};

static void create_kaslr_seed(XnuMachineState *vms, const char *node)
{
    char random_seed[64] = { 1, };
    uint64_t seed;

    if (qemu_guest_getrandom(&seed, sizeof(seed), NULL)) {
        return;
    }
    qemu_fdt_setprop_u64(vms->fdt, node, "kaslr-seed", seed);
    qemu_fdt_setprop(vms->fdt, node, "random-seed", random_seed, sizeof(random_seed));
}

static void create_xnu_reg_values(XnuMachineState *vms, const char *node,
                                  const char *prop, uint32_t offset,
                                  uint32_t mask, uint32_t value)
{
    void *fdt = vms->fdt;
    char buf[1024];

    qemu_fdt_setprop_cell(fdt, node, prop, 0);

    sprintf(buf, "%s-reg-offset", prop);
    qemu_fdt_setprop_cell(fdt, node, buf, offset);
    
    sprintf(buf, "%s-reg-mask", prop);
    qemu_fdt_setprop_cell(fdt, node, buf, mask);

    sprintf(buf, "%s-reg-value", prop);
    qemu_fdt_setprop_cell(fdt, node, buf, value);
}

static void create_xnu_amcc_ctrr_a(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/chosen/lock-regs/amcc/amcc-ctrr-a";

    qemu_fdt_add_subnode(fdt, node);
    qemu_fdt_setprop_cell(fdt, node, "page-size-shift", 12);
    create_xnu_reg_values(vms, node, "lower-limit", 0, 0, 0);
    create_xnu_reg_values(vms, node, "upper-limit", 0, 0, 0);
    create_xnu_reg_values(vms, node, "lock", 0, 0, 0);
    create_xnu_reg_values(vms, node, "enable", 0, 0, 0);
    create_xnu_reg_values(vms, node, "write-disable", 0, 0, 0);
}

static void create_xnu_amcc(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/chosen/lock-regs/amcc";

    qemu_fdt_add_subnode(fdt, node);
    qemu_fdt_setprop_cell(fdt, node, "aperture-count", 0);
    qemu_fdt_setprop_cell(fdt, node, "aperture-size", 0);
    qemu_fdt_setprop_cell(fdt, node, "plane-count", 0);

    create_xnu_reg_values(vms, node, "cache-status", 0, 0, 0);
    qemu_fdt_setprop(fdt, node, "aperture-phys-addr", NULL, 0);
    create_xnu_amcc_ctrr_a(vms);
}

static void create_xnu_lock_regs(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/chosen/lock-regs";

    qemu_fdt_add_subnode(fdt, node);
    create_xnu_amcc(vms);
}

static void create_xnu_memory_map(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/chosen/memory-map";

    /* XXX This needs to be synchronized with the phys and virt load
     *     addrs of the boot_args struct */
    qemu_fdt_add_subnode(fdt, node);
    qemu_fdt_setprop_sized_cells(vms->fdt, node, "DeviceTree",
                                 2, vms->memmap[VIRT_MEM].base + 0x6000000,
                                 2, 0x80000);
    qemu_fdt_setprop_sized_cells(vms->fdt, node, "TrustCache",
                                 2, vms->memmap[VIRT_MEM].base + 0x6080000,
                                 2, 0x60000);
    qemu_fdt_setprop_sized_cells(vms->fdt, node, "SEPFW",
                                 2, vms->memmap[VIRT_MEM].base + 0x6000000 + 0x80000,
                                 2, 0x1000);
}

static void create_xnu_sb_hashes(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/chosen/secure-boot-hashes";

    qemu_fdt_add_subnode(fdt, node);
    qemu_fdt_setprop_cells(fdt, node, "system-volume-auth-blob",
        0x01, 0x02, 0x03, 0x04,
        0x11, 0x12, 0x13, 0x14,
        0x21, 0x22, 0x23, 0x24,
        0x31, 0x32, 0x33, 0x34,
        0x41, 0x42, 0x43, 0x44,
        0x51, 0x52, 0x53, 0x54,
        0x61, 0x62, 0x63, 0x64,
        0x71, 0x72, 0x73, 0x74,
        0x81, 0x82, 0x83, 0x84,
        0x91, 0x92, 0x93, 0x94,
        0xa1, 0xa2, 0xa3, 0xa4,
        0xb1, 0xb2, 0xb3, 0xb4,
        0xc1, 0xc2, 0xc3, 0xc4);
}


#define CSR_ALLOW_UNTRUSTED_KEXTS               (1 << 0)
#define CSR_ALLOW_UNRESTRICTED_FS               (1 << 1)
#define CSR_ALLOW_TASK_FOR_PID                  (1 << 2)
#define CSR_ALLOW_KERNEL_DEBUGGER               (1 << 3)
#define CSR_ALLOW_APPLE_INTERNAL                (1 << 4)
#define CSR_ALLOW_DESTRUCTIVE_DTRACE    (1 << 5) /* name deprecated */
#define CSR_ALLOW_UNRESTRICTED_DTRACE   (1 << 5)
#define CSR_ALLOW_UNRESTRICTED_NVRAM    (1 << 6)
#define CSR_ALLOW_DEVICE_CONFIGURATION  (1 << 7)
#define CSR_ALLOW_ANY_RECOVERY_OS       (1 << 8)
#define CSR_ALLOW_UNAPPROVED_KEXTS      (1 << 9)
#define CSR_ALLOW_EXECUTABLE_POLICY_OVERRIDE    (1 << 10)
#define CSR_ALLOW_ROOTFS_MODIFICATIONS  (1 << 11)

static void create_xnu_asmb(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/chosen/asmb";

    qemu_fdt_add_subnode(fdt, node);
    qemu_fdt_setprop_u64(fdt, node, "lp-sip0", CSR_ALLOW_UNTRUSTED_KEXTS |
                                               CSR_ALLOW_UNRESTRICTED_FS |
                                               CSR_ALLOW_TASK_FOR_PID |
                                               CSR_ALLOW_APPLE_INTERNAL |
                                               CSR_ALLOW_KERNEL_DEBUGGER |
                                               CSR_ALLOW_UNRESTRICTED_DTRACE |
                                               CSR_ALLOW_UNRESTRICTED_NVRAM |
                                               CSR_ALLOW_UNAPPROVED_KEXTS |
                                               CSR_ALLOW_ROOTFS_MODIFICATIONS);
    qemu_fdt_setprop_cell(fdt, node, "lp-sip1", 1);
    qemu_fdt_setprop_cell(fdt, node, "lp-sip2", 1);
}

static uint8_t nvram_crc(uint8_t *data, uint32_t size)
{
    unsigned int i, sum;

    /* Checksum */
    sum = *data;
    for (i = 2; i < size; i++) {
        sum += data[i];
        sum = (sum + ((sum & 0xff00) >> 8)) & 0xff;
    }

    return sum;
}

static void create_xnu_chosen(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/chosen";
    char boot_manifest_hash[32] = { 1, };
    struct {
        uint8_t signature;
        uint8_t checksum;
        uint16_t len;
        char name[12];
        char data[512];
    } __attribute__((packed)) nvram[] = {
        {
            .signature = 0x5a,
            .name = "common",
            .len = cpu_to_le16(sizeof(nvram[0]) / 16),
            .data = "nonce-seeds=123",
        }, {
            .signature = 0x70,
            .name = "system",
            .len = cpu_to_le16(sizeof(nvram[0]) / 16),
            .data = "system=hello",
        }, {
            .signature = 0x7f,
            .name = "wwwwwwwwwwww",
            .len = cpu_to_le16(sizeof(nvram[0]) / 16),
            .data = "free"
        },
    };

    nvram[0].checksum = nvram_crc((uint8_t *)&nvram[0], sizeof(nvram[0]));
    nvram[1].checksum = nvram_crc((uint8_t *)&nvram[1], sizeof(nvram[1]));
    nvram[2].checksum = nvram_crc((uint8_t *)&nvram[2], sizeof(nvram[2]));

    qemu_fdt_setprop_u64(fdt, node, "dram-base", vms->memmap[VIRT_MEM].base);
    qemu_fdt_setprop_u64(fdt, node, "dram-size", vms->memmap[VIRT_MEM].size);
    qemu_fdt_setprop(fdt, node, "boot-manifest-hash", boot_manifest_hash, sizeof(boot_manifest_hash));
    qemu_fdt_setprop_cell(fdt, node, "mix-n-match-prevention-status", 0);
    qemu_fdt_setprop_cell(fdt, node, "nvram-total-size", sizeof(nvram));
    qemu_fdt_setprop(fdt, node, "nvram-proxy-data", nvram, sizeof(nvram));
    qemu_fdt_setprop_u64(fdt, node, "unique-chip-id", 1);
    qemu_fdt_setprop_cell(fdt, node, "chip-id", 2);
    qemu_fdt_setprop_cell(fdt, node, "internal-use-only-unit", 1);
    qemu_fdt_setprop_string(fdt, node, "apfs-preboot-uuid", "9B7CDBAB-ECF3-4CA5-9EC1-ABF26E1EB73B");
    qemu_fdt_setprop_string(fdt, node, "boot-uuid", "9B7CDBAB-ECF3-4CA5-9EC1-ABF26E1EB73B"); /* VolGroupUUID */
    // qemu_fdt_setprop_string(fdt, node, "boot-uuid", "2B59C625-4847-4BCC-8E4D-FFC02A39693E"); /* UUID */

/*
  |   `object 0xfffffe166d63b360, vt 0xfffffe0009f586a8 <vtable for OSSymbol>, retain count 11, container retain 11` UUID = `object 0xfffffe166d63bcc0, vt 0xfffffe0009f586a8 <vtable for OSSymbol>, retain count 1, container retain 1` 2B59C625-4847-4BCC-8E4D-FFC02A39693E
  |   `object 0xfffffe166d63b918, vt 0xfffffe0009f586a8 <vtable for OSSymbol>, retain count 6, container retain 6` CaseSensitive = `object 0xfffffe2336d55fe0, vt 0xfffffe0009f558d8 <vtable for OSBoolean>, retain count 1, container retain 0` No
  |   `object 0xfffffe166d6388a0, vt 0xfffffe0009f586a8 <vtable for OSSymbol>, retain count 6, container retain 6` VolGroupUUID = `object 0xfffffe166d6388b8, vt 0xfffffe0009f586a8 <vtable for OSSymbol>, retain count 3, container retain 3` 9B7CDBAB-ECF3-4CA5-9EC1-ABF26E1EB73B
*/

    qemu_fdt_setprop_cell(fdt, node, "ephemeral-storage", 0);
    qemu_fdt_setprop_string(fdt, node, "system-firmware-version", "GrafBoot-0.1");
    qemu_fdt_setprop_cell(fdt, node, "disable-transport-rm", 1);
    qemu_fdt_setprop_cell(vms->fdt, node, "sepfw-load-at-boot", 0);

#if 0 /* apfs does not accept explicit snapshot naming without ARV */
    qemu_fdt_setprop_string(fdt, node, "root-snapshot-name", "agraf.test");
#endif
    create_xnu_lock_regs(vms);
    create_xnu_memory_map(vms);
    create_xnu_sb_hashes(vms);
    create_xnu_asmb(vms);
}

static void create_xnu_options(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/options";

    /* Will be filled with nvram contents */
    qemu_fdt_add_subnode(fdt, node);
}

typedef struct pmap_io_range {
    uint64_t addr;
    uint64_t len;
    #define PMAP_ATTR_WIMG_MASK               0x003F
    #define PMAP_ATTR_WIMG(x)                 ((x) & PP_ATTR_WIMG_MASK)

    #define PMAP_ATTR_REFERENCED              0x0040
    #define PMAP_ATTR_MODIFIED                0x0080

    #define PMAP_ATTR_INTERNAL                0x0100
    #define PMAP_ATTR_REUSABLE                0x0200
    #define PMAP_ATTR_ALTACCT                 0x0400
    #define PMAP_ATTR_NOENCRYPT               0x0800

    #define PMAP_ATTR_REFFAULT                0x1000
    #define PMAP_ATTR_MODFAULT                0x2000
    #define PMAP_ATTR_MONITOR                 0x4000
    #define PMAP_ATTR_NO_MONITOR              0x8000
    #define PMAP_IO_RANGE_STRONG_SYNC         (1UL << 31) // Strong DSB required for pages in this range
    #define PMAP_IO_RANGE_CARVEOUT            (1UL << 30) // Corresponds to memory carved out by bootloader
    #define PMAP_IO_RANGE_NEEDS_HIBERNATING   (1UL << 29) // Pages in this range need to be included in the hibernation image
    uint32_t attr;
    uint32_t signature; // 4CC
} __attribute__((packed)) pmap_io_range_t;

static void create_xnu_defaults(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/defaults";
    pmap_io_range_t ranges[] = {
        {
            .addr = vms->memmap[VIRT_DART].base,
            .len = vms->memmap[VIRT_DART].size,
            .attr = PMAP_ATTR_MONITOR,
            .signature = 0x44534944,
        },
    };

    qemu_fdt_add_subnode(fdt, node);
    qemu_fdt_setprop(fdt, node, "pmap-io-ranges", ranges, sizeof(ranges));
    qemu_fdt_setprop(fdt, node, "no-effaceable-storage", NULL, 0);
    qemu_fdt_setprop(fdt, node, "entangle-nonce", NULL, 0);
    qemu_fdt_setprop_cell(fdt, node, "kern.io_throttle_period_tier3", 0x14);
    qemu_fdt_setprop_cell(fdt, node, "panic-reset-type", 0x2);
    qemu_fdt_setprop_cell(fdt, node, "aes-service-publish-timeout", 0x3c);
    qemu_fdt_setprop_cell(fdt, node, "kern.io_throttle_window_tier3", 0x64);
    qemu_fdt_setprop(fdt, node, "ean-storage-present", NULL, 0);
    qemu_fdt_setprop(fdt, node, "data-journaling", NULL, 0);
    qemu_fdt_setprop(fdt, node, "content-protect", NULL, 0);
//    qemu_fdt_setprop_cell(fdt, node, "pmap-max-asids", 0x0);
    qemu_fdt_setprop_cell(fdt, node, "l2-ecc-correctable-panic", 0x1);
    qemu_fdt_setprop_cell(fdt, node, "dual-spi-nand", 0x1);
    qemu_fdt_setprop_cell(fdt, node, "kern.thread_group_extra_bytes", 0x22c);
    qemu_fdt_setprop_cell(fdt, node, "cpx-encryption-mode", 0x2);
}

static void create_xnu_product(XnuMachineState *vms)
{
    void *fdt = vms->fdt;
    const char *node = "/product";

    qemu_fdt_add_subnode(fdt, node);
    qemu_fdt_setprop_cell(fdt, node, "display-mirroring", 1);
    qemu_fdt_setprop_cell(fdt, node, "sandman-support", 0);
    qemu_fdt_setprop_cell(fdt, node, "builtin-battery", 0);
    qemu_fdt_setprop_cell(fdt, node, "udid-version", 2);
    qemu_fdt_setprop_cell(fdt, node, "single-stage-boot", 1);
    qemu_fdt_setprop_cell(fdt, node, "device-perf-memory-class", 0x10);
    qemu_fdt_setprop_cell(fdt, node, "allow-hactivation", 0);
    qemu_fdt_setprop_cell(fdt, node, "public-key-accelerator", 0);
    qemu_fdt_setprop_cell(fdt, node, "dual-iboot-support", 1);
    qemu_fdt_setprop_cell(fdt, node, "ptp-large-files", 1);
    qemu_fdt_setprop_cell(fdt, node, "atomic-firmware-update-support", 0);
    qemu_fdt_setprop_cell(fdt, node, "lockdown-certtype", 1);
    qemu_fdt_setprop_cell(fdt, node, "upgradeable-memory", 1);
    qemu_fdt_setprop_cell(fdt, node, "allow-32bit-apps", 1);
    qemu_fdt_setprop_cells(fdt, node, "product-id", 1, 2, 3, 4, 5);
    qemu_fdt_setprop_string(fdt, node, "product-soc-name", "Apple M1");
    qemu_fdt_setprop_string(fdt, node, "product-description", "Mac mini (M1, 2020)");
    qemu_fdt_setprop_string(fdt, node, "product-name", "Mac mini (M1, 2020)");
    qemu_fdt_setprop_string(fdt, node, "mobiledevice-min-ver", "0");
    qemu_fdt_setprop_string(fdt, node, "compatible-app-variant", "MacFamily20,1");
    qemu_fdt_setprop_string(fdt, node, "compatible-device-fallback", "iPad8,6");
    qemu_fdt_setprop_string(fdt, node, "graphics-featureset-class", "GLES2,0");
}

static void create_fdt(XnuMachineState *vms)
{
    void *fdt = create_device_tree(&vms->fdt_size);

    if (!fdt) {
        error_report("create_device_tree() failed");
        exit(1);
    }

    vms->fdt = fdt;

    /* Header */
    qemu_fdt_setprop_string(fdt, "/", "compatible", "AppleARM");
    qemu_fdt_setprop_cell(fdt, "/", "#address-cells", 0x2);
    qemu_fdt_setprop_cell(fdt, "/", "#size-cells", 0x2);

    qemu_fdt_setprop_string(fdt, "/", "model", "Macmini9,1");
    qemu_fdt_setprop_string(fdt, "/", "target-type", "J274");
    qemu_fdt_setprop_cells(fdt, "/", "serial-number", 1, 0, 0, 0, 0, 0, 0, 0);

    /* /chosen must exist for load_dtb to fill in necessary properties later */
    qemu_fdt_add_subnode(fdt, "/chosen");
    create_kaslr_seed(vms, "/chosen");
    create_xnu_chosen(vms);
    create_xnu_options(vms);
    create_xnu_defaults(vms);
    create_xnu_product(vms);
}

static void fdt_add_cpu_nodes(const XnuMachineState *vms)
{
    int cpu;

    qemu_fdt_add_subnode(vms->fdt, "/cpus");
    qemu_fdt_setprop_cell(vms->fdt, "/cpus", "#address-cells", 1);
    qemu_fdt_setprop_cell(vms->fdt, "/cpus", "#size-cells", 0x0);
    qemu_fdt_setprop_cell(vms->fdt, "/cpus", "max_cpus", 1);

    for (cpu = vms->smp_cpus - 1; cpu >= 0; cpu--) {
        char *nodename = g_strdup_printf("/cpus/cpu@%d", cpu);
        ARMCPU *armcpu = ARM_CPU(qemu_get_cpu(cpu));

        qemu_fdt_add_subnode(vms->fdt, nodename);
        qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "cpu");
        qemu_fdt_setprop_string(vms->fdt, nodename, "compatible",
                                    armcpu->dtb_compatible);

        qemu_fdt_setprop_cell(vms->fdt, nodename, "reg",
                              armcpu->mp_affinity);

        /* Declare CPU0 as boot CPU */
        if (cpu) {
            qemu_fdt_setprop_string(vms->fdt, nodename, "state", "waiting");
        } else {
            qemu_fdt_setprop_string(vms->fdt, nodename, "state", "running");
        }

        qemu_fdt_setprop_cell(vms->fdt, nodename, "timebase-frequency", armcpu->gt_cntfrq_hz);

        qemu_fdt_setprop(vms->fdt, nodename, "no-aic-ipi-required", NULL, 0);
//        qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupts", 0x46); // XXX

        qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "cpm-impl-reg",
                                     2, vms->memmap[VIRT_ARM_IO].base + 0x18000,
                                     2, 0x10000);

        qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "acc-impl-reg",
                                     2, vms->memmap[VIRT_ARM_IO].base + 0x8000,
                                     2, 0x50000);
#if 0

        qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "coresight-reg",
                                     2, vms->memmap[VIRT_ARM_IO].base + 0x10000,
                                     2, 0x40000);

        qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "cpu-impl-reg",
                                     2, vms->memmap[VIRT_ARM_IO].base + 0x50000,
                                     2, 0x10000);

        qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "cpu-uttdbg-reg",
                                     2, vms->memmap[VIRT_ARM_IO].base + 0x40000,
                                     2, 0x10000);

        qemu_fdt_setprop_u64(vms->fdt, nodename, "reg-private", vms->memmap[VIRT_ARM_IO].base + 0x10000);
#endif

        qemu_fdt_setprop_cell(vms->fdt, nodename, "cpu-id", cpu);
        qemu_fdt_setprop_cell(vms->fdt, nodename, "cluster-id", 0);

        g_free(nodename);
    }
}

static void create_uart(const XnuMachineState *vms, int uart,
                        MemoryRegion *mem, Chardev *chr)
{
    char *nodename;
    hwaddr arm_io = vms->memmap[VIRT_ARM_IO].base;
    hwaddr base = vms->memmap[uart].base;
    hwaddr size = vms->memmap[uart].size;
    int irq = vms->irqmap[uart];
    const char compat[] = "uart,16550\0ns16550";
    DeviceState *dev = qdev_new(TYPE_SERIAL_MM);
    SysBusDevice *s = SYS_BUS_DEVICE(dev);

    qdev_prop_set_uint8(dev, "regshift", 2);

    qdev_prop_set_chr(dev, "chardev", chr);
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);
    memory_region_add_subregion(mem, base,
                                sysbus_mmio_get_region(s, 0));
    sysbus_connect_irq(s, 0, qdev_get_gpio_in(vms->aic, irq));

    /* Also map TX again at 0x20 ... */
    MemoryRegion *tx_alias = g_new0(MemoryRegion, 1);
    memory_region_init_alias(tx_alias, OBJECT(dev), "serial-alias",
                             sysbus_mmio_get_region(s, 0), 0, 0x20);
    memory_region_add_subregion(get_system_memory(), base + 0x20, tx_alias);

    nodename = g_strdup_printf("/arm-io/uart@%" PRIx64, base);
    qemu_fdt_add_subnode(vms->fdt, nodename);
    /* Note that we can't use setprop_string because of the embedded NUL */
    qemu_fdt_setprop(vms->fdt, nodename, "compatible",
                         compat, sizeof(compat));
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                     2, base - arm_io, 2, size);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupt-parent", PHANDLE_AIC);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupts", irq);
    qemu_fdt_setprop(vms->fdt, nodename, "boot-console", NULL, 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "reg-shift", 2);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "reg-io-width", 4);

    qemu_fdt_setprop_string(vms->fdt, "/chosen", "stdout-path", nodename);

    g_free(nodename);
}

static void create_aic(XnuMachineState *vms)
{
    const char *nodename = "/arm-io/aic";
    hwaddr arm_io= vms->memmap[VIRT_ARM_IO].base;
    hwaddr base = vms->memmap[VIRT_AIC].base;
    hwaddr size = vms->memmap[VIRT_AIC].size;

    vms->aic = sysbus_create_simple("aic", base, NULL);
    /* XXX SMP */
    sysbus_connect_irq(SYS_BUS_DEVICE(vms->aic), 0,
                       qdev_get_gpio_in(DEVICE(qemu_get_cpu(0)), ARM_CPU_IRQ));

    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "aic,1");
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, base - arm_io, 2, size - 0x1000,
                                 2, base - arm_io + size - 0x1000, 2, 0x1000);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "AAPL,phandle", PHANDLE_AIC);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#interrupt-cells", 1);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "aic-version", 2);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#main-cpus", 1);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#shared-timestamps", 16);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "ipid-mask", 0, 0);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "target-destinations", 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1);
    qemu_fdt_setprop_string(vms->fdt, nodename, "interrupt-controller", "master");
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "interrupt-controller");
}

static void create_aic_tb(XnuMachineState *vms)
{
    const char *nodename = "/arm-io/aic-timebase";
    hwaddr arm_io= vms->memmap[VIRT_ARM_IO].base;
    hwaddr base = vms->memmap[VIRT_AIC_TIMEBASE].base;
    hwaddr size = vms->memmap[VIRT_AIC_TIMEBASE].size;

    /* XXX create device */

    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "aic-timebase");
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, base - arm_io, 2, size);
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "timer");

    /* XXX aic-timebase */
}

static void create_sep(XnuMachineState *vms)
{
    const char *nodename = "/arm-io/sep";
    hwaddr arm_io = vms->memmap[VIRT_ARM_IO].base;
    hwaddr base = vms->memmap[VIRT_SEP].base;
    DeviceState *dev = qdev_new("sep");
    SysBusDevice *s = SYS_BUS_DEVICE(dev);

    sysbus_realize_and_unref(s, &error_fatal);

    sysbus_connect_irq(s, 0, qdev_get_gpio_in(vms->aic, vms->irqmap[VIRT_SEP_1]));
    sysbus_connect_irq(s, 1, qdev_get_gpio_in(vms->aic, vms->irqmap[VIRT_SEP_2]));
    sysbus_connect_irq(s, 2, qdev_get_gpio_in(vms->aic, vms->irqmap[VIRT_SEP_3]));
    sysbus_connect_irq(s, 3, qdev_get_gpio_in(vms->aic, vms->irqmap[VIRT_SEP_4]));

    memory_region_add_subregion(get_system_memory(), base,
                                sysbus_mmio_get_region(s, 0));

    memory_region_add_subregion(get_system_memory(), base + 0x70000,
                                sysbus_mmio_get_region(s, 1));

    memory_region_add_subregion(get_system_memory(), base + 0xd0000,
                                sysbus_mmio_get_region(s, 2));

    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible",
                            "iop-sep,ascwrap-v4");
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "sep");
    qemu_fdt_setprop_string(vms->fdt, nodename, "role", "SEP");
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, base - arm_io, 2, 0x6c000,
                                 2, base - arm_io + 0x70000, 2, 0x60000);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupt-parent", PHANDLE_AIC);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "interrupts",
                           0x10 + vms->irqmap[VIRT_SEP_1],
                           0x10 + vms->irqmap[VIRT_SEP_2],
                           0x10 + vms->irqmap[VIRT_SEP_3],
                           0x10 + vms->irqmap[VIRT_SEP_4]);

    qemu_fdt_setprop_cell(vms->fdt, nodename, "iop-version", 1);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "sika-support", 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "sepfw-loaded", 1);

    qemu_fdt_setprop(vms->fdt, nodename, "aarch64", NULL, 0);
    qemu_fdt_setprop(vms->fdt, nodename, "power-gates", NULL, 0);
    qemu_fdt_setprop(vms->fdt, nodename, "clock-gates", NULL, 0);
    qemu_fdt_setprop(vms->fdt, nodename, "self-power-gate", NULL, 0);
    qemu_fdt_setprop(vms->fdt, nodename, "cpu-ctrl-filtered", NULL, 0);


    qemu_fdt_setprop_cell(vms->fdt, nodename, "aic-version", 2);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#main-cpus", 1);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#shared-timestamps", 16);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "ipid-mask", 0, 0);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "target-destinations", 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1);
    qemu_fdt_setprop_string(vms->fdt, nodename, "interrupt-controller", "master");

    nodename = "/arm-io/sep/iop-sep-nub";
    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "iop-nub,sep");
    qemu_fdt_setprop_cell(vms->fdt, nodename, "rom-panic-bytes", 0x188);

    nodename = "/arm-io/sep/iop-sep-nub/InvalidateHmac";
    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "ascwrap-reg",
                                 2, base + 0xd0000, 2, 0x6c000);
    qemu_fdt_setprop_u64(vms->fdt, nodename, "outbox-ctrl-empty-mask", 0x20000);
    qemu_fdt_setprop_u64(vms->fdt, nodename, "inbox-ctrl-offset", 0x8110);
    qemu_fdt_setprop_u64(vms->fdt, nodename, "inbox-offset", 0x8800);
    qemu_fdt_setprop_u64(vms->fdt, nodename, "inbox-ctrl-enable-mask", 0x1);
    qemu_fdt_setprop_u64(vms->fdt, nodename, "outbox-offset", 0x8830);
    qemu_fdt_setprop_u64(vms->fdt, nodename, "outbox-ctrl-offset", 0x8114);
}

static void create_spi(XnuMachineState *vms)
{
    const char *nodename = "/arm-io/spi";
    hwaddr arm_io = vms->memmap[VIRT_ARM_IO].base;
    hwaddr base = vms->memmap[VIRT_SPI].base;
    DeviceState *dev;

    dev = sysbus_create_simple("apple-spi", base,
        qdev_get_gpio_in(vms->aic, vms->irqmap[VIRT_SPI]));

    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "spi-1,spimc");
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "spi");
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, base - arm_io, 2, 0x4000),
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupt-parent", PHANDLE_AIC);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupts",
                          0x10 + vms->irqmap[VIRT_SPI]);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "spi-version", 1);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#address-cells", 1);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#size-cells", 7);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "clock-gates", 0x32);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "clock-ids", 0x179);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "function-spi_cs0", PHANDLE_AIC, 0, 0, 0);

    nodename = "/arm-io/spi/spinor";
    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "nor-flash,spi");
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "spinor");
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, 0x1900000000, 2, 0x8010000, 2, 0x14, 2, 0);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "ranges", 0, 0, 0x00100000);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#address-cells", 1);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#size-cells", 1);

    nodename = "/arm-io/spi/spinor/anvram";
    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "nvram,chrp");
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "anvram");
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, 0x1000000000000,
                                 2, 0x1000000010000);


    SSIBus *spi = (SSIBus *)qdev_get_child_bus(dev, "spi");
    DriveInfo *dinfo = drive_get_next(IF_MTD);
    qemu_irq cs_line;

    DeviceState *flash = qdev_new("m25pe80");
    if (dinfo) {
        qdev_prop_set_drive_err(flash, "drive",
                                blk_by_legacy_dinfo(dinfo),
                                &error_fatal);
    }
    qdev_realize_and_unref(flash, BUS(spi), &error_fatal);

    cs_line = qdev_get_gpio_in_named(flash, SSI_GPIO_CS, 0);
    sysbus_connect_irq(SYS_BUS_DEVICE(dev), 1, cs_line);
}

static void create_aes(XnuMachineState *vms)
{
    const char *nodename = "/arm-io/aes";
    hwaddr arm_io = vms->memmap[VIRT_ARM_IO].base;
    hwaddr base = vms->memmap[VIRT_AES].base;
    DeviceState *dev;

    dev = sysbus_create_simple("apple-aes", base,
        qdev_get_gpio_in(vms->aic, vms->irqmap[VIRT_AES]));

    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "aes,s8000");
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "aes");
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, base - arm_io, 2, 0x1000,
                                 2, base - arm_io + 0x4000, 2, 0x4000),
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupt-parent", PHANDLE_AIC);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupts",
                          0x10 + vms->irqmap[VIRT_AES]);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "aes-version", 3);
}

static void create_arm_io(const XnuMachineState *vms)
{
    char *nodename;
    const char compat[] = "arm-io,t8103\0arm-io,t8020\0simple-bus";

    nodename = g_strdup_printf("/arm-io");
    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop(vms->fdt, nodename, "compatible", compat, sizeof(compat));
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "arm-io,t8103");

    qemu_fdt_setprop_cell(vms->fdt, nodename, "chip-revision", 0x11);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "fuse-revision", 0x0b);

    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, vms->memmap[VIRT_ARM_IO].base,
                                 2, 0x2000,
                                 2, vms->memmap[VIRT_ARM_IO].base + 0x2000,
                                 2, 0x2000,
                                 2, vms->memmap[VIRT_ARM_IO].base + 0x4000,
                                 2, 0x2000,
                                 2, vms->memmap[VIRT_ARM_IO].base + 0x6000,
                                 2, 0x2000,
                                 2, vms->memmap[VIRT_ARM_IO].base + 0x8000,
                                 2, 0x2000,
                                 2, vms->memmap[VIRT_ARM_IO].base + 0xa000,
                                 2, 0x2000,
                                 2, vms->memmap[VIRT_ARM_IO].base + 0xc000,
                                 2, 0x2000,
                                 2, vms->memmap[VIRT_ARM_IO].base + 0xe000,
                                 2, 0x2000);
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "ranges",
                                 2, 0,
                                 2, vms->memmap[VIRT_ARM_IO].base,
                                 2, vms->memmap[VIRT_ARM_IO].size);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#address-cells", 0x2);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#size-cells", 0x2);

    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "acc-impl",
                                 2, 0x210f00000ULL,
                                 2, 0x2000,
                                 2, 0x211f00000ULL,
                                 2, 0x2000);

    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "cpm-impl",
                                 2, 0x210e40000ULL,
                                 2, 0x8000,
                                 2, 0x211e40000ULL,
                                 2, 0x8000);

    qemu_fdt_setprop_cell(vms->fdt, nodename, "usbphy-frequency", 0x1);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "clock-frequencies",
                           1, 2, 3, 4, 5, 6, 7, 8,
                           1, 2, 3, 4, 5, 6, 7, 8,
                           1, 2, 3, 4, 5, 6, 7, 8,
                           1, 2, 3, 4, 5, 6, 7, 8,
                           1, 2, 3, 4, 5, 6, 7, 8,
                           1, 2, 3, 4, 5, 6, 7, 8);

    qemu_fdt_setprop_cells(vms->fdt, nodename, "clock-frequencies-nclk",
                           3, 3, 3, 3, 3, 3, 3, 3,
                           3, 3, 3, 3, 3, 3, 3, 3,
                           3, 3, 3, 3, 3, 3, 3, 3,
                           3, 3, 3, 3, 3, 3, 3, 3,
                           3, 3, 3, 3, 3, 3, 3, 3,
                           3, 3, 3, 3, 3, 3, 3, 3);

    qemu_fdt_setprop(vms->fdt, nodename, "no-clock-gate", NULL, 0);
    qemu_fdt_setprop(vms->fdt, nodename, "no-power-gate", NULL, 0);

    g_free(nodename);
}

static void create_rtc(const XnuMachineState *vms)
{
    char *nodename;
    hwaddr base = vms->memmap[VIRT_RTC].base;
    hwaddr size = vms->memmap[VIRT_RTC].size;
//    int irq = vms->irqmap[VIRT_RTC];
    const char compat[] = "arm,pl031\0arm,primecell";

//    sysbus_create_simple("pl031", base, qdev_get_gpio_in(vms->gic, irq));

    nodename = g_strdup_printf("/pl031@%" PRIx64, base);
    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop(vms->fdt, nodename, "compatible", compat, sizeof(compat));
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, base, 2, size);
#if 0
    qemu_fdt_setprop_cells(vms->fdt, nodename, "interrupts",
                           GIC_FDT_IRQ_TYPE_SPI, irq,
                           GIC_FDT_IRQ_FLAGS_LEVEL_HI);
#endif
    g_free(nodename);
}

static bool virt_firmware_init(XnuMachineState *vms,
                               MemoryRegion *sysmem)
{
    if (bios_name) {
        char *fname;
        int image_size;

        /* Fall back to -bios */

        fname = qemu_find_file(QEMU_FILE_TYPE_BIOS, bios_name);
        if (!fname) {
            error_report("Could not find ROM image '%s'", bios_name);
            exit(1);
        }
        image_size = load_image_targphys(fname, vms->memmap[VIRT_MEM].base + (4 * MiB),
                                         vms->memmap[VIRT_MEM].size);
printf("Loaded %d bytes of BIOS\n", image_size);
        g_free(fname);
        if (image_size < 0) {
            error_report("Could not load ROM image '%s'", bios_name);
            exit(1);
        }
    }

    return !!bios_name;
}

static FWCfgState *create_fw_cfg(const XnuMachineState *vms, AddressSpace *as)
{
    MachineState *ms = MACHINE(vms);
    hwaddr base = vms->memmap[VIRT_FW_CFG].base;
    hwaddr size = vms->memmap[VIRT_FW_CFG].size;
    FWCfgState *fw_cfg;
    char *nodename;

    fw_cfg = fw_cfg_init_mem_wide(base + 8, base, 8, base + 16, as);
    fw_cfg_add_i16(fw_cfg, FW_CFG_NB_CPUS, (uint16_t)ms->smp.cpus);

    nodename = g_strdup_printf("/fw-cfg@%" PRIx64, base);
    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename,
                            "compatible", "qemu,fw-cfg-mmio");
    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, base, 2, size);
    qemu_fdt_setprop(vms->fdt, nodename, "dma-coherent", NULL, 0);
    g_free(nodename);
    return fw_cfg;
}

#if 0
static void create_pcie_irq_map(const XnuMachineState *vms,
                                uint32_t gic_phandle,
                                int first_irq, const char *nodename)
{
    int devfn, pin;
    uint32_t full_irq_map[4 * 4 * 10] = { 0 };
    uint32_t *irq_map = full_irq_map;

    for (devfn = 0; devfn <= 0x18; devfn += 0x8) {
        for (pin = 0; pin < 4; pin++) {
            int irq_type = GIC_FDT_IRQ_TYPE_SPI;
            int irq_nr = first_irq + ((pin + PCI_SLOT(devfn)) % PCI_NUM_PINS);
            int irq_level = GIC_FDT_IRQ_FLAGS_LEVEL_HI;
            int i;

            uint32_t map[] = {
                devfn << 8, 0, 0,                           /* devfn */
                pin + 1,                                    /* PCI pin */
                gic_phandle, 0, 0, irq_type, irq_nr, irq_level }; /* GIC irq */

            /* Convert map to big endian */
            for (i = 0; i < 10; i++) {
                irq_map[i] = cpu_to_be32(map[i]);
            }
            irq_map += 10;
        }
    }

    qemu_fdt_setprop(vms->fdt, nodename, "interrupt-map",
                     full_irq_map, sizeof(full_irq_map));

    qemu_fdt_setprop_cells(vms->fdt, nodename, "interrupt-map-mask",
                           0x1800, 0, 0, /* devfn (PCI_SLOT(3)) */
                           0x7           /* PCI irq */);
}
#endif

static void create_dart(const XnuMachineState *vms)
{
    char *nodename = g_strdup_printf("/arm-io/dart-apcie0");
    hwaddr arm_io = vms->memmap[VIRT_ARM_IO].base;
    hwaddr base = vms->memmap[VIRT_DART].base;
    hwaddr size = vms->memmap[VIRT_DART].size;
    DeviceState *dev;

    dev = sysbus_create_simple("dart", base, NULL);
    sysbus_connect_irq(SYS_BUS_DEVICE(dev), 0,
                       qdev_get_gpio_in(vms->aic, a15irqmap[VIRT_DART]));

    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "dart,t8020");
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "dart");
    qemu_fdt_setprop_cell(vms->fdt, nodename, "AAPL,phandle", PHANDLE_DART);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "vm-base", 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "vm-size", 0x10000000);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "error-reflector", 0, 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "page-size", 0x1000);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupt-parent", PHANDLE_AIC);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupts", a15irqmap[VIRT_DART]);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "instance", 0x44415254, 0x54524144, 0x0);
    qemu_fdt_setprop_u64(vms->fdt, nodename, "vm-offset", 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "diag-config", 0);
    qemu_fdt_setprop(vms->fdt, nodename, "tlb-invalid-refetch", NULL, 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "dart-options", 0x17);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "manual-availability", 1);

    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, base - arm_io, 2, size);

    g_free(nodename);

    nodename = g_strdup_printf("/arm-io/dart-apcie0/slot0");

    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "AAPL,phandle", PHANDLE_DART_SLOT0);
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "dart-mapper");
    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "iommu-wrapper");

    g_free(nodename);
}

static void create_pcie_dev(const XnuMachineState *vms, int bridge, int devid)
{
    char *nodename = g_strdup_printf("/arm-io/pcie/pci-bridge%d/dev%d-%d", bridge, bridge, devid);
    char *unit = g_strdup_printf("%08X", devid << 16);

    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "pcie-device");
//    qemu_fdt_setprop_string(vms->fdt, nodename, "compatible", "pci1b36,10");
    qemu_fdt_setprop_string(vms->fdt, nodename, "AAPL,unit-string", unit);
//    qemu_fdt_setprop_cell(vms->fdt, nodename, "iommu-parent", PHANDLE_DART_SLOT0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "built-in", 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#size-cells", 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#address-cells", 1);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "enet_config", 1);

    g_free(nodename);
    g_free(unit);
}

static void create_pcie_bridge(const XnuMachineState *vms, int id)
{
    char *nodename = g_strdup_printf("/arm-io/pcie/pci-bridge%d", id);
    char *unit = g_strdup_printf("%X", id << 16);

    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "msi-vector-base", 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "apcie-port", id);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#msi-vectors", 8);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "t-refclk-to-perst", 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "default-apcie-options", 0x80f00001);
//    qemu_fdt_setprop_cell(vms->fdt, nodename, "#address-cells", 1);
//    qemu_fdt_setprop_cell(vms->fdt, nodename, "#size-cells", 0);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "function-perst", PHANDLE_AIC, 0, 0, 0);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "function-clkreq", PHANDLE_AIC, 0, 0, 0);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "function-dart_force_active", PHANDLE_DART, 0x46616374);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "function-dart_request_sid", PHANDLE_DART, 0x53526571);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "function-dart_release_sid", PHANDLE_DART, 0x5352656c);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "function-dart_self", PHANDLE_DART, 0x53656c66);
    qemu_fdt_setprop(vms->fdt, nodename, "no-refclk-gating", NULL, 0);
    qemu_fdt_setprop(vms->fdt, nodename, "manual-enable", NULL, 0);
    qemu_fdt_setprop(vms->fdt, nodename, "manual-enable-s2r", NULL, 0);
    qemu_fdt_setprop(vms->fdt, nodename, "built-in", NULL, 0);
    qemu_fdt_setprop_string(vms->fdt, nodename, "AAPL,unit-string", unit);

    g_free(unit);
    g_free(nodename);
}

static void create_pcie(XnuMachineState *vms)
{
    hwaddr arm_io = vms->memmap[VIRT_ARM_IO].base;
    hwaddr base_mmio = vms->memmap[VIRT_PCIE_MMIO].base;
    hwaddr size_mmio = vms->memmap[VIRT_PCIE_MMIO].size;
    hwaddr base_mmio64 = vms->memmap[VIRT_PCIE_MMIO64].base;
    hwaddr size_mmio64 = vms->memmap[VIRT_PCIE_MMIO64].size;
    hwaddr base_pio = vms->memmap[VIRT_PCIE_PIO].base;
//    hwaddr size_pio = vms->memmap[VIRT_PCIE_PIO].size;
    hwaddr base_pcie = vms->memmap[VIRT_PCIE].base;
    hwaddr base_ecam, size_ecam;
    int nr_pcie_buses;
    int irq = vms->irqmap[VIRT_PCIE];
    MemoryRegion *mmio_alias;
    MemoryRegion *mmio_reg;
    MemoryRegion *ecam_alias;
    MemoryRegion *ecam_reg;
    DeviceState *dev;
    char *nodename;
    int i, ecam_id;
    PCIHostState *pci;

    vms->apcie = dev = qdev_new("apcie");
    sysbus_realize_and_unref(SYS_BUS_DEVICE(dev), &error_fatal);

    ecam_id = VIRT_PCIE_ECAM;
    base_ecam = vms->memmap[ecam_id].base;
    size_ecam = vms->memmap[ecam_id].size;
    nr_pcie_buses = size_ecam / PCIE_MMCFG_SIZE_MIN;
    /* Map only the first size_ecam bytes of ECAM space */
    ecam_alias = g_new0(MemoryRegion, 1);
    ecam_reg = sysbus_mmio_get_region(SYS_BUS_DEVICE(dev), 0);
    memory_region_init_alias(ecam_alias, OBJECT(dev), "pcie-ecam",
                             ecam_reg, 0, size_ecam);
    memory_region_add_subregion(get_system_memory(), base_ecam, ecam_alias);

    /* Map the MMIO window into system address space so as to expose
     * the section of PCI MMIO space which starts at the same base address
     * (ie 1:1 mapping for that part of PCI MMIO space visible through
     * the window).
     */
    mmio_alias = g_new0(MemoryRegion, 1);
    mmio_reg = sysbus_mmio_get_region(SYS_BUS_DEVICE(dev), 1);
    memory_region_init_alias(mmio_alias, OBJECT(dev), "pcie-mmio",
                             mmio_reg, base_mmio, size_mmio);
    memory_region_add_subregion(get_system_memory(), base_mmio, mmio_alias);

    /* Map IO port space */
    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 2, base_pio);

    /* Map APCIE registers */
    sysbus_mmio_map(SYS_BUS_DEVICE(dev), 3, base_pcie);

    for (i = 0; i < GPEX_NUM_IRQS; i++) {
#if 0
        sysbus_connect_irq(SYS_BUS_DEVICE(dev), i,
                           qdev_get_gpio_in(vms->aic, irq + i));
#endif
        gpex_set_irq_num(GPEX_HOST(dev), i, irq + i);
    }

    pci = PCI_HOST_BRIDGE(dev);
    if (pci->bus) {
        for (i = 0; i < nb_nics; i++) {
            NICInfo *nd = &nd_table[i];

            if (!nd->model) {
                nd->model = g_strdup("virtio");
            }

            pci_nic_init_nofail(nd, pci->bus, nd->model, NULL);
        }
    }

    nodename = vms->pciehb_nodename = g_strdup_printf("/arm-io/pcie");
    qemu_fdt_add_subnode(vms->fdt, nodename);
    qemu_fdt_setprop_string(vms->fdt, nodename,
                            "compatible", "apcie,t8103");
    qemu_fdt_setprop_string(vms->fdt, nodename, "device_type", "pci");
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#address-cells", 3);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#size-cells", 2);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#msi-vectors", 32);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "interrupt-parent", PHANDLE_AIC);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "msi-parent-controller", PHANDLE_AIC);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "#ports", 3);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "dev-range", 0, 0xff);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "bus-range", 0, nr_pcie_buses - 1);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "lane-cfg", 0);
    qemu_fdt_setprop_u64(vms->fdt, nodename, "msi-address", vms->memmap[VIRT_AIC].base + 0xc000);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "msi-vector-offset", 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "pci-aer-correctable", 0);
    qemu_fdt_setprop_cell(vms->fdt, nodename, "pci-aer-uncorrectable", 1);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "interrupts",
                           a15irqmap[VIRT_PCIE_1], a15irqmap[VIRT_PCIE_2], a15irqmap[VIRT_PCIE_3]);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "clock-gates", 0, 0, 0);
    qemu_fdt_setprop_cells(vms->fdt, nodename, "link-state-power", 0, 0, 0, 0);

    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "reg",
                                 2, base_ecam - arm_io, 2, size_ecam,
                                 2, base_pcie - arm_io, 2, 0x40000,
                                 2, base_pcie - arm_io + 0x40000, 2, 0x90000,
                                 2, base_pcie - arm_io + 0xd0000, 2, 0x20000,
                                 2, base_pcie - arm_io + 0xf0000, 2, 0x4000,
                                 2, base_pcie - arm_io + 0xf4000, 2, 0x1000,
                                 /* port0 */
                                 2, base_pcie - arm_io + 0x100000, 2, 0x8000,
                                 2, base_pcie - arm_io + 0x108000, 2, 0x1000,
                                 2, base_pcie - arm_io + 0x109000, 2, 0x4000,
                                 2, base_pcie - arm_io + 0x10d000, 2, 0x16610,
                                 /* port1 */
                                 2, base_pcie - arm_io + 0x200000, 2, 0x8000,
                                 2, base_pcie - arm_io + 0x208000, 2, 0x1000,
                                 2, base_pcie - arm_io + 0x209000, 2, 0x4000,
                                 2, base_pcie - arm_io + 0x20d000, 2, 0x6000,
                                 /* port2 */
                                 2, base_pcie - arm_io + 0x300000, 2, 0x8000,
                                 2, base_pcie - arm_io + 0x308000, 2, 0x1000,
                                 2, base_pcie - arm_io + 0x309000, 2, 0x4000,
                                 2, base_pcie - arm_io + 0x30d000, 2, 0x6000);

    qemu_fdt_setprop_sized_cells(vms->fdt, nodename, "ranges",
                                 1, FDT_PCI_RANGE_RELOCATABLE | FDT_PCI_RANGE_MMIO_64BIT, 2, base_mmio64,
                                 2, base_mmio64 - arm_io, 2, size_mmio64,
                                 1, FDT_PCI_RANGE_MMIO, 2, base_mmio,
                                 2, base_mmio - arm_io, 2, size_mmio);

    for (i = 0; i < 3; i++) {
        int j;

        create_pcie_bridge(vms, i);

        for (j = 0; j < 8; j++) {
            create_pcie_dev(vms, i, j);
        }
    }
    create_dart(vms);
}

/* We need to populate the secondary bus information manually */
static void apcie_enumerate_bridge(PCIBus *bus, PCIDevice *pdev,
                                   void *opaque)
{
    unsigned int *bus_no = opaque;
    PCIBus *sec_bus = NULL;

    if ((pci_default_read_config(pdev, PCI_HEADER_TYPE, 1) !=
         PCI_HEADER_TYPE_BRIDGE)) {
        return;
    }

    (*bus_no)++;
    pci_default_write_config(pdev, PCI_PRIMARY_BUS, pci_dev_bus_num(pdev), 1);
    pci_default_write_config(pdev, PCI_SECONDARY_BUS, *bus_no, 1);
    pci_default_write_config(pdev, PCI_SUBORDINATE_BUS, *bus_no, 1);

    sec_bus = pci_bridge_get_sec_bus(PCI_BRIDGE(pdev));
    if (!sec_bus) {
        return;
    }

    pci_for_each_device(sec_bus, pci_bus_num(sec_bus),
                        apcie_enumerate_bridge, bus_no);
    pci_default_write_config(pdev, PCI_SUBORDINATE_BUS, *bus_no, 1);
}

static void apcie_enumerate(void *opaque)
{
    XnuMachineState *vms = opaque;
    PCIBus *bus = PCI_HOST_BRIDGE(vms->apcie)->bus;
    unsigned int bus_no = 0;

    pci_for_each_device(bus, pci_bus_num(bus),
                        apcie_enumerate_bridge,
                        &bus_no);

}


static void *machvirt_dtb(const struct arm_boot_info *binfo, int *fdt_size)
{
    const XnuMachineState *board = container_of(binfo, XnuMachineState,
                                                 bootinfo);

    *fdt_size = board->fdt_size;
    return board->fdt;
}

static
void xnu_machine_done(Notifier *notifier, void *data)
{
    XnuMachineState *vms = container_of(notifier, XnuMachineState,
                                         machine_done);
    MachineState *ms = MACHINE(vms);
    ARMCPU *cpu = ARM_CPU(first_cpu);
    struct arm_boot_info *info = &vms->bootinfo;
    AddressSpace *as = arm_boot_address_space(cpu, info);

    if (arm_load_dtb(info->dtb_start, info, info->dtb_limit, as, ms) < 0) {
        exit(1);
    }
    qemu_register_reset(apcie_enumerate, vms);

printf("Writing %ld bytes of TrustCache\n", sizeof(m1_trustcache_bin));
    cpu_physical_memory_write(vms->memmap[VIRT_MEM].base + 0x6080000, m1_trustcache_bin, sizeof(m1_trustcache_bin));
}

static uint64_t virt_cpu_mp_affinity(XnuMachineState *vms, int idx)
{
    uint8_t clustersz = ARM_DEFAULT_CPUS_PER_CLUSTER;
    return arm_cpu_mp_affinity(idx, clustersz);
}

static void virt_set_memmap(XnuMachineState *vms)
{
    MachineState *ms = MACHINE(vms);
    hwaddr base, device_memory_base, device_memory_size;

    vms->memmap = base_memmap;

    /*
     * We compute the base of the high IO region depending on the
     * amount of initial and device memory. The device memory start/size
     * is aligned on 1GiB. We never put the high IO region below 256GiB
     * so that if maxram_size is < 255GiB we keep the legacy memory map.
     * The device region size assumes 1GiB page max alignment per slot.
     */
    device_memory_base =
        ROUND_UP(vms->memmap[VIRT_MEM].base + ms->ram_size, GiB);
    device_memory_size = ms->maxram_size - ms->ram_size + ms->ram_slots * GiB;

    /* Base address of the high IO region */
    base = device_memory_base + ROUND_UP(device_memory_size, GiB);
    if (base < device_memory_base) {
        error_report("maxmem/slots too huge");
        exit(EXIT_FAILURE);
    }
    if (base < vms->memmap[VIRT_MEM].base + LEGACY_RAMLIMIT_BYTES) {
        base = vms->memmap[VIRT_MEM].base + LEGACY_RAMLIMIT_BYTES;
    }

    vms->highest_gpa = base - 1;
    if (device_memory_size > 0) {
        ms->device_memory = g_malloc0(sizeof(*ms->device_memory));
        ms->device_memory->base = device_memory_base;
        memory_region_init(&ms->device_memory->mr, OBJECT(vms),
                           "device-memory", device_memory_size);
    }
}

static void xnufb_update_display(void *opaque)
{
    XnuMachineState *vms = opaque;

    dpy_gfx_update_full(vms->con);
}

static const GraphicHwOps xnufb_ops = {
    .gfx_update = xnufb_update_display,
};

/* hacky fb */
static void create_fb(XnuMachineState *vms)
{
    DisplaySurface *surface;
    void *vram;

    vms->con = graphic_console_init(NULL, 0, &xnufb_ops, vms);
    memory_region_init_ram_nomigrate(&vms->mem_vram, OBJECT(vms), "xnufb-vram",
                                     vms->memmap[VIRT_FB].size, &error_fatal);
    vram = memory_region_get_ram_ptr(&vms->mem_vram);
    memory_region_add_subregion(get_system_memory(), vms->memmap[VIRT_FB].base,
                                &vms->mem_vram);

    surface = qemu_create_displaysurface_from(1280, 1024, PIXMAN_LE_a8r8g8b8,
                                              1280 * 4, vram);
    dpy_gfx_replace_surface(vms->con, surface);
    //qemu_console_resize(vms->con, 1280, 1024);
}

static void machvirt_init(MachineState *machine)
{
    XnuMachineState *vms = XNU_MACHINE(machine);
    MachineClass *mc = MACHINE_GET_CLASS(machine);
    const CPUArchIdList *possible_cpus;
    MemoryRegion *sysmem = get_system_memory();
    int n;
    bool firmware_loaded;
    bool aarch64 = true;
    unsigned int smp_cpus = machine->smp.cpus;

    virt_set_memmap(vms);

    if (!cpu_type_valid(machine->cpu_type)) {
        error_report("mach-virt: CPU type %s not supported", machine->cpu_type);
        exit(1);
    }

    firmware_loaded = virt_firmware_init(vms, sysmem);

    vms->smp_cpus = smp_cpus;

    create_fdt(vms);

    possible_cpus = mc->possible_cpu_arch_ids(machine);
    for (n = 0; n < possible_cpus->len; n++) {
        Object *cpuobj;
        CPUState *cs;

        if (n >= smp_cpus) {
            break;
        }

        cpuobj = object_new(possible_cpus->cpus[n].type);
        object_property_set_int(cpuobj, "mp-affinity",
                                possible_cpus->cpus[n].arch_id, NULL);

        cs = CPU(cpuobj);
        cs->cpu_index = n;

        aarch64 &= object_property_get_bool(cpuobj, "aarch64", NULL);

        if (!vms->virt && object_property_find(cpuobj, "has_el2")) {
            object_property_set_bool(cpuobj, "has_el2", false, NULL);
        }

        if (object_property_find(cpuobj, "reset-cbar")) {
            object_property_set_int(cpuobj, "reset-cbar",
                                    vms->memmap[VIRT_CPUPERIPHS].base,
                                    &error_abort);
        }

        object_property_set_link(cpuobj, "memory", OBJECT(sysmem),
                                 &error_abort);
        define_arm_cp_regs_with_opaque(ARM_CPU(cs), reginfo, vms);
        vms->apsts_el1 = 1;
        vms->apctl_el1 = 2; // 8020

        qdev_realize(DEVICE(cpuobj), NULL, &error_fatal);

        qdev_connect_gpio_out(DEVICE(cpuobj), GTIMER_VIRT, qdev_get_gpio_in(DEVICE(cpuobj), ARM_CPU_FIQ));

        object_unref(cpuobj);
    }
    fdt_add_cpu_nodes(vms);

    memory_region_add_subregion(sysmem, vms->memmap[VIRT_MEM].base,
                                machine->ram);
    if (machine->device_memory) {
        memory_region_add_subregion(sysmem, machine->device_memory->base,
                                    &machine->device_memory->mr);
    }

    create_arm_io(vms);
    create_aic(vms);
    create_aic_tb(vms);
    create_uart(vms, VIRT_UART, sysmem, serial_hd(0));

    create_rtc(vms);

    create_pcie(vms);

    create_fb(vms);
    create_sep(vms);
    create_spi(vms);
    create_aes(vms);

    vms->fw_cfg = create_fw_cfg(vms, &address_space_memory);
    rom_set_fw(vms->fw_cfg);

    vms->bootinfo.ram_size = machine->ram_size;
    vms->bootinfo.nb_cpus = smp_cpus;
    vms->bootinfo.board_id = -1;
    vms->bootinfo.loader_start = vms->memmap[VIRT_MEM].base;
    vms->bootinfo.get_dtb = machvirt_dtb;
    vms->bootinfo.skip_dtb_autoload = true;
    vms->bootinfo.firmware_loaded = firmware_loaded;
    arm_load_kernel(ARM_CPU(first_cpu), machine, &vms->bootinfo);

    /* Tell loader code to jump into U-Boot */
    vms->bootinfo.is_linux = true;
    vms->bootinfo.loader_start = vms->memmap[VIRT_MEM].base + (4 * MiB);
    ARM_CPU(first_cpu)->env.boot_info = &vms->bootinfo;

    /* Load -kernel argument to 16MB */
printf("Loading '%s' to %llx\n", vms->parent.kernel_filename, vms->memmap[VIRT_MEM].base + (16 * MiB));
    assert(load_image_targphys(vms->parent.kernel_filename, vms->memmap[VIRT_MEM].base + (16 * MiB), 128 * MiB) > 0);

    vms->machine_done.notify = xnu_machine_done;
    qemu_add_machine_init_done_notifier(&vms->machine_done);
}

static bool virt_get_virt(Object *obj, Error **errp)
{
    XnuMachineState *vms = XNU_MACHINE(obj);

    return vms->virt;
}

static void virt_set_virt(Object *obj, bool value, Error **errp)
{
    XnuMachineState *vms = XNU_MACHINE(obj);

    vms->virt = value;
}

static CpuInstanceProperties
virt_cpu_index_to_props(MachineState *ms, unsigned cpu_index)
{
    MachineClass *mc = MACHINE_GET_CLASS(ms);
    const CPUArchIdList *possible_cpus = mc->possible_cpu_arch_ids(ms);

    assert(cpu_index < possible_cpus->len);
    return possible_cpus->cpus[cpu_index].props;
}

static const CPUArchIdList *virt_possible_cpu_arch_ids(MachineState *ms)
{
    int n;
    unsigned int max_cpus = ms->smp.max_cpus;
    XnuMachineState *vms = XNU_MACHINE(ms);

    if (ms->possible_cpus) {
        assert(ms->possible_cpus->len == max_cpus);
        return ms->possible_cpus;
    }

    ms->possible_cpus = g_malloc0(sizeof(CPUArchIdList) +
                                  sizeof(CPUArchId) * max_cpus);
    ms->possible_cpus->len = max_cpus;
    for (n = 0; n < ms->possible_cpus->len; n++) {
        ms->possible_cpus->cpus[n].type = ms->cpu_type;
        ms->possible_cpus->cpus[n].arch_id =
            virt_cpu_mp_affinity(vms, n);
        ms->possible_cpus->cpus[n].props.has_thread_id = true;
        ms->possible_cpus->cpus[n].props.thread_id = n;
    }
    return ms->possible_cpus;
}

static void xnu_machine_class_init(ObjectClass *oc, void *data)
{
    MachineClass *mc = MACHINE_CLASS(oc);

    mc->init = machvirt_init;
    mc->max_cpus = 1;
    mc->block_default_type = IF_VIRTIO;
    mc->no_cdrom = 1;
    mc->pci_allow_0_address = true;
    mc->minimum_page_bits = 12;
    mc->possible_cpu_arch_ids = virt_possible_cpu_arch_ids;
    mc->cpu_index_to_instance_props = virt_cpu_index_to_props;
    mc->default_cpu_type = ARM_CPU_TYPE_NAME("max");
    mc->default_ram_id = "mach-virt.ram";
}

static void virt_instance_init(Object *obj)
{
    XnuMachineState *vms = XNU_MACHINE(obj);

printf("XXX %s:%d\n", __func__, __LINE__);

    /* EL2 is also disabled by default, for similar reasons */
    vms->virt = false;
    object_property_add_bool(obj, "virtualization", virt_get_virt,
                             virt_set_virt);
    object_property_set_description(obj, "virtualization",
                                    "Set on/off to enable/disable emulating a "
                                    "guest CPU which implements the ARM "
                                    "Virtualization Extensions");

    vms->irqmap = a15irqmap;
}

static const TypeInfo xnu_machine_info = {
    .name          = MACHINE_TYPE_NAME("xnu"),
    .parent        = TYPE_MACHINE,
    .abstract      = true,
    .instance_size = sizeof(XnuMachineState),
    .class_size    = sizeof(XnuMachineClass),
    .class_init    = xnu_machine_class_init,
    .instance_init = virt_instance_init,
    .interfaces = (InterfaceInfo[]) {
         { TYPE_HOTPLUG_HANDLER },
         { }
    },
};

static void machxnu_machine_init(void)
{
    type_register_static(&xnu_machine_info);
}
type_init(machxnu_machine_init);

static void xnu_machine_5_2_options(MachineClass *mc)
{
}
DEFINE_XNU_MACHINE_AS_LATEST(5, 2)
