#include <errno.h>
#include <glib.h>
#include <qemu-plugin.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define VF_HEADER_SIZE 32
#define VF_RECORD_SIZE 40
#define VF_FOOTER_SIZE 24
#define VF_ABI_MAJOR 1
#define VF_ABI_MINOR 0
#define VF_RECORD_EXECUTION 1
#define VF_RECORD_OVERFLOW 2
#define VF_FOOTER_OVERFLOW 1
#define VF_FOOTER_IO_ERROR 2
#define VF_DEFAULT_MAX_RECORDS 1000000

typedef struct {
    uint64_t pc;
    uint64_t cr3;
} VfObservation;

typedef struct {
    uint64_t pc;
    uint8_t instruction_size;
} VfBlock;

static FILE *vf_output;
static GMutex vf_lock;
static GHashTable *vf_seen;
static GPtrArray *vf_blocks;
static struct qemu_plugin_register *vf_cr3_register;
static GByteArray *vf_cr3_value;
static GByteArray *vf_instruction_value;
static uint64_t vf_max_records = VF_DEFAULT_MAX_RECORDS;
static uint64_t vf_record_count;
static bool vf_overflow;
static bool vf_output_error;
static bool vf_register_error;
static bool vf_instruction_error;

static void vf_put_u16(uint8_t *output, uint16_t value)
{
    output[0] = value & 0xff;
    output[1] = value >> 8;
}

static void vf_put_u32(uint8_t *output, uint32_t value)
{
    for (unsigned int index = 0; index < 4; index++) {
        output[index] = (value >> (index * 8)) & 0xff;
    }
}

static void vf_put_u64(uint8_t *output, uint64_t value)
{
    for (unsigned int index = 0; index < 8; index++) {
        output[index] = (value >> (index * 8)) & 0xff;
    }
}

static bool vf_write(const uint8_t *data, size_t size)
{
    if (vf_output_error) {
        return false;
    }
    if (fwrite(data, 1, size, vf_output) != size) {
        if (!vf_output_error) {
            fprintf(stderr, "vulnFuzz coverage: output write failed\n");
        }
        vf_output_error = true;
        return false;
    }
    return true;
}

static void vf_write_header(void)
{
    uint8_t header[VF_HEADER_SIZE] = {0};
    memcpy(header, "VFCOV", 5);
    header[5] = VF_ABI_MAJOR;
    header[6] = VF_ABI_MINOR;
    vf_put_u16(header + 8, VF_HEADER_SIZE);
    vf_put_u32(header + 12, VF_RECORD_SIZE);
    vf_put_u64(header + 16, vf_max_records);
    vf_write(header, sizeof(header));
    if (fflush(vf_output) != 0) {
        vf_output_error = true;
    }
}

static void vf_write_record(uint8_t kind, uint64_t pc, uint64_t cr3,
                            const uint8_t *instruction, uint8_t instruction_size)
{
    uint8_t record[VF_RECORD_SIZE] = {0};
    record[0] = kind;
    record[1] = instruction_size;
    vf_put_u64(record + 8, pc);
    vf_put_u64(record + 16, cr3);
    if (instruction) {
        memcpy(record + 24, instruction, 16);
    }
    vf_write(record, sizeof(record));
}

static void vf_write_footer(void)
{
    uint8_t footer[VF_FOOTER_SIZE] = {0};
    memcpy(footer, "VFEND", 5);
    footer[5] = VF_ABI_MAJOR;
    footer[6] = VF_ABI_MINOR;
    footer[7] = (vf_overflow ? VF_FOOTER_OVERFLOW : 0) |
        ((vf_output_error || vf_register_error || vf_instruction_error) ? VF_FOOTER_IO_ERROR : 0);
    vf_put_u16(footer + 8, VF_FOOTER_SIZE);
    vf_put_u64(footer + 16, vf_record_count);
    vf_output_error = false;
    if (fwrite(footer, 1, sizeof(footer), vf_output) != VF_FOOTER_SIZE) {
        vf_output_error = true;
    }
    if (fflush(vf_output) != 0) {
        vf_output_error = true;
    }
}

static guint vf_observation_hash(gconstpointer value)
{
    const VfObservation *observation = value;
    uint64_t mixed = observation->pc ^ (observation->cr3 * G_GUINT64_CONSTANT(0x9e3779b97f4a7c15));
    mixed ^= mixed >> 30;
    mixed *= G_GUINT64_CONSTANT(0xbf58476d1ce4e5b9);
    mixed ^= mixed >> 27;
    return (guint)(mixed ^ (mixed >> 32));
}

static gboolean vf_observation_equal(gconstpointer left, gconstpointer right)
{
    const VfObservation *a = left;
    const VfObservation *b = right;
    return a->pc == b->pc && a->cr3 == b->cr3;
}

static bool vf_read_cr3(uint64_t *value)
{
    if (!vf_cr3_register) {
        if (!vf_register_error) {
            fprintf(stderr, "vulnFuzz coverage: CR3 register is unavailable\n");
        }
        vf_register_error = true;
        return false;
    }
    g_byte_array_set_size(vf_cr3_value, 0);
    int size = qemu_plugin_read_register(vf_cr3_register, vf_cr3_value);
    if (size != 8 || vf_cr3_value->len != 8) {
        if (!vf_register_error) {
            fprintf(stderr, "vulnFuzz coverage: CR3 register read failed: size=%d len=%u\n",
                    size, vf_cr3_value->len);
        }
        vf_register_error = true;
        return false;
    }
    *value = 0;
    for (unsigned int index = 0; index < 8; index++) {
        *value |= ((uint64_t)vf_cr3_value->data[index]) << (index * 8);
    }
    return true;
}

static bool vf_read_instruction(uint64_t pc, uint8_t size, uint8_t output[16])
{
    g_byte_array_set_size(vf_instruction_value, 0);
    if (!qemu_plugin_read_memory_vaddr(pc, vf_instruction_value, size) ||
        vf_instruction_value->len != size) {
        if (!vf_instruction_error) {
            fprintf(stderr,
                    "vulnFuzz coverage: instruction read failed: pc=%#llx size=%u len=%u\n",
                    (unsigned long long)pc, size, vf_instruction_value->len);
        }
        vf_instruction_error = true;
        return false;
    }
    memset(output, 0, 16);
    memcpy(output, vf_instruction_value->data, size);
    return true;
}

static void vf_block_execute(unsigned int vcpu_index, void *userdata)
{
    (void)vcpu_index;
    const VfBlock *block = userdata;
    g_mutex_lock(&vf_lock);
    uint64_t cr3;
    if (!vf_read_cr3(&cr3)) {
        g_mutex_unlock(&vf_lock);
        return;
    }
    VfObservation key = { .pc = block->pc, .cr3 = cr3 };
    if (!vf_output_error && !g_hash_table_contains(vf_seen, &key)) {
        if (vf_record_count >= vf_max_records) {
            if (!vf_overflow) {
                vf_overflow = true;
                vf_write_record(VF_RECORD_OVERFLOW, 0, 0, NULL, 0);
            }
        } else {
            uint8_t instruction[16];
            if (vf_read_instruction(block->pc, block->instruction_size, instruction)) {
                VfObservation *stored = g_new(VfObservation, 1);
                *stored = key;
                g_hash_table_add(vf_seen, stored);
                vf_record_count++;
                vf_write_record(VF_RECORD_EXECUTION, block->pc, cr3, instruction,
                                        block->instruction_size);
            }
        }
    }
    g_mutex_unlock(&vf_lock);
}

static void vf_translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    (void)id;
    if (qemu_plugin_tb_n_insns(tb) == 0) {
        return;
    }
    VfBlock *block = g_new(VfBlock, 1);
    block->pc = qemu_plugin_tb_vaddr(tb);
    block->instruction_size = (uint8_t)qemu_plugin_insn_size(
        qemu_plugin_tb_get_insn(tb, 0));
    g_ptr_array_add(vf_blocks, block);
    qemu_plugin_register_vcpu_tb_exec_cb(tb, vf_block_execute,
                                         QEMU_PLUGIN_CB_R_REGS, block);
}

static void vf_vcpu_init(qemu_plugin_id_t id, unsigned int vcpu_index)
{
    (void)id;
    (void)vcpu_index;
    GArray *registers = qemu_plugin_get_registers();
    for (guint index = 0; index < registers->len; index++) {
        qemu_plugin_reg_descriptor *descriptor =
            &g_array_index(registers, qemu_plugin_reg_descriptor, index);
        if (g_strcmp0(descriptor->name, "cr3") == 0) {
            vf_cr3_register = descriptor->handle;
            break;
        }
    }
    g_array_free(registers, TRUE);
}

static void vf_exit(qemu_plugin_id_t id, void *userdata)
{
    (void)id;
    (void)userdata;
    g_mutex_lock(&vf_lock);
    fprintf(stderr,
            "vulnFuzz coverage: records=%llu overflow=%d register_error=%d "
            "instruction_error=%d output_error=%d\n",
            (unsigned long long)vf_record_count, vf_overflow, vf_register_error,
            vf_instruction_error, vf_output_error);
    vf_write_footer();
    g_mutex_unlock(&vf_lock);
    fclose(vf_output);
    vf_output = NULL;
    g_hash_table_destroy(vf_seen);
    vf_seen = NULL;
    g_ptr_array_free(vf_blocks, TRUE);
    vf_blocks = NULL;
    g_byte_array_free(vf_cr3_value, TRUE);
    vf_cr3_value = NULL;
    g_byte_array_free(vf_instruction_value, TRUE);
    vf_instruction_value = NULL;
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv)
{
    (void)info;
    const char *output = NULL;
    for (int index = 0; index < argc; index++) {
        if (g_str_has_prefix(argv[index], "out=")) {
            output = argv[index] + 4;
        } else if (g_str_has_prefix(argv[index], "max_records=")) {
            const char *value = argv[index] + strlen("max_records=");
            gchar *end = NULL;
            errno = 0;
            vf_max_records = g_ascii_strtoull(value, &end, 10);
            if (errno != 0 || end == value || *end != '\0') {
                qemu_plugin_outs("vulnFuzz coverage: invalid max_records\n");
                return -1;
            }
        } else {
            qemu_plugin_outs("vulnFuzz coverage: unknown argument\n");
            return -1;
        }
    }
    if (!output || *output == '\0') {
        qemu_plugin_outs("vulnFuzz coverage: out is required\n");
        return -1;
    }
    vf_output = fopen(output, "wbx");
    if (!vf_output) {
        qemu_plugin_outs("vulnFuzz coverage: cannot create output\n");
        return -1;
    }
    vf_seen = g_hash_table_new_full(vf_observation_hash, vf_observation_equal,
                                    NULL, g_free);
    vf_blocks = g_ptr_array_new_with_free_func(g_free);
    vf_cr3_value = g_byte_array_new();
    vf_instruction_value = g_byte_array_new();
    g_mutex_init(&vf_lock);
    vf_write_header();
    if (vf_output_error) {
        fclose(vf_output);
        vf_output = NULL;
        return -1;
    }
    qemu_plugin_register_vcpu_init_cb(id, vf_vcpu_init);
    qemu_plugin_register_vcpu_tb_trans_cb(id, vf_translate);
    qemu_plugin_register_atexit_cb(id, vf_exit, NULL);
    return 0;
}
