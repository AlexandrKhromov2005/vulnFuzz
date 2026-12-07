#include <errno.h>
#include <glib.h>
#include <qemu-plugin.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

#define HEADER_SIZE 32
#define RECORD_SIZE 80
#define FOOTER_SIZE 24

typedef struct {
    uint64_t pc;
    uint8_t size;
} Insn;

static FILE *output;
static GMutex lock;
static GPtrArray *insns;
static struct qemu_plugin_register *cr3_register;
static struct qemu_plugin_register *rax_register;
static struct qemu_plugin_register *rdi_register;
static struct qemu_plugin_register *rsi_register;
static struct qemu_plugin_register *rdx_register;
static struct qemu_plugin_register *cs_register;
static GByteArray *read_buffer;
static GArray *pending_reads;
static uint64_t max_records = 100000;
static uint64_t max_memory = 50000;
static uint64_t record_count;
static uint64_t memory_count;
static uint64_t start_pc;
static uint64_t end_pc;
static uint64_t required_cr3;
static bool system_emulation;
static bool overflow;
static bool output_error;
static bool io_error;
static uint64_t syscall_entries;
static uint64_t stdin_entries;
static uint64_t syscall_returns;
static uint64_t stdin_returns;
static uint64_t missing_returns;
static bool memory_error_reported;
static gint pending_input;

typedef struct {
    uint64_t address;
    uint64_t count;
    uint64_t cr3;
    unsigned int vcpu_index;
    bool active;
} PendingRead;

static void put16(uint8_t *out, uint16_t value)
{
    out[0] = value;
    out[1] = value >> 8;
}
static void put32(uint8_t *out, uint32_t value)
{
    for (int i = 0; i < 4; i++) out[i] = value >> (i * 8);
}
static void put64(uint8_t *out, uint64_t value)
{
    for (int i = 0; i < 8; i++) out[i] = value >> (i * 8);
}
static bool write_bytes(const void *data, size_t size)
{
    if (output_error) return false;
    if (fwrite(data, 1, size, output) != size) {
        output_error = true;
        return false;
    }
    return true;
}
static void write_overflow(void)
{
    uint8_t record[RECORD_SIZE] = {0};
    if (overflow) return;
    overflow = true;
    record[0] = 4;
    write_bytes(record, sizeof(record));
}
static void emit(uint8_t kind, uint8_t access, const Insn *insn, uint64_t cr3,
                 uint64_t address, uint64_t size, const uint8_t value[16],
                 const uint8_t instruction[16], bool memory)
{
    if (output_error) return;
    if (record_count >= max_records || (memory && memory_count >= max_memory)) {
        write_overflow();
        return;
    }
    uint8_t record[RECORD_SIZE] = {0};
    record[0] = kind;
    record[1] = access;
    record[2] = insn->size;
    put64(record + 8, insn->pc);
    put64(record + 16, cr3);
    put64(record + 24, address);
    put64(record + 32, size);
    if (value) memcpy(record + 40, value, 16);
    if (instruction) memcpy(record + 56, instruction, insn->size);
    if (write_bytes(record, sizeof(record))) {
        record_count++;
        if (memory) memory_count++;
    }
}
static void emit_input(uint64_t address, uint64_t size, uint64_t cr3)
{
    if (output_error) return;
    if (record_count >= max_records) {
        write_overflow();
        return;
    }
    uint8_t record[RECORD_SIZE] = {0};
    record[0] = 5;
    put64(record + 16, cr3);
    put64(record + 24, address);
    put64(record + 32, size);
    if (write_bytes(record, sizeof(record))) record_count++;
}
static PendingRead *pending_read(unsigned int vcpu_index, uint64_t cr3)
{
    PendingRead *inactive = NULL;
    for (guint i = 0; i < pending_reads->len; i++) {
        PendingRead *pending = &g_array_index(pending_reads, PendingRead, i);
        if (pending->vcpu_index == vcpu_index && pending->cr3 == cr3) return pending;
        if (!pending->active && !inactive) inactive = pending;
    }
    if (inactive) {
        inactive->vcpu_index = vcpu_index;
        inactive->cr3 = cr3;
        return inactive;
    }
    if (pending_reads->len >= 1024) {
        io_error = true;
        return NULL;
    }
    PendingRead empty = {.vcpu_index = vcpu_index, .cr3 = cr3};
    g_array_append_val(pending_reads, empty);
    return &g_array_index(pending_reads, PendingRead, pending_reads->len - 1);
}
static void syscall_enter(qemu_plugin_id_t id, unsigned int vcpu_index, int64_t num,
                          uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                          uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8)
{
    (void)id; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8;
    g_mutex_lock(&lock);
    PendingRead *pending = pending_read(vcpu_index, 0);
    if (!pending) { g_mutex_unlock(&lock); return; }
    pending->active = num == 0 && a1 == 0 && a3 != 0;
    pending->address = a2;
    pending->count = a3;
    g_mutex_unlock(&lock);
}
static void syscall_return(qemu_plugin_id_t id, unsigned int vcpu_index,
                           int64_t num, int64_t ret)
{
    (void)id;
    g_mutex_lock(&lock);
    PendingRead *pending = pending_read(vcpu_index, 0);
    if (!pending) { g_mutex_unlock(&lock); return; }
    if (pending->active && num == 0) {
        pending->active = false;
        if (ret > 0 && (uint64_t)ret <= pending->count) {
            emit_input(pending->address, (uint64_t)ret, 0);
        } else if (ret > 0) {
            io_error = true;
        }
    }
    g_mutex_unlock(&lock);
}
static bool read_u64_register(struct qemu_plugin_register *reg, uint64_t *value)
{
    if (!reg) { io_error = true; return false; }
    g_byte_array_set_size(read_buffer, 0);
    int size = qemu_plugin_read_register(reg, read_buffer);
    if (size <= 0 || size > 8 || read_buffer->len != (guint)size) {
        if (!io_error) {
            fprintf(stderr, "vulnFuzz trace: register read failed size=%d len=%u\n",
                    size, read_buffer->len);
        }
        io_error = true;
        return false;
    }
    *value = 0;
    for (int i = 0; i < size; i++) *value |= (uint64_t)read_buffer->data[i] << (i * 8);
    return true;
}
static bool read_cr3(uint64_t *value)
{
    if (!system_emulation) { *value = 0; return true; }
    return read_u64_register(cr3_register, value);
}
static bool read_vaddr(uint64_t address, uint8_t size, uint8_t *value)
{
    g_byte_array_set_size(read_buffer, 0);
    if (!qemu_plugin_read_memory_vaddr(address, read_buffer, size) || read_buffer->len != size) {
        if (!memory_error_reported) {
            fprintf(stderr, "vulnFuzz trace: memory read failed address=%#llx size=%u len=%u\n",
                    (unsigned long long)address, size, read_buffer->len);
            memory_error_reported = true;
        }
        io_error = true;
        return false;
    }
    memcpy(value, read_buffer->data, size);
    return true;
}
static void system_syscall_enter(unsigned int vcpu_index, void *userdata)
{
    (void)userdata;
    g_mutex_lock(&lock);
    syscall_entries++;
    uint64_t cr3, number, fd, address, count;
    if (read_cr3(&cr3) && (!required_cr3 || cr3 == required_cr3) &&
        read_u64_register(rax_register, &number) &&
        read_u64_register(rdi_register, &fd) &&
        read_u64_register(rsi_register, &address) &&
        read_u64_register(rdx_register, &count)) {
        PendingRead *pending = pending_read(vcpu_index, cr3);
        if (!pending) { g_mutex_unlock(&lock); return; }
        if (pending->active) io_error = true;
        pending->active = false;
        if (number == 0 && fd == 0 && count != 0) {
            stdin_entries++;
            pending->active = true;
            pending->address = address;
            pending->count = count;
            g_atomic_int_set(&pending_input, 1);
        }
    }
    g_mutex_unlock(&lock);
}
static void system_tb_execute(unsigned int vcpu_index, void *userdata)
{
    (void)userdata;
    if (!g_atomic_int_get(&pending_input)) return;
    g_mutex_lock(&lock);
    uint64_t cs, cr3, result;
    if (read_u64_register(cs_register, &cs) && (cs & 3) == 3 &&
        read_cr3(&cr3) && (!required_cr3 || cr3 == required_cr3)) {
        PendingRead *pending = pending_read(vcpu_index, cr3);
        if (!pending) { g_mutex_unlock(&lock); return; }
        if (pending->active) {
            syscall_returns++;
            if (read_u64_register(rax_register, &result)) {
                stdin_returns++;
                pending->active = false;
                int64_t signed_result = (int64_t)result;
                if (signed_result > 0 && (uint64_t)signed_result <= pending->count) {
                    emit_input(pending->address, (uint64_t)signed_result, cr3);
                } else if (signed_result > 0) {
                    io_error = true;
                }
            }
        }
    }
    bool active = false;
    for (guint i = 0; i < pending_reads->len; i++) {
        PendingRead *pending = &g_array_index(pending_reads, PendingRead, i);
        if (pending->active) { active = true; break; }
    }
    g_atomic_int_set(&pending_input, active);
    g_mutex_unlock(&lock);
}
static void instruction_exec(unsigned int vcpu_index, void *userdata)
{
    (void)vcpu_index;
    Insn *insn = userdata;
    g_mutex_lock(&lock);
    uint64_t cr3;
    if (read_cr3(&cr3) && (!required_cr3 || cr3 == required_cr3) && !output_error) {
        uint8_t instruction[16] = {0};
        if (read_vaddr(insn->pc, insn->size, instruction)) {
            emit(1, 0, insn, cr3, 0, 0, NULL, instruction, false);
        }
    }
    g_mutex_unlock(&lock);
}
static void memory_exec(unsigned int vcpu_index, qemu_plugin_meminfo_t info,
                        uint64_t vaddr, void *userdata)
{
    (void)vcpu_index;
    Insn *insn = userdata;
    unsigned int shift = qemu_plugin_mem_size_shift(info);
    uint64_t size = shift >= 63 ? UINT64_MAX : (uint64_t)1 << shift;
    g_mutex_lock(&lock);
    uint64_t cr3;
    if (read_cr3(&cr3) && (!required_cr3 || cr3 == required_cr3) && !output_error) {
        uint8_t instruction[16] = {0};
        if (read_vaddr(insn->pc, insn->size, instruction)) {
            if (size == 0 || size > 16) {
                emit(3, 0, insn, cr3, size, 0, NULL, instruction, true);
            } else {
                uint8_t value[16] = {0};
                bool store = qemu_plugin_mem_is_store(info);
                if (store || read_vaddr(vaddr, size, value)) {
                    emit(2, store ? 2 : 1, insn, cr3, vaddr, size, value, instruction, true);
                }
            }
        }
    }
    g_mutex_unlock(&lock);
}
static void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb)
{
    (void)id;
    if (system_emulation) {
        qemu_plugin_register_vcpu_tb_exec_cb(tb, system_tb_execute,
                                             QEMU_PLUGIN_CB_R_REGS, NULL);
    }
    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t pc = qemu_plugin_insn_vaddr(insn);
        uint8_t opcode[2] = {0};
        bool syscall = system_emulation && qemu_plugin_insn_size(insn) >= 2 &&
            qemu_plugin_insn_data(insn, opcode, sizeof(opcode)) == sizeof(opcode) &&
            opcode[0] == 0x0f && opcode[1] == 0x05;
        bool in_window = pc >= start_pc && pc < end_pc;
        if (!in_window && !syscall) continue;
        Insn *stored = g_new0(Insn, 1);
        stored->pc = pc;
        stored->size = qemu_plugin_insn_size(insn);
        g_ptr_array_add(insns, stored);
        if (syscall) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, system_syscall_enter,
                                                   QEMU_PLUGIN_CB_R_REGS, stored);
        }
        if (in_window) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, instruction_exec,
                                                   QEMU_PLUGIN_CB_R_REGS, stored);
            qemu_plugin_register_vcpu_mem_cb(insn, memory_exec, QEMU_PLUGIN_CB_R_REGS,
                                             QEMU_PLUGIN_MEM_RW, stored);
        }
    }
}
static void vcpu_init(qemu_plugin_id_t id, unsigned int vcpu_index)
{
    (void)id; (void)vcpu_index;
    if (!system_emulation) return;
    GArray *registers = qemu_plugin_get_registers();
    for (guint i = 0; i < registers->len; i++) {
        qemu_plugin_reg_descriptor *desc = &g_array_index(registers, qemu_plugin_reg_descriptor, i);
        if (g_strcmp0(desc->name, "cr3") == 0) cr3_register = desc->handle;
        if (g_strcmp0(desc->name, "rax") == 0) rax_register = desc->handle;
        if (g_strcmp0(desc->name, "rdi") == 0) rdi_register = desc->handle;
        if (g_strcmp0(desc->name, "rsi") == 0) rsi_register = desc->handle;
        if (g_strcmp0(desc->name, "rdx") == 0) rdx_register = desc->handle;
        if (g_strcmp0(desc->name, "cs") == 0) cs_register = desc->handle;
    }
    g_array_free(registers, TRUE);
    fprintf(stderr, "vulnFuzz trace: registers cr3=%d rax=%d rdi=%d rsi=%d rdx=%d cs=%d\n",
            !!cr3_register, !!rax_register, !!rdi_register, !!rsi_register, !!rdx_register,
            !!cs_register);
}
static void plugin_exit(qemu_plugin_id_t id, void *userdata)
{
    (void)id; (void)userdata;
    g_mutex_lock(&lock);
    missing_returns = 0;
    for (guint i = 0; i < pending_reads->len; i++) {
        PendingRead *pending = &g_array_index(pending_reads, PendingRead, i);
        if (pending->active) missing_returns++;
    }
    if (missing_returns) io_error = true;
    fprintf(stderr,
            "vulnFuzz trace: syscall_entries=%llu stdin_entries=%llu syscall_returns=%llu "
            "stdin_returns=%llu missing_returns=%llu records=%llu io_error=%d\n",
            (unsigned long long)syscall_entries, (unsigned long long)stdin_entries,
            (unsigned long long)syscall_returns, (unsigned long long)stdin_returns,
            (unsigned long long)missing_returns, (unsigned long long)record_count, io_error);
    uint8_t footer[FOOTER_SIZE] = {0};
    memcpy(footer, "VFTEN", 5);
    footer[5] = 1;
    footer[7] = (overflow ? 1 : 0) | ((output_error || io_error) ? 2 : 0);
    put16(footer + 8, FOOTER_SIZE);
    put64(footer + 16, record_count);
    output_error = false;
    write_bytes(footer, sizeof(footer));
    fflush(output);
    fclose(output);
    output = NULL;
    g_ptr_array_free(insns, TRUE);
    g_array_free(pending_reads, TRUE);
    g_byte_array_free(read_buffer, TRUE);
    g_mutex_unlock(&lock);
}
static bool parse_u64(const char *text, uint64_t *value)
{
    gchar *end = NULL;
    errno = 0;
    uint64_t parsed = g_ascii_strtoull(text, &end, 0);
    if (errno || end == text || *end) return false;
    *value = parsed;
    return true;
}
QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id,
                                           const qemu_info_t *info,
                                           int argc, char **argv)
{
    system_emulation = info->system_emulation;
    const char *path = NULL;
    bool have_start = false, have_end = false, have_cr3 = false;
    for (int i = 0; i < argc; i++) {
        if (g_str_has_prefix(argv[i], "out=")) path = argv[i] + 4;
        else if (g_str_has_prefix(argv[i], "start=")) have_start = parse_u64(argv[i] + 6, &start_pc);
        else if (g_str_has_prefix(argv[i], "end=")) have_end = parse_u64(argv[i] + 4, &end_pc);
        else if (g_str_has_prefix(argv[i], "cr3=")) have_cr3 = parse_u64(argv[i] + 4, &required_cr3);
        else if (g_str_has_prefix(argv[i], "max_records=")) {
            if (!parse_u64(argv[i] + 12, &max_records)) return -1;
        } else if (g_str_has_prefix(argv[i], "max_memory=")) {
            if (!parse_u64(argv[i] + 11, &max_memory)) return -1;
        } else return -1;
        if ((g_str_has_prefix(argv[i], "start=") && !have_start) ||
            (g_str_has_prefix(argv[i], "end=") && !have_end) ||
            (g_str_has_prefix(argv[i], "cr3=") && !have_cr3)) return -1;
    }
    if (!path || !*path || !have_start || !have_end || !have_cr3 ||
        (!system_emulation && required_cr3) ||
        start_pc >= end_pc || end_pc - start_pc > 64 * 1024 * 1024 ||
        !max_records || !max_memory) {
        qemu_plugin_outs("vulnFuzz trace requires out,start,end,cr3 and positive limits within a 64MiB window; system cr3=0 selects all address spaces and user cr3 must be zero\n");
        return -1;
    }
    output = fopen(path, "wbx");
    if (!output) return -1;
    insns = g_ptr_array_new_with_free_func(g_free);
    read_buffer = g_byte_array_new();
    pending_reads = g_array_new(FALSE, TRUE, sizeof(PendingRead));
    g_mutex_init(&lock);
    uint8_t header[HEADER_SIZE] = {0};
    memcpy(header, "VFTRC", 5);
    header[5] = 1;
    header[6] = system_emulation ? 0 : 1;
    put16(header + 8, HEADER_SIZE);
    put32(header + 12, RECORD_SIZE);
    put64(header + 16, max_records);
    if (!write_bytes(header, sizeof(header))) return -1;
    qemu_plugin_register_vcpu_init_cb(id, vcpu_init);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate);
    if (!system_emulation) {
        qemu_plugin_register_vcpu_syscall_cb(id, syscall_enter);
        qemu_plugin_register_vcpu_syscall_ret_cb(id, syscall_return);
    }
    qemu_plugin_register_atexit_cb(id, plugin_exit, NULL);
    return 0;
}
