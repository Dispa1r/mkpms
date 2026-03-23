/*
 * wxshadow_client - W^X Shadow Memory Client Tool
 *
 * Usage:
 *   wxshadow_client -p <pid> -a <addr>              # Set breakpoint
 *   wxshadow_client -p <pid> -a <addr> -r x0=1     # Set bp with reg mod
 *   wxshadow_client -p <pid> -a <addr> -d          # Delete breakpoint at addr
 *   wxshadow_client -p <pid> -d                    # Delete ALL breakpoints
 *   wxshadow_client -p <pid> -b <lib> -o <offset>  # Use lib+offset
 *   wxshadow_client -p <pid> -m                    # Show maps
 *   wxshadow_client -p <pid> --release             # Release ALL shadows
 *
 * Copyright (C) 2024
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <getopt.h>
#include <ctype.h>
#include <sys/types.h>
#if defined(__APPLE__)
#include <sys/wait.h>
#else
#include <sys/prctl.h>
#endif

/* prctl options for wxshadow */
#define PR_WXSHADOW_SET_BP      0x57580001
#define PR_WXSHADOW_SET_REG     0x57580002
#define PR_WXSHADOW_DEL_BP      0x57580003
#define PR_WXSHADOW_PATCH       0x57580006
#define PR_WXSHADOW_RELEASE     0x57580008
#define PR_WXSHADOW_SET_OFFSETS 0x57580009

#define WXSHADOW_OFFSET_SYNC_MAGIC   0x57584254U
#define WXSHADOW_OFFSET_VALID_VM_MM  (1U << 0)
#define WXSHADOW_OFFSET_VALID_MM_PGD (1U << 1)

#define WXSHADOW_DEFAULT_BTF_PATH "/sys/kernel/btf/vmlinux"

#define MAX_REG_MODS 4

struct wxshadow_offset_sync {
    uint32_t magic;
    uint16_t size;
    uint16_t flags;
    int16_t vm_area_vm_mm_offset;
    int16_t mm_struct_pgd_offset;
    int16_t reserved0;
    int16_t reserved1;
};

enum btf_sync_mode {
    BTF_SYNC_AUTO = 0,
    BTF_SYNC_FORCE,
    BTF_SYNC_DISABLED,
};

struct reg_mod {
    int reg_idx;
    unsigned long value;
};

#if defined(__APPLE__)
static void print_host_usage(const char *prog)
{
    printf("wxshadow_client - macOS adb wrapper for Android wxshadow_client\n\n");
    printf("Usage:\n");
    printf("  %s <args passed to device-side wxshadow_client>\n", prog);
    printf("\nExamples:\n");
    printf("  %s -p 1234 -m\n", prog);
    printf("  %s -p 1234 -a 0x7b5c001234\n", prog);
    printf("  %s -p 1234 -a 0x7b5c001234 --patch d503201f\n", prog);
    printf("\nEnvironment:\n");
    printf("  WXSHADOW_REMOTE_CLIENT   Device path, default /data/local/tmp/wxshadow_client\n");
    printf("  WXSHADOW_ADB_SERIAL      Optional adb serial for multi-device setups\n");
}

static int run_remote_client(int argc, char *argv[])
{
    const char *remote_client = getenv("WXSHADOW_REMOTE_CLIENT");
    const char *serial = getenv("WXSHADOW_ADB_SERIAL");
    int extra = serial ? 4 : 2;
    char **cmd_argv = calloc((size_t)argc + (size_t)extra + 1, sizeof(char *));
    pid_t child;
    int status;
    int idx = 0;

    if (!cmd_argv) {
        perror("calloc");
        return 1;
    }

    if (argc < 2) {
        print_host_usage(argv[0]);
        free(cmd_argv);
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_host_usage(argv[0]);
            free(cmd_argv);
            return 0;
        }
    }

    if (!remote_client || remote_client[0] == '\0')
        remote_client = "/data/local/tmp/wxshadow_client";

    cmd_argv[idx++] = "adb";
    if (serial && serial[0] != '\0') {
        cmd_argv[idx++] = "-s";
        cmd_argv[idx++] = (char *)serial;
    }
    cmd_argv[idx++] = "shell";
    cmd_argv[idx++] = (char *)remote_client;
    for (int i = 1; i < argc; i++)
        cmd_argv[idx++] = argv[i];
    cmd_argv[idx] = NULL;

    child = fork();
    if (child < 0) {
        perror("fork");
        free(cmd_argv);
        return 1;
    }

    if (child == 0) {
        execvp("adb", cmd_argv);
        perror("execvp adb");
        _exit(127);
    }

    free(cmd_argv);

    if (waitpid(child, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }

    if (WIFEXITED(status))
        return WEXITSTATUS(status);

    if (WIFSIGNALED(status)) {
        fprintf(stderr, "adb shell terminated by signal %d\n", WTERMSIG(status));
        return 1;
    }

    return 1;
}
#endif

#if !defined(__APPLE__)
static void print_usage(const char *prog) {
    printf("wxshadow_client - W^X Shadow Memory Client\n\n");
    printf("Usage:\n");
    printf("  %s -p <pid> -a <addr>                 Set breakpoint\n", prog);
    printf("  %s -p <pid> -a <addr> -r x0=<val>     Set bp with register modification\n", prog);
    printf("  %s -p <pid> -a <addr> -d              Delete breakpoint at addr\n", prog);
    printf("  %s -p <pid> -d                        Delete ALL breakpoints\n", prog);
    printf("  %s -p <pid> -b <lib> -o <offset>      Use library + offset\n", prog);
    printf("  %s -p <pid> -m                        Show executable maps\n", prog);
    printf("  %s -p <pid> -a <addr> --patch <hex>   Patch shadow page\n", prog);
    printf("  %s -p <pid> -a <addr> --release       Release modification at addr\n", prog);
    printf("  %s -p <pid> --release                 Release ALL shadows\n", prog);
    printf("  %s --btf-sync                         Force BTF offset sync before action\n", prog);
    printf("\nOptions:\n");
    printf("  -p, --pid <pid>       Target process ID (0 for self)\n");
    printf("  -a, --addr <addr>     Virtual address (hex, optional for -d/--release)\n");
    printf("  -b, --base <lib>      Library name to find base address\n");
    printf("  -o, --offset <off>    Offset from library base (hex)\n");
    printf("  -r, --reg <reg>=<val> Register modification (can use multiple times)\n");
    printf("                        reg: x0-x30 or sp\n");
    printf("  -d, --delete          Delete breakpoint (all if no addr specified)\n");
    printf("  -m, --maps            Show executable memory regions\n");
    printf("  --patch <hex>         Patch shadow page with hex data (e.g. d503201f)\n");
    printf("  --release             Release modification at addr (all if no addr specified)\n");
    printf("  --btf-sync            Force BTF parsing + offset sync before action\n");
    printf("  --no-btf-sync         Disable automatic BTF sync attempt\n");
    printf("  --btf-file <path>     Override BTF path (default %s)\n", WXSHADOW_DEFAULT_BTF_PATH);
    printf("  -h, --help            Show this help\n");
    printf("\nExamples:\n");
    printf("  %s -p 1234 -a 0x7b5c001234\n", prog);
    printf("  %s -p 1234 -b libc.so -o 0x12345 -r x0=0\n", prog);
    printf("  %s -p 1234 -a 0x7b5c001234 -r x0=1 -r x1=0x100\n", prog);
    printf("  %s -p 1234 -m\n", prog);
    printf("  %s -p 1234 -a 0x7b5c001234 --patch d503201f\n", prog);
    printf("  %s -p 1234 -a 0x7b5c001234 --release\n", prog);
    printf("  %s -p 1234 -d                          # delete all BPs\n", prog);
    printf("  %s -p 1234 --release                   # release all shadows\n", prog);
}

static pid_t target_pid(pid_t pid)
{
    return pid ? pid : getpid();
}

static FILE *open_maps_file(pid_t pid)
{
    char path[256];

    if (pid == 0)
        snprintf(path, sizeof(path), "/proc/self/maps");
    else
        snprintf(path, sizeof(path), "/proc/%d/maps", pid);

    return fopen(path, "r");
}

static int run_wxshadow_prctl(const char *name, int option, pid_t pid,
                              unsigned long addr, unsigned long arg4,
                              unsigned long arg5)
{
    int ret = prctl(option, pid, addr, arg4, arg5);

    if (ret < 0) {
        fprintf(stderr, "prctl(%s) failed: %s (errno=%d)\n",
                name, strerror(errno), errno);
        return -1;
    }

    return 0;
}

static int run_wxshadow_prctl_raw(const char *name, int option,
                                  unsigned long arg2, unsigned long arg3,
                                  unsigned long arg4, unsigned long arg5)
{
    int ret = prctl(option, arg2, arg3, arg4, arg5);

    if (ret < 0) {
        fprintf(stderr, "prctl(%s) failed: %s (errno=%d)\n",
                name, strerror(errno), errno);
        return -1;
    }

    return 0;
}

struct btf_blob {
    unsigned char *data;
    size_t size;
};

struct btf_header_disk {
    uint16_t magic;
    uint8_t version;
    uint8_t flags;
    uint32_t hdr_len;
    uint32_t type_off;
    uint32_t type_len;
    uint32_t str_off;
    uint32_t str_len;
};

struct btf_type_disk {
    uint32_t name_off;
    uint32_t info;
    uint32_t size_type;
};

struct btf_member_disk {
    uint32_t name_off;
    uint32_t type;
    uint32_t offset;
};

#define BTF_MAGIC           0xeb9f
#define BTF_KIND_INT        1
#define BTF_KIND_PTR        2
#define BTF_KIND_ARRAY      3
#define BTF_KIND_STRUCT     4
#define BTF_KIND_UNION      5
#define BTF_KIND_ENUM       6
#define BTF_KIND_FWD        7
#define BTF_KIND_TYPEDEF    8
#define BTF_KIND_VOLATILE   9
#define BTF_KIND_CONST      10
#define BTF_KIND_RESTRICT   11
#define BTF_KIND_FUNC       12
#define BTF_KIND_FUNC_PROTO 13
#define BTF_KIND_VAR        14
#define BTF_KIND_DATASEC    15
#define BTF_KIND_FLOAT      16
#define BTF_KIND_DECL_TAG   17
#define BTF_KIND_TYPE_TAG   18
#define BTF_KIND_ENUM64     19

static int read_stream_all(FILE *fp, struct btf_blob *blob)
{
    unsigned char *buf = NULL;
    size_t cap = 0;
    size_t len = 0;

    while (!feof(fp)) {
        size_t n;

        if (len == cap) {
            size_t new_cap = cap ? cap * 2 : (1U << 20);
            unsigned char *tmp = realloc(buf, new_cap);
            if (!tmp) {
                free(buf);
                return -1;
            }
            buf = tmp;
            cap = new_cap;
        }

        n = fread(buf + len, 1, cap - len, fp);
        len += n;
        if (ferror(fp)) {
            free(buf);
            return -1;
        }
    }

    blob->data = buf;
    blob->size = len;
    return 0;
}

static int load_file_blob(const char *path, struct btf_blob *blob)
{
    FILE *fp = fopen(path, "rb");
    int rc;

    if (!fp)
        return -1;

    rc = read_stream_all(fp, blob);
    fclose(fp);
    return rc;
}

static int load_default_btf_via_su(struct btf_blob *blob)
{
    FILE *fp = popen("su -c 'cat " WXSHADOW_DEFAULT_BTF_PATH "'", "r");
    int rc;

    if (!fp)
        return -1;

    rc = read_stream_all(fp, blob);
    if (pclose(fp) != 0 && rc == 0) {
        free(blob->data);
        blob->data = NULL;
        blob->size = 0;
        return -1;
    }

    return rc;
}

static const char *btf_get_string(const unsigned char *strs, size_t strs_len,
                                  uint32_t off)
{
    size_t i;

    if (off >= strs_len)
        return NULL;

    for (i = off; i < strs_len; i++) {
        if (strs[i] == '\0')
            return (const char *)(strs + off);
    }

    return NULL;
}

static size_t btf_extra_len(uint32_t kind, uint32_t vlen)
{
    switch (kind) {
    case BTF_KIND_INT:
        return 4;
    case BTF_KIND_PTR:
    case BTF_KIND_FWD:
    case BTF_KIND_TYPEDEF:
    case BTF_KIND_VOLATILE:
    case BTF_KIND_CONST:
    case BTF_KIND_RESTRICT:
    case BTF_KIND_FUNC:
    case BTF_KIND_FLOAT:
    case BTF_KIND_TYPE_TAG:
        return 0;
    case BTF_KIND_ARRAY:
        return 12;
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION:
        return (size_t)vlen * sizeof(struct btf_member_disk);
    case BTF_KIND_ENUM:
        return (size_t)vlen * 8;
    case BTF_KIND_FUNC_PROTO:
        return (size_t)vlen * 8;
    case BTF_KIND_VAR:
        return 4;
    case BTF_KIND_DATASEC:
        return (size_t)vlen * 12;
    case BTF_KIND_DECL_TAG:
        return 4;
    case BTF_KIND_ENUM64:
        return (size_t)vlen * 12;
    default:
        return (size_t)-1;
    }
}

static int btf_find_struct_member_offset(const struct btf_blob *blob,
                                         const char *struct_name,
                                         const char *member_name,
                                         int *out_off)
{
    struct btf_header_disk hdr;
    const unsigned char *base = blob->data;
    const unsigned char *types;
    const unsigned char *strs;
    size_t types_len;
    size_t strs_len;
    size_t off = 0;

    if (!blob || !blob->data || blob->size < sizeof(hdr))
        return -1;

    memcpy(&hdr, base, sizeof(hdr));
    if (hdr.magic != BTF_MAGIC)
        return -1;
    if ((size_t)hdr.hdr_len + hdr.type_off + hdr.type_len > blob->size)
        return -1;
    if ((size_t)hdr.hdr_len + hdr.str_off + hdr.str_len > blob->size)
        return -1;

    types = base + hdr.hdr_len + hdr.type_off;
    strs = base + hdr.hdr_len + hdr.str_off;
    types_len = hdr.type_len;
    strs_len = hdr.str_len;

    while (off + sizeof(struct btf_type_disk) <= types_len) {
        struct btf_type_disk t;
        uint32_t kind;
        uint32_t vlen;
        size_t extra_len;

        memcpy(&t, types + off, sizeof(t));
        kind = (t.info >> 24) & 0x1f;
        vlen = t.info & 0xffff;
        extra_len = btf_extra_len(kind, vlen);
        if (extra_len == (size_t)-1)
            return -1;
        if (off + sizeof(t) + extra_len > types_len)
            return -1;

        if (kind == BTF_KIND_STRUCT || kind == BTF_KIND_UNION) {
            const char *name = btf_get_string(strs, strs_len, t.name_off);

            if (name && strcmp(name, struct_name) == 0) {
                const unsigned char *members = types + off + sizeof(t);
                uint32_t i;

                for (i = 0; i < vlen; i++) {
                    struct btf_member_disk m;
                    const char *mname;

                    memcpy(&m, members + i * sizeof(m), sizeof(m));
                    mname = btf_get_string(strs, strs_len, m.name_off);
                    if (mname && strcmp(mname, member_name) == 0) {
                        *out_off = (int)(m.offset / 8);
                        return 0;
                    }
                }

                return -1;
            }
        }

        off += sizeof(t) + extra_len;
    }

    return -1;
}

static int sync_offsets_from_btf(enum btf_sync_mode mode, const char *btf_path)
{
    struct btf_blob blob = {0};
    struct wxshadow_offset_sync cfg;
    int vm_mm_off = -1;
    int pgd_off = -1;
    int loaded = 0;

    if (mode == BTF_SYNC_DISABLED)
        return 0;

    if (!btf_path || btf_path[0] == '\0')
        btf_path = WXSHADOW_DEFAULT_BTF_PATH;

    if (load_file_blob(btf_path, &blob) == 0) {
        loaded = 1;
    } else if (strcmp(btf_path, WXSHADOW_DEFAULT_BTF_PATH) == 0 &&
               load_default_btf_via_su(&blob) == 0) {
        loaded = 1;
    }

    if (!loaded) {
        if (mode == BTF_SYNC_FORCE) {
            fprintf(stderr, "Failed to read BTF from %s (direct or via su)\n",
                    btf_path);
            return -1;
        }
        return 0;
    }

    if (btf_find_struct_member_offset(&blob, "vm_area_struct", "vm_mm",
                                      &vm_mm_off) < 0 ||
        btf_find_struct_member_offset(&blob, "mm_struct", "pgd",
                                      &pgd_off) < 0) {
        free(blob.data);
        if (mode == BTF_SYNC_FORCE) {
            fprintf(stderr, "Failed to parse required offsets from BTF: %s\n",
                    btf_path);
            return -1;
        }
        return 0;
    }

    free(blob.data);

    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = WXSHADOW_OFFSET_SYNC_MAGIC;
    cfg.size = sizeof(cfg);
    cfg.flags = WXSHADOW_OFFSET_VALID_VM_MM | WXSHADOW_OFFSET_VALID_MM_PGD;
    cfg.vm_area_vm_mm_offset = (int16_t)vm_mm_off;
    cfg.mm_struct_pgd_offset = (int16_t)pgd_off;

    if (run_wxshadow_prctl_raw("SET_OFFSETS", PR_WXSHADOW_SET_OFFSETS,
                               (unsigned long)&cfg, 0, 0, 0) < 0)
        return -1;

    printf("BTF synced offsets: vm_area_struct.vm_mm=0x%x, mm_struct.pgd=0x%x\n",
           vm_mm_off, pgd_off);
    return 0;
}

/* Parse register name to index */
static int parse_reg_name(const char *name) {
    if (strcasecmp(name, "sp") == 0)
        return 31;

    if (tolower(name[0]) == 'x') {
        int idx = atoi(name + 1);
        if (idx >= 0 && idx <= 30)
            return idx;
    }

    return -1;
}

/* Parse register modification string like "x0=123" */
static int parse_reg_mod(const char *str, struct reg_mod *mod) {
    char reg_name[16];
    char *eq = strchr(str, '=');

    if (!eq || eq == str)
        return -1;

    size_t name_len = eq - str;
    if (name_len >= sizeof(reg_name))
        return -1;

    strncpy(reg_name, str, name_len);
    reg_name[name_len] = '\0';

    mod->reg_idx = parse_reg_name(reg_name);
    if (mod->reg_idx < 0)
        return -1;

    mod->value = strtoull(eq + 1, NULL, 0);
    return 0;
}

/* Find library base address in /proc/pid/maps */
static unsigned long find_lib_base(pid_t pid, const char *lib_name) {
    char line[512];
    FILE *fp;

    fp = open_maps_file(pid);
    if (!fp) {
        perror("fopen maps");
        return 0;
    }

    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, lib_name)) {
            unsigned long start;
            if (sscanf(line, "%lx-", &start) == 1) {
                /* Check if it's executable */
                if (strstr(line, "r-xp") || strstr(line, "r--p")) {
                    fclose(fp);
                    return start;
                }
            }
        }
    }

    fclose(fp);
    return 0;
}

/* Show executable memory regions */
static void show_maps(pid_t pid) {
    char line[512];
    FILE *fp;

    fp = open_maps_file(pid);
    if (!fp) {
        perror("fopen maps");
        return;
    }

    printf("Executable regions for pid %d:\n", target_pid(pid));
    printf("%-18s %-18s %-5s %s\n", "Start", "End", "Perm", "Name");
    printf("------------------------------------------------------------------\n");

    while (fgets(line, sizeof(line), fp)) {
        unsigned long start, end;
        char perms[8];
        char *name;

        if (sscanf(line, "%lx-%lx %4s", &start, &end, perms) < 3)
            continue;

        /* Only show executable regions */
        if (perms[2] != 'x')
            continue;

        /* Find name (last field) */
        name = strrchr(line, ' ');
        if (name) {
            name++;
            /* Remove newline */
            char *nl = strchr(name, '\n');
            if (nl) *nl = '\0';
        } else {
            name = "";
        }

        printf("0x%016lx 0x%016lx %-5s %s\n", start, end, perms, name);
    }

    fclose(fp);
}

/* Set breakpoint via prctl */
static int set_breakpoint(pid_t pid, unsigned long addr) {
    if (run_wxshadow_prctl("SET_BP", PR_WXSHADOW_SET_BP, pid, addr, 0, 0) < 0)
        return -1;

    printf("Breakpoint set at 0x%lx for pid %d\n", addr, target_pid(pid));
    return 0;
}

/* Set register modification via prctl */
static int set_reg_mod(pid_t pid, unsigned long addr, int reg_idx, unsigned long value) {
    if (run_wxshadow_prctl("SET_REG", PR_WXSHADOW_SET_REG, pid, addr,
                           reg_idx, value) < 0) {
        return -1;
    }

    if (reg_idx == 31)
        printf("Register modification set: sp = 0x%lx\n", value);
    else
        printf("Register modification set: x%d = 0x%lx\n", reg_idx, value);

    return 0;
}

/* Delete breakpoint via prctl (addr=0 means delete all) */
static int del_breakpoint(pid_t pid, unsigned long addr) {
    if (run_wxshadow_prctl("DEL_BP", PR_WXSHADOW_DEL_BP, pid, addr, 0, 0) < 0)
        return -1;

    if (addr == 0)
        printf("All breakpoints deleted for pid %d\n", target_pid(pid));
    else
        printf("Breakpoint deleted at 0x%lx for pid %d\n", addr, target_pid(pid));
    return 0;
}

/* Parse hex string to binary data. Returns number of bytes, or -1 on error */
static int parse_hex_string(const char *hex, unsigned char *out, int max_len) {
    int len = strlen(hex);
    int i, out_len;

    if (len % 2 != 0) {
        fprintf(stderr, "Hex string must have even length\n");
        return -1;
    }

    out_len = len / 2;
    if (out_len > max_len) {
        fprintf(stderr, "Hex data too long (%d bytes, max %d)\n", out_len, max_len);
        return -1;
    }

    for (i = 0; i < out_len; i++) {
        unsigned int byte;
        if (sscanf(hex + i * 2, "%2x", &byte) != 1) {
            fprintf(stderr, "Invalid hex at position %d\n", i * 2);
            return -1;
        }
        out[i] = (unsigned char)byte;
    }

    return out_len;
}

/* Patch shadow page via prctl */
static int patch_shadow(pid_t pid, unsigned long addr,
                        unsigned char *data, int data_len) {
    if (run_wxshadow_prctl("PATCH", PR_WXSHADOW_PATCH, pid, addr,
                           (unsigned long)data, data_len) < 0) {
        return -1;
    }

    printf("Shadow page patched at 0x%lx (%d bytes) for pid %d\n",
           addr, data_len, target_pid(pid));
    return 0;
}

/* Release shadow modification via prctl (addr=0 means release all) */
static int release_shadow(pid_t pid, unsigned long addr) {
    int ret = prctl(PR_WXSHADOW_RELEASE, pid, addr, 0, 0);
    if (ret < 0) {
        if (errno == ENODATA && addr != 0) {
            fprintf(stderr, "prctl(RELEASE) failed: no modification found at 0x%lx\n",
                    addr);
            return -1;
        }
        fprintf(stderr, "prctl(RELEASE) failed: %s (errno=%d)\n",
                strerror(errno), errno);
        return -1;
    }
    if (addr == 0)
        printf("All shadow pages released for pid %d\n", target_pid(pid));
    else
        printf("Modification released at 0x%lx for pid %d\n", addr, target_pid(pid));
    return 0;
}
#endif

int main(int argc, char *argv[]) {
#if defined(__APPLE__)
    return run_remote_client(argc, argv);
#else
    static struct option long_options[] = {
        {"pid",     required_argument, 0, 'p'},
        {"addr",    required_argument, 0, 'a'},
        {"base",    required_argument, 0, 'b'},
        {"offset",  required_argument, 0, 'o'},
        {"reg",     required_argument, 0, 'r'},
        {"delete",  no_argument,       0, 'd'},
        {"maps",    no_argument,       0, 'm'},
        {"patch",   required_argument, 0, 'P'},
        {"release", no_argument,       0, 'L'},
        {"btf-sync", no_argument,      0, 'B'},
        {"no-btf-sync", no_argument,   0, 'N'},
        {"btf-file", required_argument, 0, 'F'},
        {"help",    no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    pid_t pid = 0;
    unsigned long addr = 0;
    unsigned long offset = 0;
    char *lib_name = NULL;
    int do_delete = 0;
    int do_maps = 0;
    char *patch_hex = NULL;
    int do_release = 0;
    enum btf_sync_mode btf_mode = BTF_SYNC_AUTO;
    const char *btf_path = WXSHADOW_DEFAULT_BTF_PATH;
    struct reg_mod reg_mods[MAX_REG_MODS];
    int nr_reg_mods = 0;

    int opt;
    int option_index = 0;

    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    while ((opt = getopt_long(argc, argv, "p:a:b:o:r:dmhBNF:",
                              long_options, &option_index)) != -1) {
        switch (opt) {
        case 'p':
            pid = atoi(optarg);
            break;
        case 'a':
            addr = strtoull(optarg, NULL, 0);
            break;
        case 'b':
            lib_name = optarg;
            break;
        case 'o':
            offset = strtoull(optarg, NULL, 0);
            break;
        case 'r':
            if (nr_reg_mods >= MAX_REG_MODS) {
                fprintf(stderr, "Too many register modifications (max %d)\n",
                        MAX_REG_MODS);
                return 1;
            }
            if (parse_reg_mod(optarg, &reg_mods[nr_reg_mods]) < 0) {
                fprintf(stderr, "Invalid register modification: %s\n", optarg);
                fprintf(stderr, "Format: x0=value or sp=value\n");
                return 1;
            }
            nr_reg_mods++;
            break;
        case 'd':
            do_delete = 1;
            break;
        case 'm':
            do_maps = 1;
            break;
        case 'P':
            patch_hex = optarg;
            break;
        case 'L':
            do_release = 1;
            break;
        case 'B':
            btf_mode = BTF_SYNC_FORCE;
            break;
        case 'N':
            btf_mode = BTF_SYNC_DISABLED;
            break;
        case 'F':
            btf_path = optarg;
            break;
        case 'h':
            print_usage(argv[0]);
            return 0;
        default:
            print_usage(argv[0]);
            return 1;
        }
    }

    /* Show maps mode */
    if (do_maps) {
        show_maps(pid);
        return 0;
    }

    /* Calculate address from lib+offset if specified */
    if (lib_name) {
        unsigned long base = find_lib_base(pid, lib_name);
        if (base == 0) {
            fprintf(stderr, "Library '%s' not found in pid %d maps\n",
                    lib_name, pid ? pid : getpid());
            return 1;
        }
        addr = base + offset;
        printf("Found %s at base 0x%lx, target addr = 0x%lx\n",
               lib_name, base, addr);
    }

    if (btf_mode != BTF_SYNC_DISABLED &&
        (do_release || do_delete || patch_hex || nr_reg_mods > 0 || addr != 0)) {
        if (sync_offsets_from_btf(btf_mode, btf_path) < 0)
            return 1;
    }

    if (btf_mode == BTF_SYNC_FORCE &&
        !do_release && !do_delete && !patch_hex && nr_reg_mods == 0 && addr == 0) {
        return sync_offsets_from_btf(btf_mode, btf_path) < 0 ? 1 : 0;
    }

    /* Release mode (addr=0 means release all) */
    if (do_release) {
        return release_shadow(pid, addr) < 0 ? 1 : 0;
    }

    /* Delete mode (addr=0 means delete all) */
    if (do_delete) {
        return del_breakpoint(pid, addr) < 0 ? 1 : 0;
    }

    if (addr == 0 && !do_maps) {
        fprintf(stderr, "No address specified. Use -a <addr> or -b <lib> -o <offset>\n");
        return 1;
    }

    /* Patch mode */
    if (patch_hex) {
        unsigned char patch_buf[4096];
        int patch_len = parse_hex_string(patch_hex, patch_buf, sizeof(patch_buf));
        if (patch_len < 0)
            return 1;
        return patch_shadow(pid, addr, patch_buf, patch_len) < 0 ? 1 : 0;
    }

    /* Set breakpoint */
    if (set_breakpoint(pid, addr) < 0)
        return 1;

    /* Set register modifications */
    for (int i = 0; i < nr_reg_mods; i++) {
        if (set_reg_mod(pid, addr, reg_mods[i].reg_idx, reg_mods[i].value) < 0)
            return 1;
    }

    return 0;
#endif
}
