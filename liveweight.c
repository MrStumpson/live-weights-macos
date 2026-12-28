// liveweight — macOS port of live-weights memory access
// Subcommands:
//   regions <pid> [filter]        list VM regions (addr, size, prot, path)
//   read <pid> <addr> <size> [out]  read live memory -> file or hex
//   write <pid> <addr> <infile>     write file -> live memory
// Needs root (task_for_pid) unless target has get-task-allow.
#include <mach/mach.h>
#include <mach/mach_error.h>
#include <libproc.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static task_t get_task(int pid) {
    task_t task = MACH_PORT_NULL;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "task_for_pid(%d) kr=%d (%s)\n", pid, kr, mach_error_string(kr));
        exit(1);
    }
    return task;
}

static void cmd_regions(int pid, const char *filter) {
    task_t task = get_task(pid);
    fprintf(stderr, "task_for_pid OK\n");
    vm_address_t addr = 0;
    for (;;) {
        vm_size_t size = 0;
        struct vm_region_basic_info_64 info;
        mach_msg_type_number_t infoCnt = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object_name = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(task, &addr, &size, VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &infoCnt, &object_name);
        if (kr != KERN_SUCCESS) break;
        char path[PATH_MAX];
        path[0] = '\0';
        proc_regionfilename(pid, (uint64_t)addr, path, sizeof(path));
        int show = 0;
        if (filter && filter[0]) {
            if (strstr(path, filter)) show = 1;
        } else {
            if (path[0] || size > (64ull << 20)) show = 1;
        }
        if (show) {
            printf("0x%llx-0x%llx  %10.1f MB  prot=%d/%d  %s\n",
                   (unsigned long long)addr,
                   (unsigned long long)(addr + size),
                   size / 1048576.0,
                   info.protection, info.max_protection,
                   path[0] ? path : "(anonymous)");
        }
        if (object_name) mach_port_deallocate(mach_task_self(), object_name);
        addr += size;
    }
    mach_port_deallocate(mach_task_self(), task);
}

static void cmd_read(int pid, uint64_t addr, uint64_t size, const char *outfile) {
    task_t task = get_task(pid);
    vm_address_t data = 0;
    mach_msg_type_number_t dsize = 0;
    kern_return_t kr = vm_read(task, (vm_address_t)addr, (vm_size_t)size, &data, &dsize);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "vm_read(0x%llx, %llu) kr=%d (%s)\n",
                (unsigned long long)addr, (unsigned long long)size, kr, mach_error_string(kr));
        exit(1);
    }
    fprintf(stderr, "vm_read OK %u bytes\n", dsize);
    if (outfile) {
        FILE *f = fopen(outfile, "wb");
        if (!f) { perror("fopen"); exit(1); }
        fwrite((void *)data, 1, dsize, f);
        fclose(f);
        fprintf(stderr, "wrote %s\n", outfile);
    } else {
        unsigned char *p = (unsigned char *)data;
        for (mach_msg_type_number_t i = 0; i < dsize; i++) printf("%02x", p[i]);
        printf("\n");
    }
    vm_deallocate(mach_task_self(), data, dsize);
    mach_port_deallocate(mach_task_self(), task);
}

static void cmd_write(int pid, uint64_t addr, const char *infile) {
    FILE *f = fopen(infile, "rb");
    if (!f) { perror("fopen"); exit(1); }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *buf = malloc(len);
    if (!buf || fread(buf, 1, len, f) != (size_t)len) { fprintf(stderr, "read error\n"); exit(1); }
    fclose(f);
    task_t task = get_task(pid);
    kern_return_t kr = vm_write(task, (vm_address_t)addr, (vm_address_t)buf, (vm_size_t)len);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "vm_write(0x%llx, %ld) kr=%d (%s)\n",
                (unsigned long long)addr, len, kr, mach_error_string(kr));
        exit(1);
    }
    fprintf(stderr, "vm_write OK %ld bytes at 0x%llx\n", len, (unsigned long long)addr);
    mach_port_deallocate(mach_task_self(), task);
    free(buf);
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr,
            "usage:\n"
            "  %s regions <pid> [filter]\n"
            "  %s read <pid> <addr> <size> [outfile]\n"
            "  %s write <pid> <addr> <infile>\n", argv[0], argv[0], argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "regions") == 0) {
        cmd_regions(atoi(argv[2]), argc > 3 ? argv[3] : NULL);
    } else if (strcmp(argv[1], "read") == 0) {
        if (argc < 5) { fprintf(stderr, "need pid addr size\n"); return 2; }
        cmd_read(atoi(argv[2]), strtoull(argv[3], NULL, 0), strtoull(argv[4], NULL, 0),
                 argc > 5 ? argv[5] : NULL);
    } else if (strcmp(argv[1], "write") == 0) {
        if (argc < 5) { fprintf(stderr, "need pid addr infile\n"); return 2; }
        cmd_write(atoi(argv[2]), strtoull(argv[3], NULL, 0), argv[4]);
    } else {
        fprintf(stderr, "unknown subcommand: %s\n", argv[1]);
        return 2;
    }
    return 0;
}
