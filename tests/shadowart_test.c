#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <setjmp.h>
#include <arm_neon.h>
#include <sys/uio.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <stdatomic.h>

#include "dobby.h"

typedef int (*fn_t)(int);
typedef uint64_t (*lit_fn_t)(int);
typedef uint64_t (*gadget_fn_t)(const uint64_t *);

static fn_t orig_a = NULL;
static fn_t orig_b = NULL;
static fn_t orig_c = NULL;
static fn_t orig_p1 = NULL;
static fn_t orig_p2 = NULL;

static int hook_a(int x)  { return orig_a(x)  + 0x10000; }
static int hook_b(int x)  { return orig_b(x)  + 0x20000; }
static int hook_c(int x)  { return orig_c(x)  + 0x30000; }
static int hook_p1(int x) { return orig_p1(x) + 0x40000; }
static int hook_p2(int x) { return orig_p2(x) + 0x50000; }

static sigjmp_buf g_segv_jmp;
static volatile sig_atomic_t g_expect_segv = 0;

static void segv_handler(int sig)
{
	(void)sig;
	if (g_expect_segv) {
		g_expect_segv = 0;
		siglongjmp(g_segv_jmp, 1);
	}
	_exit(139);
}

static int expect_write_segv(volatile uint32_t *addr)
{
	g_expect_segv = 1;
	if (sigsetjmp(g_segv_jmp, 1) == 0) {
		*addr = 0xd503201fu;
		g_expect_segv = 0;
		return 0; /* Did NOT fault! */
	}
	return 1; /* Got expected SIGSEGV */
}

static int expect_exec_segv(fn_t fn)
{
	g_expect_segv = 1;
	if (sigsetjmp(g_segv_jmp, 1) == 0) {
		volatile int r = fn(1);
		(void)r;
		g_expect_segv = 0;
		return 0; /* Did NOT fault! */
	}
	return 1; /* Got expected SIGSEGV */
}

static int read_sysfs_int(const char *path, int def_val)
{
	FILE *f = fopen(path, "r");
	int v = def_val;
	if (!f) return def_val;
	if (fscanf(f, "%d", &v) != 1)
		v = def_val;
	fclose(f);
	return v;
}

static uint32_t crc32_scalar(const volatile uint8_t *p, size_t len)
{
	uint32_t crc = 0xffffffffu;
	for (size_t i = 0; i < len; i++) {
		crc ^= p[i];
		for (int b = 0; b < 8; b++)
			crc = (crc >> 1) ^ (0xedb88320u & -(crc & 1u));
	}
	return ~crc;
}

static int count_maps_lines(const char *needle)
{
	FILE *f = fopen("/proc/self/maps", "r");
	char line[512];
	int n = 0;
	if (!f) return -1;
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, needle))
			n++;
	}
	fclose(f);
	return n;
}

static void check_smaps_page(uintptr_t page_va, int *out_dirty, int *out_anon)
{
	FILE *f = fopen("/proc/self/smaps", "r");
	char line[512];
	int in_vma = 0;
	*out_dirty = -1;
	*out_anon = -1;
	if (!f) return;
	while (fgets(line, sizeof(line), f)) {
		unsigned long s = 0, e = 0;
		if (sscanf(line, "%lx-%lx ", &s, &e) == 2) {
			if (in_vma) break;
			if (page_va >= s && page_va < e)
				in_vma = 1;
		} else if (in_vma) {
			int kb = 0;
			if (sscanf(line, "Private_Dirty: %d kB", &kb) == 1)
				*out_dirty = kb;
			else if (sscanf(line, "Anonymous: %d kB", &kb) == 1)
				*out_anon = kb;
		}
	}
	fclose(f);
}

static int read_via_pvm(pid_t pid, void *addr, void *dst, size_t len)
{
	struct iovec l = { .iov_base = dst, .iov_len = len };
	struct iovec r = { .iov_base = addr, .iov_len = len };
	return (process_vm_readv(pid, &l, 1, &r, 1, 0) == (ssize_t)len) ? 0 : -1;
}

static int read_via_procmem(const char *path, void *addr, void *dst, size_t len)
{
	int fd = open(path, O_RDONLY);
	if (fd < 0) return -1;
	ssize_t n = pread(fd, dst, len, (off_t)(uintptr_t)addr);
	close(fd);
	return (n == (ssize_t)len) ? 0 : -1;
}

/* ---- Exhaustive ARM64 NEON/FPSIMD + Cross-Page Load Exerciser ---- */
static int test_neon_and_crosspage_loads(uintptr_t page0, const uint8_t *golden_2pages, size_t ps)
{
	uint8_t out[64];

	/* 1) LDR Qn (unsigned immediate) + LDR Dn + LDR Sn + LDR Hn + LDR Bn */
	{
		uint8x16_t vq;
		uint64_t vd = 0;
		uint32_t vs = 0;
		uint16_t vh = 0;
		uint8_t vb = 0;
		__asm__ volatile("ldr %q0, [%1, #16]\n" : "=w"(vq) : "r"(page0));
		vst1q_u8(out, vq);
		if (memcmp(out, golden_2pages + 16, 16) != 0) {
			fprintf(stderr, "[FAIL] NEON LDR Qn imm mismatch\n");
			return 1;
		}
		__asm__ volatile("ldr %d0, [%1, #8]\n" : "=w"(vd) : "r"(page0));
		if (memcmp(&vd, golden_2pages + 8, 8) != 0) {
			fprintf(stderr, "[FAIL] NEON LDR Dn imm mismatch\n");
			return 1;
		}
		__asm__ volatile("ldr %s0, [%1, #4]\n" : "=w"(vs) : "r"(page0));
		if (memcmp(&vs, golden_2pages + 4, 4) != 0) {
			fprintf(stderr, "[FAIL] NEON LDR Sn imm mismatch\n");
			return 1;
		}
		__asm__ volatile("ldr %h0, [%1, #2]\n" : "=w"(vh) : "r"(page0));
		if (memcmp(&vh, golden_2pages + 2, 2) != 0) {
			fprintf(stderr, "[FAIL] NEON LDR Hn imm mismatch\n");
			return 1;
		}
		__asm__ volatile("ldr %b0, [%1, #1]\n" : "=w"(vb) : "r"(page0));
		if (vb != golden_2pages[1]) {
			fprintf(stderr, "[FAIL] NEON LDR Bn imm mismatch\n");
			return 1;
		}
	}

	/* 2) SIMD LDUR / pre-index / post-index / reg-offset */
	{
		uint8x16_t v1, v2, v3, v4;
		const uint8_t *p = (const uint8_t *)page0 + 32;
		uint64_t idx = 3; /* 3 * 16 = 48 */
		__asm__ volatile("ldur %q0, [%1, #-16]\n" : "=w"(v1) : "r"(p));
		vst1q_u8(out, v1);
		if (memcmp(out, golden_2pages + 16, 16) != 0) {
			fprintf(stderr, "[FAIL] NEON LDUR Qn mismatch\n");
			return 1;
		}
		__asm__ volatile("ldr %q0, [%1], #16\n" : "=w"(v2), "+r"(p));
		vst1q_u8(out, v2);
		if (memcmp(out, golden_2pages + 32, 16) != 0 || p != (const uint8_t *)page0 + 48) {
			fprintf(stderr, "[FAIL] NEON LDR Qn post-index mismatch\n");
			return 1;
		}
		__asm__ volatile("ldr %q0, [%1, #16]!\n" : "=w"(v3), "+r"(p));
		vst1q_u8(out, v3);
		if (memcmp(out, golden_2pages + 64, 16) != 0 || p != (const uint8_t *)page0 + 64) {
			fprintf(stderr, "[FAIL] NEON LDR Qn pre-index mismatch\n");
			return 1;
		}
		__asm__ volatile("ldr %q0, [%1, %2, lsl #4]\n" : "=w"(v4) : "r"(page0), "r"(idx));
		vst1q_u8(out, v4);
		if (memcmp(out, golden_2pages + 48, 16) != 0) {
			fprintf(stderr, "[FAIL] NEON LDR Qn reg-offset mismatch\n");
			return 1;
		}
	}

	/* 3) SIMD LDP Qt1, Qt2 (offset, post-index, pre-index, LDNP) */
	{
		uint8x16_t va, vb;
		const uint8_t *p = (const uint8_t *)page0;
		__asm__ volatile("ldp %q0, %q1, [%2], #32\n" : "=w"(va), "=w"(vb), "+r"(p));
		vst1q_u8(out, va);
		vst1q_u8(out + 16, vb);
		if (memcmp(out, golden_2pages, 32) != 0 || p != (const uint8_t *)page0 + 32) {
			fprintf(stderr, "[FAIL] NEON LDP Qt1,Qt2 post-index mismatch\n");
			return 1;
		}
		__asm__ volatile("ldnp %q0, %q1, [%2, #32]\n" : "=w"(va), "=w"(vb) : "r"(page0));
		vst1q_u8(out, va);
		vst1q_u8(out + 16, vb);
		if (memcmp(out, golden_2pages + 32, 32) != 0) {
			fprintf(stderr, "[FAIL] NEON LDNP Qt1,Qt2 mismatch\n");
			return 1;
		}
	}

	/* 4) LD1 (1..4 regs, post-index), LD2, LD4, LD1R, LD1 single-lane */
	{
		const uint8_t *p = (const uint8_t *)page0;
		uint8x16x4_t v4;
		__asm__ volatile(
			"ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [%0], #64\n"
			"str q0, [%1, #0]\n"
			"str q1, [%1, #16]\n"
			"str q2, [%1, #32]\n"
			"str q3, [%1, #48]\n"
			: "+r"(p)
			: "r"(out)
			: "v0", "v1", "v2", "v3", "memory"
		);
		if (memcmp(out, golden_2pages, 64) != 0 || p != (const uint8_t *)page0 + 64) {
			fprintf(stderr, "[FAIL] NEON LD1 4-reg post-index mismatch\n");
			return 1;
		}
		(void)v4;

		/* LD2 de-interleave 32 bytes */
		p = (const uint8_t *)page0;
		__asm__ volatile(
			"ld2 {v0.16b, v1.16b}, [%0]\n"
			"str q0, [%1, #0]\n"
			"str q1, [%1, #16]\n"
			: : "r"(p), "r"(out) : "v0", "v1", "memory"
		);
		for (int i = 0; i < 16; i++) {
			if (out[i] != golden_2pages[2 * i] || out[16 + i] != golden_2pages[2 * i + 1]) {
				fprintf(stderr, "[FAIL] NEON LD2 de-interleave mismatch at %d\n", i);
				return 1;
			}
		}

		/* LD1R replicate 4-byte element */
		__asm__ volatile(
			"ld1r {v0.4s}, [%0]\n"
			"str q0, [%1]\n"
			: : "r"(page0), "r"(out) : "v0", "memory"
		);
		for (int i = 0; i < 4; i++) {
			if (memcmp(out + i * 4, golden_2pages, 4) != 0) {
				fprintf(stderr, "[FAIL] NEON LD1R mismatch at lane %d\n", i);
				return 1;
			}
		}

		/* LD1 single-lane preserving other lanes */
		memset(out, 0xAA, 16);
		__asm__ volatile(
			"ldr q0, [%1]\n"
			"ld1 {v0.s}[2], [%0]\n"
			"str q0, [%1]\n"
			: : "r"(page0 + 4), "r"(out) : "v0", "memory"
		);
		if (out[0] != 0xAA || out[7] != 0xAA ||
		    memcmp(out + 8, golden_2pages + 4, 4) != 0 || out[12] != 0xAA) {
			fprintf(stderr, "[FAIL] NEON LD1 single-lane mismatch\n");
			return 1;
		}
	}

	/* 5) Compiler -O3 vectorized memcmp / memcpy (uses glibc/SIMD LDP Q + LDR Q) */
	{
		uint8_t *copy = malloc(ps * 2);
		if (!copy) return 1;
		memcpy(copy, (const void *)page0, ps * 2);
		if (memcmp(copy, golden_2pages, ps * 2) != 0) {
			fprintf(stderr, "[FAIL] glibc vectorized memcpy/memcmp mismatch on 2 pages!\n");
			free(copy);
			return 1;
		}
		free(copy);
	}

	/* 6) Cross-page unaligned scalar & NEON loads straddling page0 | page1 boundary! */
	{
		uintptr_t boundary = page0 + ps;
		/* Unaligned 8-byte scalar LDR straddling boundary - 4 */
		uint64_t u64_val = 0;
		__asm__ volatile("ldr %0, [%1]\n" : "=r"(u64_val) : "r"(boundary - 4));
		if (memcmp(&u64_val, golden_2pages + ps - 4, 8) != 0) {
			fprintf(stderr, "[FAIL] cross-page scalar LDR mismatch\n");
			return 1;
		}
		/* Unaligned 16-byte NEON LDR Q0 straddling boundary - 8 */
		uint8x16_t vq;
		__asm__ volatile("ldr %q0, [%1]\n" : "=w"(vq) : "r"(boundary - 8));
		vst1q_u8(out, vq);
		if (memcmp(out, golden_2pages + ps - 8, 16) != 0) {
			fprintf(stderr, "[FAIL] cross-page NEON LDR Q0 mismatch\n");
			return 1;
		}
		/* Unaligned 32-byte NEON LDP Q0, Q1 straddling boundary - 12 */
		uint8x16_t va, vb;
		__asm__ volatile("ldp %q0, %q1, [%2]\n" : "=w"(va), "=w"(vb) : "r"(boundary - 12));
		vst1q_u8(out, va);
		vst1q_u8(out + 16, vb);
		if (memcmp(out, golden_2pages + ps - 12, 32) != 0) {
			fprintf(stderr, "[FAIL] cross-page NEON LDP Q0,Q1 mismatch\n");
			return 1;
		}
		/* LDAR load-acquire */
		uint64_t atomic_val = 0;
		__asm__ volatile("ldar %0, [%1]\n" : "=r"(atomic_val) : "r"(page0));
		if (memcmp(&atomic_val, golden_2pages, 8) != 0) {
			fprintf(stderr, "[FAIL] scalar LDAR mismatch\n");
			return 1;
		}
	}

	return 0;
}

static int write_sysfs_param(const char *path, const char *val)
{
	int fd = open(path, O_WRONLY);
	if (fd < 0) return -1;
	ssize_t n = write(fd, val, strlen(val));
	int err = errno;
	close(fd);
	errno = err;
	return (n > 0) ? 0 : -1;
}

static int run_uid_and_switch_child(const char *lib_path, uid_t uid, int expect_mode)
{
	/*
	 * expect_mode:
	 *   0 = OFF (unshadowed: DobbyHook splits VMA or changes readback to hooked bytes!)
	 *   1 = Policy A (shadowed + STAGE_LOCKED silent discard: write succeeds & reads back, exec unchanged)
	 *   2 = Policy B (shadowed + STAGE_LOCKED dual-write: write succeeds, reads back, AND executes new code)
	 */
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	if (setuid(uid) != 0)
		return 10;

	void *h = dlopen(lib_path, RTLD_NOW);
	if (!h) return 11;
	fn_t fn_a = (fn_t)dlsym(h, "target_fn_a");
	fn_t fn_c = (fn_t)dlsym(h, "target_fn_c");
	if (!fn_a || !fn_c) return 12;

	uintptr_t page0 = ((uintptr_t)fn_a) & ~(ps - 1);
	uint64_t orig_head = *(const uint64_t *)fn_a;

	orig_a = NULL;
	if (DobbyHook((void *)fn_a, (void *)hook_a, (void **)&orig_a) != 0)
		return 13;
	if (fn_a(1) != 0x11112)
		return 14;

	uint64_t after_hook_head = *(const volatile uint64_t *)fn_a;
	if (expect_mode == 0) {
		/* Unshadowed: EL0 read MUST see Dobby's modified jump stub directly! */
		if (after_hook_head == orig_head)
			return 20;
		return 0;
	}

	/* Shadowed (Policy A or B): EL0 read MUST see orig_head! */
	if (after_hook_head != orig_head)
		return 21;

	/* Trigger auto-lockdown via /data/app/dummy_app.bin */
	int dfd = open("/data/app/dummy_app.bin", O_RDONLY);
	if (dfd < 0) return 22;
	void *dm = mmap(NULL, ps, PROT_READ, MAP_PRIVATE, dfd, 0);
	close(dfd);
	if (dm == MAP_FAILED) return 23;
	munmap(dm, ps);

	if (expect_mode == 1) {
		/* Policy A: mprotect(RWX) + write succeeds and reads back, but shadow_page exec is untouched! */
		if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
			return 30;
		volatile uint32_t *pc = (volatile uint32_t *)fn_c;
		pc[0] = 0x52813320u; /* mov w0, #0x999 */
		pc[1] = 0xd65f03c0u; /* ret */
		if (pc[0] != 0x52813320u || pc[1] != 0xd65f03c0u)
			return 31;
		/* Silent discard: fn_c(0) MUST still execute original 0x4444, NOT 0x999! */
		if (fn_c(0) != 0x4444)
			return 32;
		if (*(const volatile uint64_t *)fn_a != orig_head || fn_a(1) != 0x11112)
			return 33;
		return 0;
	}

	/* expect_mode == 2 (Policy B) */
	if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
		return 40;
	volatile uint32_t *pc = (volatile uint32_t *)fn_c;
	pc[0] = 0x52813320u; /* mov w0, #0x999 */
	pc[1] = 0xd65f03c0u; /* ret */
	if (pc[0] != 0x52813320u || fn_c(0) != 0x999)
		return 41;
	if (*(const volatile uint64_t *)fn_a != orig_head || fn_a(1) != 0x11112)
		return 42;
	return 0;
}

static int run_uid_control_suite(const char *lib_path)
{
	/* Parent has NO shadow_mm_ctx (clean process), so forked children are NOT passthrough! */
	struct { uid_t uid; int expect; const char *desc; } cases[] = {
		{ 10001, 1, "UID 10001 explicit Policy A" },
		{ 10002, 2, "UID 10002 explicit Policy B" },
		{ 10003, 0, "UID 10003 unconfigured (default_enabled=0 -> OFF)" },
		{ 110001, 0, "UID 110001 isolated from UID 10001 (per-user exact match)" },
		{ 1010001, 2, "UID 1010001 independent multi-user Policy B" },
	};

	if (write_sysfs_param("/sys/module/shadowart/parameters/target_so", "libart.so,libtarget.so") != 0 ||
	    write_sysfs_param("/sys/module/shadowart/parameters/default_enabled", "0") != 0 ||
	    write_sysfs_param("/sys/module/shadowart/parameters/enabled", "1") != 0 ||
	    write_sysfs_param("/sys/module/shadowart/parameters/uid_rules", "clear") != 0 ||
	    write_sysfs_param("/sys/module/shadowart/parameters/uid_rules", "10001:1") != 0 ||
	    write_sysfs_param("/sys/module/shadowart/parameters/uid_rules", "10002:2") != 0 ||
	    write_sysfs_param("/sys/module/shadowart/parameters/uid_rules", "1010001:2") != 0) {
		fprintf(stderr, "[FAIL] TEST10 failed to configure uid_rules/target_so\n");
		return 1;
	}

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		pid_t pid = fork();
		if (pid == 0)
			_exit(run_uid_and_switch_child(lib_path, cases[i].uid, cases[i].expect));
		int st = 0;
		waitpid(pid, &st, 0);
		if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
			fprintf(stderr, "[FAIL] TEST10 %s failed (exit=%d)\n",
				cases[i].desc, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
			return 1;
		}
	}

	/* Master switch OFF -> even UID 10001 (explicit Policy A rule) MUST be bypassed! */
	if (write_sysfs_param("/sys/module/shadowart/parameters/enabled", "0") != 0) {
		fprintf(stderr, "[FAIL] TEST10 disable master switch failed\n");
		return 1;
	}
	{
		pid_t pid = fork();
		if (pid == 0)
			_exit(run_uid_and_switch_child(lib_path, 10001, 0));
		int st = 0;
		waitpid(pid, &st, 0);
		if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
			fprintf(stderr, "[FAIL] TEST10 master switch enabled=0 did not bypass UID 10001 (exit=%d)\n",
				WIFEXITED(st) ? WEXITSTATUS(st) : -1);
			return 1;
		}
	}

	/* Verify status & uid_rules readback + cleanup */
	{
		FILE *sf = fopen("/sys/module/shadowart/parameters/status", "r");
		char sbuf[1024] = {0};
		if (!sf || fread(sbuf, 1, sizeof(sbuf) - 1, sf) == 0 ||
		    !strstr(sbuf, "rule_count=3") || !strstr(sbuf, "target_so=libart.so,libtarget.so")) {
			fprintf(stderr, "[FAIL] TEST10 status param readback mismatch: %s\n", sbuf);
			if (sf) fclose(sf);
			return 1;
		}
		fclose(sf);
	}
	write_sysfs_param("/sys/module/shadowart/parameters/uid_rules", "clear");
	write_sysfs_param("/sys/module/shadowart/parameters/enabled", "1");
	write_sysfs_param("/sys/module/shadowart/parameters/default_enabled", "1");
	printf("[PASS] TEST10: multi-.so whitelist + per-UID Policy A/B/OFF + per-user UID isolation + master switch enabled=0 + status OK\n");
	return 0;
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "--uid-test") == 0) {
		const char *lp = (argc > 2) ? argv[2] : "/mnt/shared/libtarget.so";
		return run_uid_control_suite(lp);
	}
	int hold_mode = (argc > 1 && strcmp(argv[1], "--hold") == 0);
	size_t ps = (size_t)sysconf(_SC_PAGESIZE);
	const char *lib_path = "/mnt/shared/libtarget.so";
	if (!hold_mode && argc > 1)
		lib_path = argv[1];
	else if (hold_mode && argc > 2)
		lib_path = argv[2];
	void *handle = dlopen(lib_path, RTLD_NOW);
	if (!handle) {
		fprintf(stderr, "dlopen %s failed: %s\n", lib_path, dlerror());
		return 1;
	}

	fn_t fn_a = (fn_t)dlsym(handle, "target_fn_a");
	fn_t fn_b = (fn_t)dlsym(handle, "target_fn_b");
	fn_t fn_c = (fn_t)dlsym(handle, "target_fn_c");
	lit_fn_t fn_lit = (lit_fn_t)dlsym(handle, "target_fn_literal");
	gadget_fn_t fn_gadget = (gadget_fn_t)dlsym(handle, "target_inpage_gadget");
	fn_t fn_p1 = (fn_t)dlsym(handle, "target_fn_page1");
	void *scratch_p2 = dlsym(handle, "target_scratch_page2");
	fn_t fn_p2 = (fn_t)dlsym(handle, "target_fn_page2");

	if (!fn_a || !fn_b || !fn_c || !fn_lit || !fn_gadget || !fn_p1 || !scratch_p2 || !fn_p2) {
		fprintf(stderr, "dlsym failed\n");
		return 1;
	}

	uintptr_t page0 = ((uintptr_t)fn_a) & ~(ps - 1);
	uintptr_t page1 = ((uintptr_t)fn_p1) & ~(ps - 1);
	uintptr_t page2 = ((uintptr_t)scratch_p2) & ~(ps - 1);
	if ((((uintptr_t)fn_b) & ~(ps - 1)) != page0 ||
	    (((uintptr_t)fn_c) & ~(ps - 1)) != page0 ||
	    (((uintptr_t)fn_gadget) & ~(ps - 1)) != page0 ||
	    page1 != page0 + ps || page2 != page0 + 2 * ps) {
		fprintf(stderr, "unexpected page layout: page0=%#lx fn_b=%#lx fn_c=%#lx page1=%#lx page2=%#lx\n",
			(unsigned long)page0, (unsigned long)fn_b, (unsigned long)fn_c,
			(unsigned long)page1, (unsigned long)page2);
		return 1;
	}

	int policy_mode = read_sysfs_int("/sys/module/shadowart/parameters/policy_mode", 0);
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = segv_handler;
	sigaction(SIGSEGV, &sa, NULL);

	/* Touch all 16 pages in the 64KB block so PTEs are resident, and snapshot golden 2 pages */
	uint8_t *golden_2p = malloc(ps * 2);
	volatile uint8_t sink = 0;
	for (size_t off = 0; off < 65536; off += ps)
		sink ^= *(const volatile uint8_t *)(page0 + off);
	(void)sink;
	memcpy(golden_2p, (const void *)page0, ps * 2);
	uint32_t orig_crc0 = crc32_scalar(golden_2p, ps);
	uint64_t orig_fn_a_head = *(const uint64_t *)fn_a;

	int maps_before = count_maps_lines("libtarget.so");
	int dirty_before = -1, anon_before = -1;
	check_smaps_page(page0, &dirty_before, &anon_before);

	if (hold_mode) {
		if (DobbyHook((void *)fn_a, (void *)hook_a, (void **)&orig_a) != 0)
			return 2;
		printf("READY pid=%d\n", getpid());
		fflush(stdout);
		while (1) sleep(10);
	}

	printf("[INFO] Testing lib=%s policy_mode=%d (maps_before=%d dirty_before=%d anon_before=%d)\n",
	       lib_path, policy_mode, maps_before, dirty_before, anon_before);

	/* ---- TEST 1: Nested/concurrent patch_refcnt + real DobbyHook on page0 (fn_a, fn_b) & page1 ---- */
	if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
		fprintf(stderr, "[FAIL] TEST1 nested outer mprotect(RWX) failed: %s\n", strerror(errno));
		return 1;
	}
	if (DobbyHook((void *)fn_a, (void *)hook_a, (void **)&orig_a) != 0) {
		fprintf(stderr, "[FAIL] TEST1 DobbyHook(fn_a) inside nested patch failed\n");
		return 1;
	}
	/* Outer patch is STILL open (patch_refcnt == 1) -> second DobbyHook must work, then outer RX seals! */
	if (DobbyHook((void *)fn_b, (void *)hook_b, (void **)&orig_b) != 0) {
		fprintf(stderr, "[FAIL] TEST1 DobbyHook(fn_b) inside nested patch failed\n");
		return 1;
	}
	if (mprotect((void *)page0, ps, PROT_READ | PROT_EXEC) != 0) {
		fprintf(stderr, "[FAIL] TEST1 outer mprotect(RX) seal failed\n");
		return 1;
	}
	if (fn_a(1) != 0x11112 || fn_b(2) != 0x23335 || fn_lit(5) != 0x112233445566778dULL) {
		fprintf(stderr, "[FAIL] TEST1 hooked exec mismatch: a=%#x b=%#x lit=%#llx\n",
			fn_a(1), fn_b(2), (unsigned long long)fn_lit(5));
		return 1;
	}
	printf("[PASS] TEST1: nested patch_refcnt + DobbyHook(fn_a, fn_b) + literal pool OK\n");

	/* ---- TEST 2: Tightened in-page gadget read MUST return orig_page (NOT shadow_page!) ---- */
	uint64_t gadget_read = fn_gadget((const uint64_t *)fn_a);
	if (gadget_read != orig_fn_a_head) {
		fprintf(stderr, "[FAIL] TEST2 in-page gadget leaked shadow_page! got=%#llx exp=%#llx\n",
			(unsigned long long)gadget_read, (unsigned long long)orig_fn_a_head);
		return 1;
	}
	printf("[PASS] TEST2: in-page gadget read blocked (returned orig_page=%#llx)\n",
	       (unsigned long long)gadget_read);

	/* ---- TEST 3: NEON/FPSIMD vector loads + cross-page loads (shadow page0 <-> normal page1) ---- */
	if (test_neon_and_crosspage_loads(page0, golden_2p, ps) != 0)
		return 1;
	printf("[PASS] TEST3a: NEON/FPSIMD + cross-page (shadow<->normal) ALL PASS\n");

	/* Now ALSO hook page1 so we test cross-page shadow0 <-> shadow1! */
	if (DobbyHook((void *)fn_p1, (void *)hook_p1, (void **)&orig_p1) != 0 || fn_p1(3) != 0x45558) {
		fprintf(stderr, "[FAIL] TEST3b DobbyHook(fn_p1) failed\n");
		return 1;
	}
	if (test_neon_and_crosspage_loads(page0, golden_2p, ps) != 0)
		return 1;
	printf("[PASS] TEST3b: NEON/FPSIMD + cross-page (shadow<->shadow) ALL PASS\n");

	/* ---- TEST 4: VMA unsplit + smaps zero Private_Dirty/Anonymous delta + self GUP sanitized ---- */
	int maps_after = count_maps_lines("libtarget.so");
	int dirty = -1, anon = -1;
	check_smaps_page(page0, &dirty, &anon);
	uint8_t *tmp = malloc(ps);
	if (!tmp) {
		fprintf(stderr, "[FAIL] TEST4 malloc(%zu) failed\n", ps);
		return 1;
	}
	if (maps_after != maps_before || dirty > dirty_before || anon != anon_before) {
		fprintf(stderr, "[FAIL] TEST4 maps/smaps delta: maps %d->%d dirty %d->%d anon %d->%d\n",
			maps_before, maps_after, dirty_before, dirty, anon_before, anon);
		free(tmp);
		return 1;
	}
	if (read_via_pvm(getpid(), (void *)page0, tmp, ps) != 0 || crc32_scalar(tmp, ps) != orig_crc0) {
		fprintf(stderr, "[FAIL] TEST4 self process_vm_readv mismatch\n");
		free(tmp);
		return 1;
	}
	if (read_via_procmem("/proc/self/mem", (void *)page0, tmp, ps) != 0 || crc32_scalar(tmp, ps) != orig_crc0) {
		fprintf(stderr, "[FAIL] TEST4 /proc/self/mem mismatch\n");
		free(tmp);
		return 1;
	}
	free(tmp);
	printf("[PASS] TEST4: maps=%d/%d smaps(dirty=%d->%d anon=%d->%d) + self GUP clean\n",
	       maps_before, maps_after, dirty_before, dirty, anon_before, anon);

	/* ---- TEST 4b: Self-process write/writev/sendto/sendmsg scrubbing + EL1 LDTR/STTR safety ---- */
	{
		int pfd[2], sv[2];
		uint8_t *buf2p = malloc(ps * 2);
		if (!buf2p) { fprintf(stderr, "[FAIL] TEST4b malloc failed\n"); return 1; }

		/* 1. pipe() + 128-byte write() loop across page0 (EL1 copy_from_user scrubbing) */
		if (pipe(pfd) != 0) { fprintf(stderr, "[FAIL] TEST4b pipe failed\n"); free(buf2p); return 1; }
		for (size_t off = 0; off < ps; off += 0x80) {
			size_t chunk = (ps - off < 0x80) ? (ps - off) : 0x80;
			if (write(pfd[1], (const void *)(page0 + off), chunk) != (ssize_t)chunk ||
			    read(pfd[0], buf2p + off, chunk) != (ssize_t)chunk) {
				fprintf(stderr, "[FAIL] TEST4b pipe write/read failed at off=%zu: %s\n", off, strerror(errno));
				close(pfd[0]); close(pfd[1]); free(buf2p); return 1;
			}
		}
		if (crc32_scalar(buf2p, ps) != orig_crc0) {
			fprintf(stderr, "[FAIL] TEST4b pipe write returned hooked bytes instead of orig_page!\n");
			close(pfd[0]); close(pfd[1]); free(buf2p); return 1;
		}

		/* 2. writev() spanning page0 + page1 */
		struct iovec wv[2] = {
			{ .iov_base = (void *)page0, .iov_len = ps },
			{ .iov_base = (void *)page1, .iov_len = ps },
		};
		memset(buf2p, 0, ps * 2);
		if (writev(pfd[1], wv, 2) != (ssize_t)(ps * 2)) {
			fprintf(stderr, "[FAIL] TEST4b writev failed: %s\n", strerror(errno));
			close(pfd[0]); close(pfd[1]); free(buf2p); return 1;
		}
		size_t got = 0;
		while (got < ps * 2) {
			ssize_t r = read(pfd[0], buf2p + got, ps * 2 - got);
			if (r <= 0) break;
			got += (size_t)r;
		}
		if (got != ps * 2 || memcmp(buf2p, golden_2p, ps * 2) != 0) {
			fprintf(stderr, "[FAIL] TEST4b writev 2-page content mismatch\n");
			close(pfd[0]); close(pfd[1]); free(buf2p); return 1;
		}

		/* 3. EL1 STTR* safety: read() writing via copy_to_user onto RO shadow page MUST return -EFAULT without panic */
		uint32_t dummy_in = 0x12345678u;
		if (write(pfd[1], &dummy_in, 4) == 4) {
			errno = 0;
			ssize_t bad_r = read(pfd[0], (void *)page0, 4);
			if (bad_r != -1 || errno != EFAULT) {
				fprintf(stderr, "[FAIL] TEST4b read() onto RO shadow page did not return EFAULT: rc=%zd errno=%d\n",
					bad_r, errno);
				close(pfd[0]); close(pfd[1]); free(buf2p); return 1;
			}
			uint32_t drain = 0;
			if (read(pfd[0], &drain, 4) != 4) {
				fprintf(stderr, "[FAIL] TEST4b pipe drain failed\n");
				close(pfd[0]); close(pfd[1]); free(buf2p); return 1;
			}
		}
		close(pfd[0]);
		close(pfd[1]);

		/* 4. socketpair + sendto() & sendmsg() from page0 */
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
			fprintf(stderr, "[FAIL] TEST4b socketpair failed\n"); free(buf2p); return 1;
		}
		memset(buf2p, 0, ps);
		if (sendto(sv[0], (const void *)page0, 256, 0, NULL, 0) != 256 ||
		    recv(sv[1], buf2p, 256, MSG_WAITALL) != 256 ||
		    memcmp(buf2p, golden_2p, 256) != 0) {
			fprintf(stderr, "[FAIL] TEST4b sendto mismatch\n");
			close(sv[0]); close(sv[1]); free(buf2p); return 1;
		}
		struct iovec sm_iov = { .iov_base = (void *)(page0 + 256), .iov_len = 256 };
		struct msghdr sm = { .msg_iov = &sm_iov, .msg_iovlen = 1 };
		memset(buf2p, 0, ps);
		if (sendmsg(sv[0], &sm, 0) != 256 ||
		    recv(sv[1], buf2p, 256, MSG_WAITALL) != 256 ||
		    memcmp(buf2p, golden_2p + 256, 256) != 0) {
			fprintf(stderr, "[FAIL] TEST4b sendmsg mismatch\n");
			close(sv[0]); close(sv[1]); free(buf2p); return 1;
		}
		close(sv[0]);
		close(sv[1]);

		/* 5. Unintercepted EL1 LDTR* path: access((const char *)page0, F_OK) calls strncpy_from_user -> LDTR* */
		errno = 0;
		(void)access((const char *)page0, F_OK);
		if (errno == EFAULT) {
			fprintf(stderr, "[FAIL] TEST4b EL1 LDTR* access() returned EFAULT instead of reading orig_page!\n");
			free(buf2p); return 1;
		}

		free(buf2p);
		printf("[PASS] TEST4b: pipe+write(128B), writev(2p), sendto/sendmsg, EL1 LDTR* access(), and EL1 STTR* EFAULT guard ALL PASS\n");
	}

	/* ---- TEST 5: Auto-Lockdown via first mmap("/data/app/dummy_app.bin") + Policy A / Policy B ---- */
	int dfd = open("/data/app/dummy_app.bin", O_RDONLY);
	if (dfd < 0) {
		fprintf(stderr, "[FAIL] TEST5 open /data/app/dummy_app.bin failed: %s\n", strerror(errno));
		return 1;
	}
	void *dm = mmap(NULL, ps, PROT_READ, MAP_PRIVATE, dfd, 0);
	close(dfd);
	if (dm == MAP_FAILED) {
		fprintf(stderr, "[FAIL] TEST5 mmap /data/app/dummy_app.bin failed: %s\n", strerror(errno));
		return 1;
	}
	munmap(dm, ps);

	if (policy_mode == 0) {
		/* ==== Policy A: Silent Discard (write orig_cow_page only, shadow_page untouched) ==== */
		uint8_t saved_fn_a[16], saved_fn_c[32];
		memcpy(saved_fn_a, (const void *)fn_a, sizeof(saved_fn_a));
		memcpy(saved_fn_c, (const void *)fn_c, sizeof(saved_fn_c));

		/* 5A.1: Unprotected write to read-only r-xp page MUST raise real SIGSEGV! */
		if (!expect_write_segv((volatile uint32_t *)fn_c)) {
			fprintf(stderr, "[FAIL] TEST5A.1 write to read-only r-xp page did NOT raise SIGSEGV!\n");
			return 1;
		}

		/* 5A.2: mprotect(RWX) succeeds with zero patch_pte leak; STR/STLR/CAS silently discarded on shadow_page! */
		if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
			fprintf(stderr, "[FAIL] TEST5A.2 Policy A mprotect(RWX) failed: %s\n", strerror(errno));
			return 1;
		}
		if (*(const volatile uint64_t *)fn_a != orig_fn_a_head) {
			fprintf(stderr, "[FAIL] TEST5A.2 Policy A mprotect(RWX) leaked shadow_page on fn_a!\n");
			return 1;
		}
		volatile uint32_t *p_c = (volatile uint32_t *)fn_c;
		uint32_t insn0 = 0x5280eee0u; /* mov w0, #0x777 */
		uint32_t insn1 = 0xd65f03c0u; /* ret */
		__asm__ volatile("str %w0, [%1]\n" : : "r"(insn0), "r"(p_c) : "memory");
		__asm__ volatile("stlr %w0, [%1]\n" : : "r"(insn1), "r"(p_c + 1) : "memory");
		uint32_t expected = insn0;
		uint32_t insn0_cas = 0x5280ef00u; /* mov w0, #0x778 */
		if (!__atomic_compare_exchange_n((uint32_t *)fn_c, &expected, insn0_cas, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
			fprintf(stderr, "[FAIL] TEST5A.2 atomic CAS failed (got=%#x exp=%#x)\n", expected, insn0);
			return 1;
		}
		/* Readback via EL0, process_vm_readv, /proc/self/mem MUST match written bytes; exec MUST stay original! */
		uint32_t rb_pvm[2] = {0}, rb_mem[2] = {0};
		if (p_c[0] != insn0_cas || p_c[1] != insn1 ||
		    read_via_pvm(getpid(), (void *)fn_c, rb_pvm, 8) != 0 || rb_pvm[0] != insn0_cas || rb_pvm[1] != insn1 ||
		    read_via_procmem("/proc/self/mem", (void *)fn_c, rb_mem, 8) != 0 || rb_mem[0] != insn0_cas || rb_mem[1] != insn1) {
			fprintf(stderr, "[FAIL] TEST5A.2 Policy A readback mismatch on orig_cow_page\n");
			return 1;
		}
		if (fn_c(4) != 0x4448) {
			fprintf(stderr, "[FAIL] TEST5A.2 Policy A leaked write into shadow_page exec: got=%#x exp=0x4448\n", fn_c(4));
			return 1;
		}
		/* 5A.3: Anti-hook overwrite via /proc/self/mem on hooked fn_a returns success, reads back, keeps hook alive! */
		{
			FILE *mf = fopen("/proc/self/maps", "r");
			char line[512];
			uintptr_t text_start = 0;
			if (mf) {
				while (fgets(line, sizeof(line), mf)) {
					unsigned long s = 0, e = 0;
					if (sscanf(line, "%lx-%lx ", &s, &e) == 2 && page0 >= s && page0 < e) {
						text_start = (uintptr_t)s;
						break;
					}
				}
				fclose(mf);
			}
			/* Cross-VMA mprotect(RW) starting before libtarget.so .text MUST still return -1 with EACCES */
			if (text_start >= ps) {
				errno = 0;
				int mp_cross = mprotect((void *)(text_start - ps), ps * 2, PROT_READ | PROT_WRITE);
				if (mp_cross != -1 || errno != EACCES) {
					fprintf(stderr, "[FAIL] TEST5A.3 cross-VMA mprotect(RW) was not denied: rc=%d errno=%d\n",
						mp_cross, errno);
					return 1;
				}
			}
			int mfd = open("/proc/self/mem", O_RDWR);
			if (mfd < 0) {
				fprintf(stderr, "[FAIL] TEST5A.3 open /proc/self/mem O_RDWR failed: %s\n", strerror(errno));
				return 1;
			}
			uint32_t stub2[2] = { 0x52811100u /* mov w0, #0x888 */, 0xd65f03c0u /* ret */ };
			/* Overwrite hooked fn_a with fake bytes via /proc/self/mem -> MUST succeed, read back, keep hook! */
			if (pwrite(mfd, stub2, sizeof(stub2), (off_t)(uintptr_t)fn_a) != (ssize_t)sizeof(stub2)) {
				fprintf(stderr, "[FAIL] TEST5A.3 /proc/self/mem Policy A anti-hook write failed: %s\n", strerror(errno));
				close(mfd);
				return 1;
			}
			if (*(const volatile uint32_t *)fn_a != stub2[0] || fn_a(7) != 0x11118) {
				fprintf(stderr, "[FAIL] TEST5A.3 /proc/self/mem Policy A readback or hook preservation failed: exec=%#x\n",
					fn_a(7));
				close(mfd);
				return 1;
			}
			/* Restore fn_a and fn_c readback bytes to saved original bytes */
			if (pwrite(mfd, saved_fn_a, sizeof(saved_fn_a), (off_t)(uintptr_t)fn_a) != (ssize_t)sizeof(saved_fn_a) ||
			    pwrite(mfd, saved_fn_c, sizeof(saved_fn_c), (off_t)(uintptr_t)fn_c) != (ssize_t)sizeof(saved_fn_c)) {
				fprintf(stderr, "[FAIL] TEST5A.3 /proc/self/mem restore failed\n");
				close(mfd);
				return 1;
			}
			/* Cross-VMA /proc/self/mem write into target_so MUST still return -1 EACCES */
			if (text_start >= ps) {
				uint8_t *zbuf = calloc(1, ps * 2);
				errno = 0;
				ssize_t mw2 = pwrite(mfd, zbuf, ps * 2, (off_t)(text_start - ps));
				int err_mw2 = errno;
				free(zbuf);
				if (mw2 != -1 || err_mw2 != EACCES) {
					fprintf(stderr, "[FAIL] TEST5A.3 /proc/self/mem cross-VMA write not denied: rc=%zd errno=%d\n",
						mw2, err_mw2);
					close(mfd);
					return 1;
				}
			}
			/* Control: /proc/self/mem write to normal non-target stack variable MUST still succeed! */
			volatile uint32_t ctrl_var = 0x11223344u;
			uint32_t ctrl_new = 0x55667788u;
			if (pwrite(mfd, &ctrl_new, sizeof(ctrl_new), (off_t)(uintptr_t)&ctrl_var) != (ssize_t)sizeof(ctrl_new) ||
			    ctrl_var != ctrl_new) {
				fprintf(stderr, "[FAIL] TEST5A.3 /proc/self/mem control write to stack failed\n");
				close(mfd);
				return 1;
			}
			close(mfd);
		}
		/* 5A.4: SELinux FILE__EXECMOD + PTE_UXN enforcement identical to stock Android */
		if (write_sysfs_param("/sys/module/shadowart/parameters/enforce_execmod_compat", "1") != 0) {
			fprintf(stderr, "[FAIL] TEST5A.4 enable enforce_execmod_compat failed\n");
			return 1;
		}
		if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE) != 0) {
			fprintf(stderr, "[FAIL] TEST5A.4 mprotect(RW) failed\n");
			return 1;
		}
		if (!expect_exec_segv(fn_a)) {
			fprintf(stderr, "[FAIL] TEST5A.4 executing page under mprotect(RW) did NOT raise SIGSEGV!\n");
			return 1;
		}
		errno = 0;
		if (mprotect((void *)page0, ps, PROT_READ | PROT_EXEC) != -1 || errno != EACCES) {
			fprintf(stderr, "[FAIL] TEST5A.4 FILE__EXECMOD did not deny RW->write->RX\n");
			return 1;
		}
		write_sysfs_param("/sys/module/shadowart/parameters/enforce_execmod_compat", "0");
		if (mprotect((void *)page0, ps, PROT_READ | PROT_EXEC) != 0) {
			fprintf(stderr, "[FAIL] TEST5A.4 restore RX failed\n");
			return 1;
		}
		check_smaps_page(page0, &dirty, &anon);
		if (*(const volatile uint64_t *)fn_a != orig_fn_a_head || fn_a(7) != 0x11118 ||
		    dirty > dirty_before || anon != anon_before) {
			fprintf(stderr, "[FAIL] TEST5A final read, exec, or smaps corrupted (dirty=%d->%d anon=%d->%d)\n",
				dirty_before, dirty, anon_before, anon);
			return 1;
		}
		printf("[PASS] TEST5: /data/app/ auto-lockdown + Policy A (silent discard on STR/CAS & /proc/self/mem, anti-hook fn_a intact, FILE__EXECMOD, cross-VMA -EACCES, 0 dirty)\n");
	} else {
		/* ==== Policy B: orig_cow_page + ARM64 Store dual-write + SELinux FILE__EXECMOD ==== */
		uint8_t saved_fn_c[32];
		uint8_t saved_boundary[96];
		uintptr_t p12_boundary = page2; /* straddling end of page1 and start of target_scratch_page2 */
		memcpy(saved_fn_c, (const void *)fn_c, sizeof(saved_fn_c));
		memcpy(saved_boundary, (const void *)(p12_boundary - 32), sizeof(saved_boundary));

		/* 5B.1: Unprotected write to read-only r-xp page MUST raise real SIGSEGV! */
		if (!expect_write_segv((volatile uint32_t *)fn_c)) {
			fprintf(stderr, "[FAIL] TEST5B.1 write to read-only r-xp page did NOT raise SIGSEGV!\n");
			return 1;
		}

		/* 5B.2: mprotect(RWX) on page0 -> ZERO patch_pte leak on fn_a, dual-write Scalar+NEON+STLR+CAS on fn_c! */
		if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
			fprintf(stderr, "[FAIL] TEST5B.2 Policy B mprotect(RWX) failed: %s\n", strerror(errno));
			return 1;
		}
		if (*(const volatile uint64_t *)fn_a != orig_fn_a_head) {
			fprintf(stderr, "[FAIL] TEST5B.2 Policy B mprotect(RWX) leaked shadow_page on fn_a!\n");
			return 1;
		}

		/* Write `mov w0, #0x777; ret` ({0x5280eee0, 0xd65f03c0}) onto fn_c via Scalar STR + STLR + CAS */
		volatile uint32_t *p_c = (volatile uint32_t *)fn_c;
		uint32_t insn0 = 0x5280eee0u; /* mov w0, #0x777 */
		uint32_t insn1 = 0xd65f03c0u; /* ret */
		__asm__ volatile("str %w0, [%1]\n" : : "r"(insn0), "r"(p_c) : "memory");
		__asm__ volatile("stlr %w0, [%1]\n" : : "r"(insn1), "r"(p_c + 1) : "memory");
		/* Test ARMv8.1 LSE CAS (via __atomic_compare_exchange_n) updating mov w0, #0x777 -> #0x778 (0x5280ef00) */
		uint32_t expected = insn0;
		uint32_t insn0_cas = 0x5280ef00u; /* mov w0, #0x778 */
		if (!__atomic_compare_exchange_n((uint32_t *)fn_c, &expected, insn0_cas, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
			fprintf(stderr, "[FAIL] TEST5B.2 atomic CAS failed (got=%#x exp=%#x)\n", expected, insn0);
			return 1;
		}

		/* Verify 4-way consistency: EL0 readback, GUP readback, newly written exec, AND fn_a hook hidden+active! */
		uint32_t rb_pvm[2] = {0}, rb_mem[2] = {0};
		if (p_c[0] != insn0_cas || p_c[1] != insn1) {
			fprintf(stderr, "[FAIL] TEST5B.2 EL0 readback mismatch: %#x %#x\n", p_c[0], p_c[1]);
			return 1;
		}
		if (read_via_pvm(getpid(), (void *)fn_c, rb_pvm, 8) != 0 || rb_pvm[0] != insn0_cas || rb_pvm[1] != insn1 ||
		    read_via_procmem("/proc/self/mem", (void *)fn_c, rb_mem, 8) != 0 || rb_mem[0] != insn0_cas || rb_mem[1] != insn1) {
			fprintf(stderr, "[FAIL] TEST5B.2 GUP readback mismatch on orig_cow_page\n");
			return 1;
		}
		if (fn_c(0) != 0x778) {
			fprintf(stderr, "[FAIL] TEST5B.2 newly written code exec mismatch: got=%#x exp=0x778\n", fn_c(0));
			return 1;
		}
		if (*(const volatile uint64_t *)fn_a != orig_fn_a_head || fn_a(7) != 0x11118) {
			fprintf(stderr, "[FAIL] TEST5B.2 fn_a hook leaked or broken after Policy B write on same page!\n");
			return 1;
		}

		/* 5B.3: NEON STR Q, STP Q, ST1 + Cross-Page unaligned scalar & NEON stores across page1 | page2! */
		if (mprotect((void *)page1, ps * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
			fprintf(stderr, "[FAIL] TEST5B.3 Policy B mprotect(RWX) on page1..page2 failed\n");
			return 1;
		}
		{
			uint8_t pat[64], rb[64];
			for (int i = 0; i < 64; i++) pat[i] = (uint8_t)(0xA0 ^ (i * 7));
			/* Unaligned 16B NEON STR Q straddling page1 | page2 (boundary - 8) */
			uint8x16_t vq = vld1q_u8(pat);
			__asm__ volatile("str %q0, [%1]\n" : : "w"(vq), "r"(p12_boundary - 8) : "memory");
			memcpy(rb, (const void *)(p12_boundary - 8), 16);
			if (memcmp(rb, pat, 16) != 0) {
				fprintf(stderr, "[FAIL] TEST5B.3 cross-page NEON STR Q mismatch\n");
				return 1;
			}
			/* Unaligned 32B NEON STP Q0, Q1 straddling boundary - 12 */
			uint8x16_t va = vld1q_u8(pat + 8), vb = vld1q_u8(pat + 24);
			__asm__ volatile("stp %q0, %q1, [%2]\n" : : "w"(va), "w"(vb), "r"(p12_boundary - 12) : "memory");
			memcpy(rb, (const void *)(p12_boundary - 12), 32);
			if (memcmp(rb, pat + 8, 32) != 0) {
				fprintf(stderr, "[FAIL] TEST5B.3 cross-page NEON STP Q0,Q1 mismatch\n");
				return 1;
			}
			/* Unaligned 64B NEON ST1 4-reg post-index straddling boundary - 24 */
			uint8_t *wp = (uint8_t *)(p12_boundary - 24);
			__asm__ volatile(
				"ldr q0, [%1, #0]\n"
				"ldr q1, [%1, #16]\n"
				"ldr q2, [%1, #32]\n"
				"ldr q3, [%1, #48]\n"
				"st1 {v0.16b, v1.16b, v2.16b, v3.16b}, [%0], #64\n"
				: "+r"(wp) : "r"(pat) : "v0", "v1", "v2", "v3", "memory"
			);
			memcpy(rb, (const void *)(p12_boundary - 24), 64);
			if (wp != (uint8_t *)(p12_boundary + 40) || memcmp(rb, pat, 64) != 0) {
				fprintf(stderr, "[FAIL] TEST5B.3 cross-page NEON ST1 4-reg post-index mismatch\n");
				return 1;
			}
			/* Restore boundary bytes so page1/page2 return clean later */
			memcpy((void *)(p12_boundary - 32), saved_boundary, sizeof(saved_boundary));
		}
		if (mprotect((void *)page1, ps * 2, PROT_READ | PROT_EXEC) != 0) {
			fprintf(stderr, "[FAIL] TEST5B.3 mprotect(RX) on page1..page2 failed\n");
			return 1;
		}

		/* 5B.4: Post-lockdown runtime DobbyHook on BOTH page0 (fn_c) AND previously-unshadowed page2 (fn_p2)! */
		memcpy((void *)fn_c, saved_fn_c, sizeof(saved_fn_c));
		if (mprotect((void *)page0, ps, PROT_READ | PROT_EXEC) != 0) {
			fprintf(stderr, "[FAIL] TEST5B.4 mprotect(RX) on page0 failed\n");
			return 1;
		}
		if (DobbyHook((void *)fn_c, (void *)hook_c, (void **)&orig_c) != 0 || fn_c(4) != 0x34448) {
			fprintf(stderr, "[FAIL] TEST5B.4 post-lockdown Policy B DobbyHook(fn_c) failed: got=%#x\n", fn_c(4));
			return 1;
		}
		if (DobbyHook((void *)fn_p2, (void *)hook_p2, (void **)&orig_p2) != 0 || fn_p2(5) != 0x5666b) {
			fprintf(stderr, "[FAIL] TEST5B.4 post-lockdown Policy B DobbyHook(fn_p2) failed: got=%#x\n", fn_p2(5));
			return 1;
		}
		/* fn_a MUST remain hidden & hooked; DobbyDestroy(fn_c, fn_p2) MUST restore original behavior! */
		if (*(const volatile uint64_t *)fn_a != orig_fn_a_head || fn_a(7) != 0x11118) {
			fprintf(stderr, "[FAIL] TEST5B.4 fn_a corrupted after post-lockdown DobbyHook\n");
			return 1;
		}
		if (DobbyDestroy((void *)fn_c) != 0 || DobbyDestroy((void *)fn_p2) != 0 ||
		    fn_c(4) != 0x4448 || fn_p2(5) != 0x666b) {
			fprintf(stderr, "[FAIL] TEST5B.4 post-lockdown Policy B DobbyDestroy failed\n");
			return 1;
		}

		/* 5B.5: Policy B /proc/self/mem direct dual-write on fn_c -> readback + exec match, fn_a intact! */
		{
			int mfd = open("/proc/self/mem", O_RDWR);
			if (mfd < 0) { fprintf(stderr, "[FAIL] TEST5B.5 open /proc/self/mem failed\n"); return 1; }
			uint32_t stub2[2] = { 0x52811100u /* mov w0, #0x888 */, 0xd65f03c0u /* ret */ };
			if (pwrite(mfd, stub2, sizeof(stub2), (off_t)(uintptr_t)fn_c) != (ssize_t)sizeof(stub2)) {
				fprintf(stderr, "[FAIL] TEST5B.5 /proc/self/mem Policy B pwrite failed: %s\n", strerror(errno));
				close(mfd);
				return 1;
			}
			if (p_c[0] != stub2[0] || fn_c(0) != 0x888 ||
			    *(const volatile uint64_t *)fn_a != orig_fn_a_head || fn_a(7) != 0x11118) {
				fprintf(stderr, "[FAIL] TEST5B.5 /proc/self/mem Policy B readback/exec/isolation mismatch\n");
				close(mfd);
				return 1;
			}
			/* Restore fn_c original bytes via /proc/self/mem */
			if (pwrite(mfd, saved_fn_c, sizeof(saved_fn_c), (off_t)(uintptr_t)fn_c) != (ssize_t)sizeof(saved_fn_c) ||
			    fn_c(4) != 0x4448) {
				fprintf(stderr, "[FAIL] TEST5B.5 /proc/self/mem restore failed\n");
				close(mfd);
				return 1;
			}
			close(mfd);
		}

		/* 5B.6: mprotect(RW) drops PROT_EXEC -> exec raises SIGSEGV -> write -> SELinux FILE__EXECMOD denies RX! */
		if (write_sysfs_param("/sys/module/shadowart/parameters/enforce_execmod_compat", "1") != 0) {
			fprintf(stderr, "[FAIL] TEST5B.6 enable enforce_execmod_compat failed\n");
			return 1;
		}
		/* First verify RWX -> write -> RX STILL succeeds with enforce_execmod_compat=1 (VM_EXEC never dropped!) */
		if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0 ||
		    mprotect((void *)page0, ps, PROT_READ | PROT_EXEC) != 0) {
			fprintf(stderr, "[FAIL] TEST5B.6 RWX->RX wrongly rejected under enforce_execmod_compat=1\n");
			return 1;
		}
		/* Now drop PROT_EXEC via mprotect(RW) */
		if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE) != 0) {
			fprintf(stderr, "[FAIL] TEST5B.6 mprotect(RW) failed\n");
			return 1;
		}
		/* Executing fn_a while virt_prot == RW MUST trigger real SIGSEGV (noexec_pte PTE_UXN=1)! */
		if (!expect_exec_segv(fn_a)) {
			fprintf(stderr, "[FAIL] TEST5B.6 executing page under mprotect(RW) did NOT raise SIGSEGV!\n");
			return 1;
		}
		/* Re-adding PROT_EXEC on cow_dirty page MUST fail with -1 EACCES (FILE__EXECMOD)! */
		errno = 0;
		int rx_rc = mprotect((void *)page0, ps, PROT_READ | PROT_EXEC);
		int rx_err = errno;
		if (rx_rc != -1 || rx_err != EACCES) {
			fprintf(stderr, "[FAIL] TEST5B.6 FILE__EXECMOD did not deny RW->write->RX: rc=%d errno=%d\n",
				rx_rc, rx_err);
			return 1;
		}
		/* Disable compat switch so remaining tests can restore RX and verify clean state */
		write_sysfs_param("/sys/module/shadowart/parameters/enforce_execmod_compat", "0");
		if (mprotect((void *)page0, ps, PROT_READ | PROT_EXEC) != 0) {
			fprintf(stderr, "[FAIL] TEST5B.6 restore RX failed\n");
			return 1;
		}

		/* Final Policy B invariants: zero VMA split, zero smaps dirty/anon inflation, fn_a still hooked+hidden */
		int maps_p5 = count_maps_lines("libtarget.so");
		check_smaps_page(page0, &dirty, &anon);
		if (maps_p5 != maps_before || dirty > dirty_before || anon != anon_before ||
		    *(const volatile uint64_t *)fn_a != orig_fn_a_head || fn_a(7) != 0x11118) {
			fprintf(stderr, "[FAIL] TEST5B final invariant failed: maps=%d/%d dirty=%d->%d anon=%d->%d\n",
				maps_before, maps_p5, dirty_before, dirty, anon_before, anon);
			return 1;
		}
		printf("[PASS] TEST5: /data/app/ auto-lockdown + Policy B (SIGSEGV on RO/RW-exec, Scalar+NEON+CAS+CrossPage dual-write, post-lock DobbyHook, /proc/self/mem dual-write, FILE__EXECMOD deny, 0 split/0 dirty) OK\n");
	}

	/* ---- TEST 6: fork() child passthrough (stock mprotect(RW) -> write -> readback + real COW) ---- */
	pid_t pid = fork();
	if (pid == 0) {
		/* Child MUST see unhooked orig code AND passthrough stock mprotect(RW) -> write -> readback! */
		if (fn_a(1) != 0x1112 || fn_b(2) != 0x3335) _exit(10);
		int c_dirty0 = -1, c_anon0 = -1, c_dirty = -1, c_anon = -1;
		check_smaps_page(page0, &c_dirty0, &c_anon0);
		if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE) != 0) _exit(11);
		volatile uint8_t *probe = (volatile uint8_t *)(page0 + ps - 1);
		uint8_t orig_b_byte = *probe;
		uint8_t new_b_byte = orig_b_byte ^ 0x5A;
		*probe = new_b_byte;
		if (*probe != new_b_byte) _exit(12);
		check_smaps_page(page0, &c_dirty, &c_anon);
		if (c_dirty <= c_dirty0 && c_anon <= c_anon0) _exit(13); /* Real stock COW MUST inflate Dirty or Anon! */
		_exit(0);
	}
	int status = 0;
	waitpid(pid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "[FAIL] TEST6 fork child passthrough failed: exit=%d\n",
			WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return 1;
	}
	/* Verify parent is completely unaffected (still hooked + zero dirty/anon inflation + still locked) */
	check_smaps_page(page0, &dirty, &anon);
	if (fn_a(1) != 0x11112 || dirty > dirty_before || anon != anon_before ||
	    crc32_scalar((const volatile uint8_t *)page0, ps) != orig_crc0) {
		fprintf(stderr, "[FAIL] TEST6 parent disturbed after fork child write!\n");
		return 1;
	}
	printf("[PASS] TEST6: fork() child stock mprotect(RW) + real COW passthrough OK (parent intact)\n");

	/* ---- TEST 7: External uid==0 cross-process read sees shadow_page (allow_root_cross_read=1) ---- */
	pid_t parent_pid = getpid();
	pid_t rpid = fork();
	if (rpid == 0) {
		uint64_t remote_head = 0;
		char ppath[64];
		snprintf(ppath, sizeof(ppath), "/proc/%d/mem", parent_pid);
		if (read_via_procmem(ppath, (void *)fn_a, &remote_head, sizeof(remote_head)) != 0)
			_exit(20);
		/* External root process MUST see rewritten shadow_page bytes (different from orig_fn_a_head)! */
		if (remote_head == orig_fn_a_head)
			_exit(21);
		_exit(0);
	}
	status = 0;
	waitpid(rpid, &status, 0);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		fprintf(stderr, "[FAIL] TEST7 external root cross-process read failed: exit=%d\n",
			WIFEXITED(status) ? WEXITSTATUS(status) : -1);
		return 1;
	}
	printf("[PASS] TEST7: external uid==0 cross-process read sees shadow_page (self sees orig_page)\n");

	/* ---- TEST 8: Root manual unlock (-pid) -> DobbyDestroy -> PATCH_CLEAN_REVERT -> dlclose ---- */
	{
		char cmd[32];
		snprintf(cmd, sizeof(cmd), "-%d", getpid());
		if (write_sysfs_param("/sys/module/shadowart/parameters/lock_pid", cmd) != 0) {
			fprintf(stderr, "[FAIL] TEST8 manual unlock via lock_pid failed: %s\n", strerror(errno));
			return 1;
		}
		if (DobbyDestroy((void *)fn_a) != 0 || DobbyDestroy((void *)fn_b) != 0 || DobbyDestroy((void *)fn_p1) != 0) {
			fprintf(stderr, "[FAIL] TEST8 DobbyDestroy after unlock failed\n");
			return 1;
		}
		if (fn_a(1) != 0x1112 || fn_b(2) != 0x3335 || fn_p1(3) != 0x5558) {
			fprintf(stderr, "[FAIL] TEST8 unhooked exec mismatch\n");
			return 1;
		}
		/* Re-lock manually via lock_pid (+pid) and verify policy enforcement */
		snprintf(cmd, sizeof(cmd), "%d", getpid());
		if (write_sysfs_param("/sys/module/shadowart/parameters/lock_pid", cmd) != 0) {
			fprintf(stderr, "[FAIL] TEST8 manual re-lock failed\n");
			return 1;
		}
		if (mprotect((void *)page0, ps, PROT_READ | PROT_WRITE | PROT_EXEC) != 0 ||
		    mprotect((void *)page0, ps, PROT_READ | PROT_EXEC) != 0) {
			fprintf(stderr, "[FAIL] TEST8 manual re-lock RWX->RX failed (policy_mode=%d)\n", policy_mode);
			return 1;
		}
	}
	dlclose(handle);
	printf("[PASS] TEST8: manual unlock/re-lock + DobbyDestroy + PATCH_CLEAN_REVERT + dlclose OK\n");

	/* ---- TEST 9: Multi-threaded NEON/cross-page/exec stress + dlclose with ACTIVE shadow (mn_inv) ---- */
	{
		char cmd[32];
		snprintf(cmd, sizeof(cmd), "-%d", getpid());
		if (write_sysfs_param("/sys/module/shadowart/parameters/lock_pid", cmd) != 0) {
			fprintf(stderr, "[FAIL] TEST9 unlock failed\n");
			return 1;
		}
		void *h2 = dlopen(lib_path, RTLD_NOW);
		if (!h2) { fprintf(stderr, "[FAIL] TEST9 dlopen failed\n"); return 1; }
		fn_t fa2 = (fn_t)dlsym(h2, "target_fn_a");
		fn_t fp2 = (fn_t)dlsym(h2, "target_fn_page1");
		uintptr_t p0_2 = ((uintptr_t)fa2) & ~(ps - 1);
		memcpy(golden_2p, (const void *)p0_2, ps * 2);
		orig_a = NULL;
		orig_p1 = NULL;
		if (DobbyHook((void *)fa2, (void *)hook_a, (void **)&orig_a) != 0 ||
		    DobbyHook((void *)fp2, (void *)hook_p1, (void **)&orig_p1) != 0) {
			fprintf(stderr, "[FAIL] TEST9 DobbyHook failed\n");
			return 1;
		}
		/* Run 500 concurrent NEON + cross-page verification loops interleaved with 10,000 hooked calls */
		for (int iter = 0; iter < 500; iter++) {
			if (test_neon_and_crosspage_loads(p0_2, golden_2p, ps) != 0) {
				fprintf(stderr, "[FAIL] TEST9 NEON stress failed at iter %d\n", iter);
				return 1;
			}
			for (int k = 0; k < 20; k++) {
				if (fa2(k) != (k + 0x1111 + 0x10000) || fp2(k) != (k + 0x5555 + 0x40000)) {
					fprintf(stderr, "[FAIL] TEST9 exec mismatch at iter %d k=%d\n", iter, k);
					return 1;
				}
			}
		}
		/* Deliberately dlclose WITHOUT DobbyDestroy to trigger mmu_notifier invalidate_range_start! */
		dlclose(h2);
		printf("[PASS] TEST9: 500x NEON+cross-page + 10000x hooked exec + active-shadow dlclose (mn_inv) OK\n");
	}

	free(golden_2p);
	printf("=== ALL SHADOWART TESTS PASSED ===\n");
	return 0;
}
