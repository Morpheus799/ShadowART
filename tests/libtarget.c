#include <stdint.h>
#include <stddef.h>

/*
 * ShadowART target test library:
 *  - Page 0 (aligned 64KB): target_fn_a, target_fn_b, target_fn_literal, target_inpage_gadget
 *    (all on the SAME 4KB page so we test multi-hook, in-page literal pool, and in-page gadget blocking!)
 *  - Plus 16 contiguous 4KB pages (64KB total) in .text so we can test cross-page loads
 *    (shadow page <-> adjacent normal page AND shadow page <-> adjacent shadow page)
 *    and PTE_CONT contiguous unfolding!
 */

__attribute__((noinline, aligned(65536)))
int target_fn_a(int x)
{
	volatile int v = x;
	return v + 0x1111;
}

__attribute__((noinline))
int target_fn_b(int x)
{
	volatile int v = x;
	return v + 0x3333;
}

__attribute__((noinline))
int target_fn_c(int x)
{
	volatile int v = x;
	return v + 0x4444;
}

__attribute__((noinline))
uint64_t target_fn_literal(int idx)
{
	uint64_t val;
	__asm__ volatile(
		"ldr %0, 1f\n"
		"b 2f\n"
		".balign 8\n"
		"1: .quad 0x1122334455667788\n"
		"2:\n"
		: "=r"(val)
	);
	return val + (uint64_t)idx;
}

/*
 * In-page gadget on the SAME 4KB page as target_fn_a:
 * Simulates an attacker jumping into a legitimate `ldr x0, [x0]` gadget inside libart.so
 * to try reading hooked bytes from the same page! Under tightened self-read, this MUST
 * return orig_page bytes, NEVER shadow_page bytes!
 */
__attribute__((noinline))
uint64_t target_inpage_gadget(const uint64_t *ptr)
{
	uint64_t val;
	__asm__ volatile("ldr %0, [%1]\n" : "=r"(val) : "r"(ptr));
	return val;
}

#ifndef TARGET_PAGE_ALIGN
#define TARGET_PAGE_ALIGN 4096
#endif

/* Second page (TARGET_PAGE_ALIGN after target_fn_a) for cross-page shadow<->shadow tests */
__attribute__((noinline, aligned(TARGET_PAGE_ALIGN)))
int target_fn_page1(int x)
{
	volatile int v = x;
	return v + 0x5555;
}

/* Third page (2 * TARGET_PAGE_ALIGN after target_fn_a): leading 128B NOP scratch for cross-page store tests + fn_page2 */
__attribute__((noinline, aligned(TARGET_PAGE_ALIGN)))
void target_scratch_page2(void)
{
	__asm__ volatile(
		".rept 32\n"
		"nop\n"
		".endr\n"
	);
}

__attribute__((noinline))
int target_fn_page2(int x)
{
	volatile int v = x;
	return v + 0x6666;
}

/* Pad remaining pages inside the 64KB aligned block with deterministic code */
__attribute__((noinline, aligned(65536)))
int target_fn_after_64k(int x)
{
	volatile int v = x;
	return v + 0x7777;
}
