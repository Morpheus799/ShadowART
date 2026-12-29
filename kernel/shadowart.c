// SPDX-License-Identifier: GPL-2.0
/*
 * ShadowART: Passive Transparent Execute-Only Shadow Page LKM for Android 15/16 GKI 6.6/6.12 ARM64
 *
 * Core capabilities:
 *  1. Full ARM64 Load emulation in fault_info[0x0f]:
 *     - Scalar loads (LDR/LDRB/LDRH/LDRSB/LDRSH/LDRSW imm/unscaled/pre/post/reg/literal,
 *       LDP/LDNP integer, LDAR/LDARB/LDARH/LDAPR/LDAPRB/LDAPRH).
 *     - NEON/FPSIMD vector & FP loads (LDR/LDUR/pre/post/reg/literal B/H/S/D/Q,
 *       LDP/LDNP S/D/Q, LD1 1..4 regs, LD2/LD3/LD4, LD1R, LD1 single-lane) via
 *       exported kernel_neon_begin()/kernel_neon_end() + uw.fpsimd_state (+ SVE sync).
 *     - Cross-page unaligned load support across shadow/shadow and shadow/normal boundaries.
 *  2. ARM64 PTE_CONT contiguous block BBM unfolding (4KB CONT_PTES=16 / 16KB CONT_PTES=128)
 *     + PAGE_SIZE/PAGE_MASK/PAGE_SHIFT generic math throughout.
 *  3. Tightened in-page self-read (default orig_page; sole narrow exception for unrewritable
 *     non-48-bit `LDR Xt, #8; BR Xt` literal jump stub differing from orig_page),
 *     per-page patch_refcnt for nested/concurrent mprotect on same page,
 *     and fork() child mprotect passthrough (stock orig_sys_mprotect).
 *  4. Passive stage transition (STAGE_INIT -> STAGE_LOCKED) on first mmap of lockdown_prefix
 *     (default "/data/app/") + root-only lock_pid control + Policy A (silent discard on shadow_page)
 *     / Policy B (dual-write) + cross-process root read policy (allow_root_cross_read).
 *
 * Locking discipline:
 *  - Never nest ctx->lock with ptl (page table spinlock).
 *  - Never sleep (copy_from_user, kmalloc(GFP_KERNEL), caches_clean_inval_pou) while holding
 *    spinlocks or inside kernel_neon_begin()/kernel_neon_end().
 */

#include <linux/module.h>
#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/dcache.h>
#include <linux/limits.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mmu_notifier.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/pid.h>
#include <linux/cred.h>
#include <linux/highmem.h>
#include <linux/vmalloc.h>
#include <linux/kprobes.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/workqueue.h>
#include <linux/atomic.h>
#include <linux/uio.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/ptrace.h>
#include <linux/delay.h>
#include <linux/rcupdate.h>
#include <linux/hashtable.h>
#include <linux/mutex.h>
#include <linux/perf_event.h>
#include <linux/tracepoint.h>
#include <linux/task_work.h>
#include <linux/cpuhotplug.h>
#include <linux/compat.h>
#include <uapi/linux/sched.h>

#include <asm/pgtable.h>
#include <asm/tlbflush.h>
#include <asm/cacheflush.h>
#include <asm/esr.h>
#include <asm/cpufeature.h>
#include <asm/memory.h>
#include <asm/ptrace.h>
#include <asm/neon.h>
#include <asm/simd.h>
#include <asm/fpsimd.h>
#include <asm/syscall.h>
#include <asm/unistd.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("ShadowART");
MODULE_DESCRIPTION("ShadowART passive transparent Execute-Only shadow page LKM (Android 15/16 GKI 6.6/6.12 ARM64)");
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif

static char target_so_buf[256] = "libart.so";

static char *lockdown_prefix = "/data/app/";
module_param(lockdown_prefix, charp, 0644);
MODULE_PARM_DESC(lockdown_prefix, "File path prefix whose first mmap triggers STAGE_LOCKED (default: /data/app/)");

static bool enabled = true;
module_param(enabled, bool, 0644);
MODULE_PARM_DESC(enabled, "Master switch: 1=enable shadow page interception for new processes, 0=bypass");

static bool default_enabled = true;
module_param(default_enabled, bool, 0644);
MODULE_PARM_DESC(default_enabled, "Default behavior for UIDs without an explicit rule: 1=protect with policy_mode, 0=whitelist-only");

static bool allow_root_cross_read = true;
module_param(allow_root_cross_read, bool, 0644);
MODULE_PARM_DESC(allow_root_cross_read, "Allow external uid==0 cross-process reads to see shadow_page (default: true)");

static int policy_mode = 1;
module_param(policy_mode, int, 0644);
MODULE_PARM_DESC(policy_mode, "Default post-lockdown write policy: 0=Policy A (silent discard: write orig_cow_page only, keep shadow_page), 1=Policy B (dual-write: orig_cow_page + shadow_page)");

static bool enforce_execmod_compat = false;
module_param(enforce_execmod_compat, bool, 0644);
MODULE_PARM_DESC(enforce_execmod_compat, "Enforce FILE__EXECMOD denial on Policy B RW->write->RX even when SELinux policy is not loaded (default: false)");

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
typedef ssize_t (*file_read_fn_t)(struct file *, char __user *, size_t, loff_t *);
typedef ssize_t (*file_write_fn_t)(struct file *, const char __user *, size_t, loff_t *);
typedef int (*file_release_fn_t)(struct inode *, struct file *);
typedef int (*security_file_mprotect_fn_t)(struct vm_area_struct *, unsigned long, unsigned long);
typedef int (*force_sig_fault_fn_t)(int sig, int code, void __user *addr);
typedef int (*task_work_add_fn_t)(struct task_struct *, struct callback_head *,
				  enum task_work_notify_mode);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
typedef int (*dequeue_signal_fn_t)(sigset_t *, kernel_siginfo_t *, enum pid_type *);
#else
typedef int (*dequeue_signal_fn_t)(struct task_struct *, sigset_t *,
				   kernel_siginfo_t *, enum pid_type *);
#endif
typedef bool (*fixup_exception_fn_t)(struct pt_regs *regs);

static kallsyms_lookup_name_t sym_kallsyms_lookup_name;
static security_file_mprotect_fn_t sym_security_file_mprotect;
static force_sig_fault_fn_t sym_force_sig_fault;
static task_work_add_fn_t sym_task_work_add;
static dequeue_signal_fn_t sym_dequeue_signal;
static fixup_exception_fn_t sym_fixup_exception;

static const syscall_fn_t *k_sys_call_table;
static const struct file_operations *k_proc_mem_fops;
static struct file_operations shadow_proc_mem_fops;
static struct tracepoint *tp_sys_enter;
static struct tracepoint *tp_sys_exit;

static DEFINE_PER_CPU(struct perf_event *, shadow_perf_ev);
static int shadow_cpuhp_state = -1;
static atomic_t g_active_mm_cnt = ATOMIC_INIT(0);
static atomic_t g_inflight_works = ATOMIC_INIT(0);

/*
 * kCFI (CONFIG_CFI_CLANG) wrappers for kernel functions resolved via kallsyms_lookup_name:
 * These functions are called directly (not address-taken) in vmlinux, so they may lack a
 * kCFI type-hash preamble at [func - 4]. Mark wrappers noinline + __nocfi so Clang never
 * emits a kCFI check or inlines the indirect BLR into a checked caller.
 */
static noinline unsigned long __nocfi
shadow_kallsyms_lookup(const char *name)
{
	return sym_kallsyms_lookup_name(name);
}

static noinline int __nocfi
shadow_call_security_file_mprotect(struct vm_area_struct *vma,
				   unsigned long reqprot,
				   unsigned long prot)
{
	return sym_security_file_mprotect(vma, reqprot, prot);
}

static noinline int __nocfi
shadow_call_force_sig_fault(int sig, int code, void __user *addr)
{
	return sym_force_sig_fault(sig, code, addr);
}

static noinline int __nocfi
shadow_call_task_work_add(struct task_struct *task, struct callback_head *twork,
			  enum task_work_notify_mode mode)
{
	return sym_task_work_add(task, twork, mode);
}

static noinline int __nocfi
shadow_call_dequeue_signal(struct task_struct *task, sigset_t *mask,
			   kernel_siginfo_t *info, enum pid_type *type)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
	(void)task;
	return sym_dequeue_signal(mask, info, type);
#else
	return sym_dequeue_signal(task, mask, info, type);
#endif
}

static noinline bool __nocfi
shadow_call_fixup_exception(struct pt_regs *regs)
{
	return sym_fixup_exception(regs);
}

static syscall_fn_t      orig_sys_mprotect;
static syscall_fn_t      orig_sys_clone;
static syscall_fn_t      orig_sys_clone3;
static syscall_fn_t      orig_sys_process_vm_readv;
static syscall_fn_t      orig_sys_ptrace;
static syscall_fn_t      orig_sys_write;
static syscall_fn_t      orig_sys_pwrite64;
static syscall_fn_t      orig_sys_writev;
static syscall_fn_t      orig_sys_pwritev;
static syscall_fn_t      orig_sys_pwritev2;
static syscall_fn_t      orig_sys_sendto;
static syscall_fn_t      orig_sys_sendmsg;
static file_read_fn_t    orig_proc_mem_read;
static file_write_fn_t   orig_proc_mem_write;
static file_release_fn_t orig_proc_mem_release;

static bool tp_enter_installed;
static bool tp_exit_installed;

/* Global diagnostics */
static atomic64_t stat_mprotect_intercepts;
static atomic64_t stat_ext_read_faults;
static atomic64_t stat_neon_read_faults;
static atomic64_t stat_cross_page_reads;
static atomic64_t stat_self_read_faults;
static atomic64_t stat_inpage_gadget_orig;
static atomic64_t stat_cm_faults;
static atomic64_t stat_unhandled_faults;
static atomic64_t stat_stubs_rewritten;
static atomic64_t stat_cont_unfolds;
static atomic64_t stat_nested_patch_opens;
static atomic64_t stat_auto_lockdowns;
static atomic64_t stat_manual_lockdowns;
static atomic64_t stat_locked_write_denies;
static atomic64_t stat_mem_write_denies;
static atomic64_t stat_store_emul;
static atomic64_t stat_neon_write_faults;
static atomic64_t stat_cross_page_writes;
static atomic64_t stat_cow_pages_alloc;
static atomic64_t stat_execmod_denies;
static atomic64_t stat_mem_write_dual;
static atomic64_t stat_silent_discards;
static atomic64_t stat_gup_pvm_fixes;
static atomic64_t stat_gup_mem_fixes;
static atomic64_t stat_root_cross_bypass;
static atomic64_t stat_fork_guards;
static atomic64_t stat_fork_mprotect_passthru;
static atomic64_t stat_mn_releases;
static atomic64_t stat_mn_invalidates;
static atomic64_t stat_el1_write_scrubs;
static atomic64_t stat_el1_ldtr_emul;
static atomic64_t stat_el1_fixups;

enum shadow_state {
	STATE_PATCHING = 1,
	STATE_SHADOW_EXEC = 2,
};

struct shadow_page_entry {
	struct list_head node;
	unsigned long page_va;
	struct page *orig_page;
	struct page *orig_cow_page; /* Policy B: lazy process-private copy for post-lockdown writes */
	struct page *shadow_page;
	pte_t orig_pte;
	pte_t patch_pte;
	pte_t exec_pte;
	pte_t noexec_pte;           /* Policy B: Execute-Only + PTE_UXN=1 when virt_prot drops PROT_EXEC */
	enum shadow_state state;
	int patch_refcnt;
	unsigned long virt_prot;    /* Policy B: tracked virtual PROT_READ|PROT_WRITE|PROT_EXEC */
	bool cow_dirty;             /* Policy B: true after post-lockdown write (emulates anon_vma) */
};

struct shadow_mm_ctx {
	struct mmu_notifier mn;
	struct hlist_node hash_node;
	struct list_head unload_node;
	struct rcu_head rcu;
	struct work_struct put_work;
	struct mm_struct *mm;
	spinlock_t lock;
	struct list_head pages;
	atomic_t registered;
	atomic_t put_scheduled;
	bool in_htable;
	bool dead;
	atomic_t locked;      /* STAGE_LOCKED: post-lockdown Policy A (silent discard) / Policy B (dual-write) */
	atomic_t passthrough; /* Forked child of shadowed parent: pass mprotect straight through */
	atomic_t policy_mode; /* Per-process snapshot: 0=Policy A (silent discard), 1=Policy B (dual-write) */
	atomic64_t exec_min_va; /* Lockless envelope min VA of STATE_SHADOW_EXEC pages */
	atomic64_t exec_max_va; /* Lockless envelope exclusive max VA (0 when none) */
};

enum shadow_uid_action {
	UID_ACT_OFF      = 0,
	UID_ACT_POLICY_A = 1,
	UID_ACT_POLICY_B = 2,
};

#define MAX_UID_RULES 512

struct shadow_uid_rule {
	u32 uid;
	u8 action;
};

struct shadow_uid_table {
	struct rcu_head rcu;
	int count;
	struct shadow_uid_rule rules[];
};

static DEFINE_SPINLOCK(g_cfg_lock);
static DEFINE_MUTEX(g_uid_write_mutex);
static struct shadow_uid_table __rcu *g_uid_tbl;

#define SHADOW_MM_HASH_BITS 8
static DEFINE_SPINLOCK(g_mm_lock);
static DEFINE_HASHTABLE(g_mm_htable, SHADOW_MM_HASH_BITS);
static struct workqueue_struct *shadow_wq;

static int resolve_uid_action(u32 uid)
{
	struct shadow_uid_table *tbl;
	int i, act = -1;

	if (!READ_ONCE(enabled))
		return UID_ACT_OFF;

	rcu_read_lock();
	tbl = rcu_dereference(g_uid_tbl);
	if (tbl) {
		for (i = 0; i < tbl->count; i++) {
			if (tbl->rules[i].uid == uid) {
				act = tbl->rules[i].action;
				break;
			}
		}
	}
	rcu_read_unlock();

	if (act >= 0)
		return act;
	if (!READ_ONCE(default_enabled))
		return UID_ACT_OFF;
	return (READ_ONCE(policy_mode) == 1) ? UID_ACT_POLICY_B : UID_ACT_POLICY_A;
}

/* ---------- Low-level Helpers ---------- */

static int resolve_kallsyms(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	int ret = register_kprobe(&kp);
	if (ret < 0)
		return ret;
	sym_kallsyms_lookup_name = (kallsyms_lookup_name_t)kp.addr;
	unregister_kprobe(&kp);
	return sym_kallsyms_lookup_name ? 0 : -ENOENT;
}

static inline pteval_t shadow_pte_replace_phys(pte_t orig_pte, phys_addr_t new_phys)
{
	pteval_t val = pte_val(orig_pte);
#ifdef PTE_ADDR_MASK
	val &= ~PTE_ADDR_MASK;
#elif defined(CONFIG_ARM64_PA_BITS_52)
	val &= ~(PTE_ADDR_LOW | (PTE_ADDR_HIGH & ~PTE_MAYBE_SHARED));
#else
	val &= ~PTE_ADDR_LOW;
#endif
	val |= __phys_to_pte_val(new_phys);
	return val;
}

static inline void shadow_flush_tlb_va(struct mm_struct *mm, unsigned long uaddr)
{
	unsigned long addr = __TLBI_VADDR(uaddr, ASID(mm));
	dsb(ishst);
	__tlbi(vale1is, addr);
	__tlbi_user(vale1is, addr);
	dsb(ish);
	isb();
}

static inline void shadow_write_pte_bbm(struct mm_struct *mm, unsigned long uaddr,
					pte_t *ptep, pte_t new_pte)
{
#ifdef set_ptes
	__set_pte(ptep, __pte(0));
	shadow_flush_tlb_va(mm, uaddr);
	__set_pte(ptep, new_pte);
#else
	set_pte(ptep, __pte(0));
	shadow_flush_tlb_va(mm, uaddr);
	set_pte(ptep, new_pte);
#endif
	dsb(ish);
	isb();
}

/*
 * ARM64 PTE_CONT unfolding:
 * On Android 15 GKI 6.6 (contpte backport), use the kernel's own exported
 * contpte_try_unfold() which performs full BBM + dirty/young preservation across
 * CONT_PTES without triggering set_pte()'s WARN_ON_ONCE(pte_valid_cont).
 * On older kernels without contpte_try_unfold, fall back to explicit BBM unfold.
 */
static void unfold_cont_pte_locked(struct mm_struct *mm, unsigned long page_va,
				   pte_t *ptep, pte_t orig_pte, pte_t *saved_buf)
{
#ifdef set_ptes
	(void)saved_buf;
	contpte_try_unfold(mm, page_va, ptep, orig_pte);
	dsb(ish);
	isb();
#else
	unsigned long block_va = page_va & CONT_PTE_MASK;
	unsigned long idx = (page_va - block_va) >> PAGE_SHIFT;
	pte_t *first_ptep = ptep - idx;
	unsigned long i;

	for (i = 0; i < CONT_PTES; i++) {
		pte_t cur = ptep_get(first_ptep + i);
		saved_buf[i] = __pte(pte_val(cur) & ~PTE_CONT);
		set_pte(first_ptep + i, __pte(0));
	}
	dsb(ishst);
	for (i = 0; i < CONT_PTES; i++) {
		unsigned long tva = __TLBI_VADDR(block_va + (i << PAGE_SHIFT), ASID(mm));
		__tlbi(vale1is, tva);
		__tlbi_user(vale1is, tva);
	}
	dsb(ish);
	isb();
	for (i = 0; i < CONT_PTES; i++)
		set_pte(first_ptep + i, saved_buf[i]);
	dsb(ish);
	isb();
#endif
	atomic64_inc(&stat_cont_unfolds);
	pr_info("shadowart: PTE_CONT_UNFOLD pid=%d block_va=%#lx cont_ptes=%lu\n",
		current->tgid, page_va & CONT_PTE_MASK, (unsigned long)CONT_PTES);
}

static pte_t *walk_to_pte_lock(struct mm_struct *mm, unsigned long addr,
			       spinlock_t **ptlp)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	pgd = pgd_offset(mm, addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		return NULL;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_leaf(*pmd))
		return NULL;

	return pte_offset_map_lock(mm, pmd, addr, ptlp);
}

static void restore_entry_pte_nolock(struct mm_struct *mm,
				     struct shadow_page_entry *e)
{
	spinlock_t *ptl;
	pte_t *ptep = walk_to_pte_lock(mm, e->page_va, &ptl);
	if (ptep) {
		pte_t cur = ptep_get(ptep);
		if (pte_present(cur) && pte_pfn(cur) == page_to_pfn(e->shadow_page))
			shadow_write_pte_bbm(mm, e->page_va, ptep, e->orig_pte);
		pte_unmap_unlock(ptep, ptl);
	}
}

static void free_entry(struct shadow_page_entry *e)
{
	if (!e)
		return;
	if (e->shadow_page)
		put_page(e->shadow_page);
	if (e->orig_cow_page)
		put_page(e->orig_cow_page);
	if (e->orig_page)
		put_page(e->orig_page);
	kfree(e);
}

static inline struct page *entry_read_page_locked(struct shadow_page_entry *e)
{
	return e->orig_cow_page ? e->orig_cow_page : e->orig_page;
}

/* ---------- MMU Notifier Lifecycle Guard ---------- */

static void shadow_mn_put_work(struct work_struct *work)
{
	struct shadow_mm_ctx *ctx = container_of(work, struct shadow_mm_ctx, put_work);
	mmu_notifier_put(&ctx->mn);
}

static struct mmu_notifier *shadow_mn_alloc(struct mm_struct *mm)
{
	struct shadow_mm_ctx *ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return ERR_PTR(-ENOMEM);
	ctx->mm = mm;
	spin_lock_init(&ctx->lock);
	INIT_LIST_HEAD(&ctx->pages);
	INIT_HLIST_NODE(&ctx->hash_node);
	INIT_LIST_HEAD(&ctx->unload_node);
	INIT_WORK(&ctx->put_work, shadow_mn_put_work);
	atomic_set(&ctx->registered, 0);
	atomic_set(&ctx->put_scheduled, 0);
	ctx->in_htable = false;
	ctx->dead = false;
	atomic_set(&ctx->locked, 0);
	atomic_set(&ctx->passthrough, 0);
	atomic_set(&ctx->policy_mode, (READ_ONCE(policy_mode) == 1) ? 1 : 0);
	atomic64_set(&ctx->exec_min_va, (s64)ULONG_MAX);
	atomic64_set(&ctx->exec_max_va, 0);
	return &ctx->mn;
}

/* Must be called with ctx->lock held (publishes widened bounds BEFORE PTE flip) */
static void update_exec_envelope_locked(struct shadow_mm_ctx *ctx)
{
	unsigned long lo = ULONG_MAX, hi = 0;
	struct shadow_page_entry *e;

	if (!ctx->dead) {
		list_for_each_entry(e, &ctx->pages, node) {
			if (e->state != STATE_SHADOW_EXEC)
				continue;
			if (e->page_va < lo)
				lo = e->page_va;
			if (e->page_va + PAGE_SIZE > hi)
				hi = e->page_va + PAGE_SIZE;
		}
	}

	if (hi == 0) {
		atomic64_set(&ctx->exec_max_va, 0);
		smp_wmb();
		atomic64_set(&ctx->exec_min_va, (s64)ULONG_MAX);
	} else {
		unsigned long old_lo = (unsigned long)atomic64_read(&ctx->exec_min_va);
		unsigned long old_hi = (unsigned long)atomic64_read(&ctx->exec_max_va);

		/* Expand monotonically first with barriers so concurrent readers never miss */
		if (lo < old_lo) {
			atomic64_set(&ctx->exec_min_va, (s64)lo);
			smp_wmb();
		}
		if (hi > old_hi) {
			atomic64_set(&ctx->exec_max_va, (s64)hi);
			smp_wmb();
		}
		atomic64_set(&ctx->exec_min_va, (s64)lo);
		atomic64_set(&ctx->exec_max_va, (s64)hi);
	}
}

static inline bool shadow_range_may_overlap(struct shadow_mm_ctx *ctx,
					    unsigned long start, size_t len)
{
	unsigned long hi, lo, end;

	if (len == 0)
		return false;
	hi = (unsigned long)atomic64_read(&ctx->exec_max_va);
	if (hi == 0)
		return false;
	smp_rmb();
	lo = (unsigned long)atomic64_read(&ctx->exec_min_va);
	if (lo >= hi)
		return false;
	start = untagged_addr(start);
	end = start + len;
	if (end < start)
		end = ULONG_MAX;
	return (start < hi) && (end > lo);
}

static bool shadow_range_has_exec_page(struct shadow_mm_ctx *ctx,
				       unsigned long start, size_t len)
{
	unsigned long end, flags;
	struct shadow_page_entry *e;
	bool hit = false;

	if (!shadow_range_may_overlap(ctx, start, len))
		return false;
	start = untagged_addr(start);
	end = start + len;
	if (end < start)
		end = ULONG_MAX;

	spin_lock_irqsave(&ctx->lock, flags);
	if (!ctx->dead) {
		list_for_each_entry(e, &ctx->pages, node) {
			if (e->state == STATE_SHADOW_EXEC &&
			    e->page_va < end && e->page_va + PAGE_SIZE > start) {
				hit = true;
				break;
			}
		}
	}
	spin_unlock_irqrestore(&ctx->lock, flags);
	return hit;
}

static void shadow_mn_free(struct mmu_notifier *mn)
{
	struct shadow_mm_ctx *ctx = container_of(mn, struct shadow_mm_ctx, mn);
	kfree_rcu(ctx, rcu);
}

static void shadow_mn_release(struct mmu_notifier *mn, struct mm_struct *mm)
{
	struct shadow_mm_ctx *ctx = container_of(mn, struct shadow_mm_ctx, mn);
	LIST_HEAD(to_free);
	struct shadow_page_entry *e, *tmp;
	unsigned long flags;

	atomic64_inc(&stat_mn_releases);

	spin_lock_irqsave(&ctx->lock, flags);
	WRITE_ONCE(ctx->dead, true);
	list_splice_init(&ctx->pages, &to_free);
	update_exec_envelope_locked(ctx);
	spin_unlock_irqrestore(&ctx->lock, flags);

	spin_lock_irqsave(&g_mm_lock, flags);
	if (ctx->in_htable) {
		hash_del_rcu(&ctx->hash_node);
		ctx->in_htable = false;
		atomic_dec(&g_active_mm_cnt);
	}
	spin_unlock_irqrestore(&g_mm_lock, flags);

	list_for_each_entry_safe(e, tmp, &to_free, node) {
		list_del(&e->node);
		restore_entry_pte_nolock(mm, e);
		free_entry(e);
	}

	if (atomic_xchg(&ctx->put_scheduled, 1) == 0)
		queue_work(shadow_wq, &ctx->put_work);
}

static int shadow_mn_invalidate_range_start(struct mmu_notifier *mn,
					    const struct mmu_notifier_range *range)
{
	struct shadow_mm_ctx *ctx = container_of(mn, struct shadow_mm_ctx, mn);
	LIST_HEAD(to_free);
	struct shadow_page_entry *e, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&ctx->lock, flags);
	if (!ctx->dead) {
		list_for_each_entry_safe(e, tmp, &ctx->pages, node) {
			if (e->page_va >= range->start && e->page_va < range->end)
				list_move(&e->node, &to_free);
		}
		if (!list_empty(&to_free))
			update_exec_envelope_locked(ctx);
	}
	spin_unlock_irqrestore(&ctx->lock, flags);

	if (!list_empty(&to_free)) {
		atomic64_inc(&stat_mn_invalidates);
		list_for_each_entry_safe(e, tmp, &to_free, node) {
			list_del(&e->node);
			restore_entry_pte_nolock(range->mm, e);
			free_entry(e);
		}
	}
	return 0;
}

static const struct mmu_notifier_ops shadow_mn_ops = {
	.alloc_notifier         = shadow_mn_alloc,
	.free_notifier          = shadow_mn_free,
	.release                = shadow_mn_release,
	.invalidate_range_start = shadow_mn_invalidate_range_start,
};

static struct shadow_mm_ctx *find_mm_ctx(struct mm_struct *mm)
{
	struct shadow_mm_ctx *ctx;

	if (!mm || atomic_read(&g_active_mm_cnt) == 0)
		return NULL;
	rcu_read_lock();
	hash_for_each_possible_rcu(g_mm_htable, ctx, hash_node, (unsigned long)mm) {
		if (ctx->mm == mm && !READ_ONCE(ctx->dead)) {
			rcu_read_unlock();
			return ctx;
		}
	}
	rcu_read_unlock();
	return NULL;
}

/* Must be called with NO mmap_lock held */
static struct shadow_mm_ctx *get_or_create_mm_ctx(struct mm_struct *mm)
{
	struct shadow_mm_ctx *ctx;
	struct mmu_notifier *mn;
	unsigned long flags;

	ctx = find_mm_ctx(mm);
	if (ctx)
		return ctx;

	mn = mmu_notifier_get(&shadow_mn_ops, mm);
	if (IS_ERR(mn))
		return ERR_CAST(mn);

	ctx = container_of(mn, struct shadow_mm_ctx, mn);
	if (atomic_cmpxchg(&ctx->registered, 0, 1) == 0) {
		spin_lock_irqsave(&g_mm_lock, flags);
		if (!ctx->in_htable && !READ_ONCE(ctx->dead)) {
			hash_add_rcu(g_mm_htable, &ctx->hash_node, (unsigned long)mm);
			ctx->in_htable = true;
			atomic_inc(&g_active_mm_cnt);
		}
		spin_unlock_irqrestore(&g_mm_lock, flags);
	} else {
		mmu_notifier_put(mn);
	}
	return ctx;
}

static void mark_mm_passthrough(struct mm_struct *mm)
{
	struct shadow_mm_ctx *ctx = get_or_create_mm_ctx(mm);
	if (!IS_ERR(ctx))
		atomic_set(&ctx->passthrough, 1);
}

static struct shadow_page_entry *find_entry_locked(struct shadow_mm_ctx *ctx,
						   unsigned long page_va)
{
	struct shadow_page_entry *e;
	list_for_each_entry(e, &ctx->pages, node) {
		if (e->page_va == page_va)
			return e;
	}
	return NULL;
}

static bool has_entry(struct shadow_mm_ctx *ctx, unsigned long page_va)
{
	unsigned long flags;
	bool found;
	spin_lock_irqsave(&ctx->lock, flags);
	found = (!ctx->dead && find_entry_locked(ctx, page_va) != NULL);
	spin_unlock_irqrestore(&ctx->lock, flags);
	return found;
}

/* ---------- Policy Check ---------- */

static bool is_target_vma(struct vm_area_struct *vma)
{
	char list_copy[sizeof(target_so_buf)];
	const char *name, *p, *comma;
	unsigned long flags;
	size_t nlen;

	if (!vma || !vma->vm_file)
		return false;
	if (!(vma->vm_flags & VM_EXEC) || (vma->vm_flags & VM_SHARED))
		return false;
	name = vma->vm_file->f_path.dentry->d_name.name;
	if (!name)
		return false;

	spin_lock_irqsave(&g_cfg_lock, flags);
	strscpy(list_copy, target_so_buf, sizeof(list_copy));
	spin_unlock_irqrestore(&g_cfg_lock, flags);

	if (!list_copy[0])
		return false;

	nlen = strlen(name);
	p = list_copy;
	while (*p) {
		const char *tok_start, *tok_end;
		size_t tlen;

		while (*p == ' ' || *p == '\t' || *p == ',' || *p == '\n' || *p == '\r')
			p++;
		if (!*p)
			break;
		tok_start = p;
		comma = strchr(p, ',');
		tok_end = comma ? comma : (p + strlen(p));
		p = comma ? (comma + 1) : tok_end;
		while (tok_end > tok_start &&
		       (tok_end[-1] == ' ' || tok_end[-1] == '\t' ||
			tok_end[-1] == '\n' || tok_end[-1] == '\r'))
			tok_end--;
		tlen = (size_t)(tok_end - tok_start);
		if (tlen == nlen && memcmp(tok_start, name, nlen) == 0)
			return true;
	}
	return false;
}

static bool range_overlaps_target_vma(struct mm_struct *mm,
				      unsigned long start, size_t count)
{
	unsigned long end;
	struct vm_area_struct *vma;
	bool hit = false;

	if (count == 0)
		return false;
	start = untagged_addr(start);
	end = start + count;
	if (end < start)
		end = ULONG_MAX;

	mmap_read_lock(mm);
	for (vma = find_vma(mm, start); vma && vma->vm_start < end;
	     vma = find_vma(mm, vma->vm_end)) {
		if (is_target_vma(vma)) {
			hit = true;
			break;
		}
		if (vma->vm_end >= end || vma->vm_end < vma->vm_start)
			break;
	}
	mmap_read_unlock(mm);
	return hit;
}

/* ---------- ARM64 Scalar + NEON/FPSIMD Load Emulator ---------- */

static inline u64 get_xreg_sp(const struct pt_regs *regs, u32 r)
{
	return (r == 31) ? regs->sp : regs->regs[r];
}

static inline void set_xreg_sp(struct pt_regs *regs, u32 r, u64 val)
{
	if (r == 31)
		regs->sp = val;
	else
		regs->regs[r] = val;
}

static inline void set_reg_zr(struct pt_regs *regs, u32 rt, u64 val)
{
	if (rt != 31)
		regs->regs[rt] = val;
}

static inline u64 get_reg_zr(const struct pt_regs *regs, u32 rt)
{
	return (rt == 31) ? 0 : regs->regs[rt];
}

static inline s64 sign_extend_u64(u64 val, int bits)
{
	int shift = 64 - bits;
	return ((s64)(val << shift)) >> shift;
}

/*
 * Read up to 64 bytes starting at target_va, supporting unaligned loads that cross
 * PAGE_SIZE boundaries (shadow + normal page OR shadow + adjacent shadow page).
 * Must be called OUTSIDE all spinlocks and OUTSIDE kernel_neon_begin().
 */
static int read_bytes_from_mm(struct shadow_mm_ctx *ctx,
			      unsigned long primary_page_va,
			      struct page *primary_src_page,
			      unsigned long target_va,
			      u8 *dst, size_t len)
{
	unsigned long cur_va = target_va;
	size_t off = 0;
	bool crossed = false;

	if (len == 0 || len > 64 || cur_va + len < cur_va)
		return -EINVAL;

	while (off < len) {
		unsigned long pva = cur_va & PAGE_MASK;
		unsigned long poff = cur_va & ~PAGE_MASK;
		size_t chunk = min_t(size_t, PAGE_SIZE - poff, len - off);

		if (pva == primary_page_va) {
			memcpy(dst + off, (u8 *)page_address(primary_src_page) + poff, chunk);
		} else {
			struct page *adj_orig = NULL;
			struct shadow_page_entry *adj_e;
			unsigned long flags;

			crossed = true;
			spin_lock_irqsave(&ctx->lock, flags);
			if (!ctx->dead) {
				adj_e = find_entry_locked(ctx, pva);
				if (adj_e && adj_e->state == STATE_SHADOW_EXEC) {
					adj_orig = entry_read_page_locked(adj_e);
					get_page(adj_orig);
				}
			}
			spin_unlock_irqrestore(&ctx->lock, flags);

			if (adj_orig) {
				memcpy(dst + off, (u8 *)page_address(adj_orig) + poff, chunk);
				put_page(adj_orig);
			} else {
				if (copy_from_user(dst + off, (const void __user *)cur_va, chunk))
					return -EFAULT;
			}
		}

		cur_va += chunk;
		off += chunk;
	}

	if (crossed)
		atomic64_inc(&stat_cross_page_reads);
	return 0;
}

static int write_loaded_value(struct pt_regs *regs, u32 rt, u32 size_code,
			      u32 opc, const u8 *buf)
{
	u64 val = 0;
	switch (size_code) {
	case 0:
		val = buf[0];
		if (opc == 2) val = (u64)sign_extend_u64(val, 8);
		else if (opc == 3) val = (u32)sign_extend_u64(val, 8);
		break;
	case 1:
		val = *(const u16 *)buf;
		if (opc == 2) val = (u64)sign_extend_u64(val, 16);
		else if (opc == 3) val = (u32)sign_extend_u64(val, 16);
		break;
	case 2:
		val = *(const u32 *)buf;
		if (opc == 2) val = (u64)sign_extend_u64(val, 32);
		break;
	case 3:
		val = *(const u64 *)buf;
		break;
	default:
		return -EINVAL;
	}
	set_reg_zr(regs, rt, val);
	return 0;
}

/* Must be called inside kernel_neon_begin() ... kernel_neon_end() */
static void read_user_vreg_locked(u32 rt, u8 out16[16])
{
	u32 idx = rt & 31;
#ifdef CONFIG_ARM64_SVE
	if (current->thread.fp_type == FP_STATE_SVE && current->thread.sve_state) {
		unsigned int vl = thread_get_vl(&current->thread, ARM64_VEC_SVE);
		if (vl >= 16) {
			memcpy(out16, (const u8 *)current->thread.sve_state + (size_t)idx * vl, 16);
			return;
		}
	}
#endif
	memcpy(out16, &current->thread.uw.fpsimd_state.vregs[idx], 16);
}

/* Must be called inside kernel_neon_begin() ... kernel_neon_end() */
static void write_user_vreg_locked(u32 rt, const u8 val16[16])
{
	u32 idx = rt & 31;

	memcpy(&current->thread.uw.fpsimd_state.vregs[idx], val16, 16);
#ifdef CONFIG_ARM64_SVE
	if (current->thread.fp_type == FP_STATE_SVE && current->thread.sve_state) {
		unsigned int vl = thread_get_vl(&current->thread, ARM64_VEC_SVE);
		if (vl >= 16) {
			u8 *zreg = (u8 *)current->thread.sve_state + (size_t)idx * vl;
			memset(zreg, 0, vl); /* ARM64: writing Vn zeros Z[VL-1:128] */
			memcpy(zreg, val16, 16);
		}
	}
#endif
}

static int commit_user_vregs(const u32 *regs_idx, const u8 vals[][16], int count)
{
	int i;
	if (!may_use_simd())
		return -EAGAIN;
	kernel_neon_begin();
	for (i = 0; i < count; i++)
		write_user_vreg_locked(regs_idx[i], vals[i]);
	kernel_neon_end();
	return 0;
}

static int read_user_vregs(const u32 *regs_idx, u8 vals[][16], int count)
{
	int i;
	if (!may_use_simd())
		return -EAGAIN;
	kernel_neon_begin();
	for (i = 0; i < count; i++)
		read_user_vreg_locked(regs_idx[i], vals[i]);
	kernel_neon_end();
	return 0;
}

static int emulate_arm64_load(struct shadow_mm_ctx *ctx,
			      struct pt_regs *regs, u32 insn,
			      unsigned long page_va, struct page *src_page,
			      bool *is_neon_out)
{
	u8 buf[64];

	*is_neon_out = false;

	/* ======== A. SCALAR INTEGER LOADS (V=0) ======== */

	/* 1) LDR/LDRB/LDRH/LDRSB/LDRSH/LDRSW (unsigned immediate, V=0) */
	if ((insn & 0x3f000000) == 0x39000000) {
		u32 size = (insn >> 30) & 3;
		u32 opc  = (insn >> 22) & 3;
		u32 imm12 = (insn >> 10) & 0xfff;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t nbytes = 1UL << size;
		u64 addr;

		if (opc == 0)
			return -EOPNOTSUPP;
		addr = untagged_addr(get_xreg_sp(regs, rn) + ((u64)imm12 << size));
		if (read_bytes_from_mm(ctx, page_va, src_page, addr, buf, nbytes))
			return -EFAULT;
		write_loaded_value(regs, rt, size, opc, buf);
		regs->pc += 4;
		return 0;
	}

	/* 2) LDUR / pre-index / post-index (V=0) */
	if ((insn & 0x3f200000) == 0x38000000) {
		u32 size = (insn >> 30) & 3;
		u32 opc  = (insn >> 22) & 3;
		s64 simm9 = sign_extend_u64((insn >> 12) & 0x1ff, 9);
		u32 idx  = (insn >> 10) & 3;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t nbytes = 1UL << size;
		u64 base = get_xreg_sp(regs, rn);
		u64 addr, new_base = base;

		if (opc == 0 || idx == 2)
			return -EOPNOTSUPP;
		if (idx == 0) {
			addr = base + simm9;
		} else if (idx == 1) {
			addr = base;
			new_base = base + simm9;
		} else {
			addr = base + simm9;
			new_base = addr;
		}
		if (read_bytes_from_mm(ctx, page_va, src_page, untagged_addr(addr), buf, nbytes))
			return -EFAULT;
		write_loaded_value(regs, rt, size, opc, buf);
		if (idx == 1 || idx == 3)
			set_xreg_sp(regs, rn, new_base);
		regs->pc += 4;
		return 0;
	}

	/* 3) Load register (register offset, V=0) */
	if ((insn & 0x3f200c00) == 0x38200800) {
		u32 size = (insn >> 30) & 3;
		u32 opc  = (insn >> 22) & 3;
		u32 rm   = (insn >> 16) & 0x1f;
		u32 opt  = (insn >> 13) & 7;
		u32 sbit = (insn >> 12) & 1;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t nbytes = 1UL << size;
		u64 base = get_xreg_sp(regs, rn);
		u64 rm_val = (rm == 31) ? 0 : regs->regs[rm];
		u64 off;

		if (opc == 0)
			return -EOPNOTSUPP;
		switch (opt) {
		case 2: off = (u32)rm_val; break;
		case 3: off = rm_val; break;
		case 6: off = (u64)sign_extend_u64(rm_val, 32); break;
		case 7: off = rm_val; break;
		default: return -EOPNOTSUPP;
		}
		if (sbit)
			off <<= size;
		if (read_bytes_from_mm(ctx, page_va, src_page, untagged_addr(base + off), buf, nbytes))
			return -EFAULT;
		write_loaded_value(regs, rt, size, opc, buf);
		regs->pc += 4;
		return 0;
	}

	/* 4) LDP / LDNP integer (V=0) */
	if ((insn & 0x3e400000) == 0x28400000) {
		u32 opc  = (insn >> 30) & 3;
		u32 type = (insn >> 23) & 7;
		s64 imm7 = sign_extend_u64((insn >> 15) & 0x7f, 7);
		u32 rt2  = (insn >> 10) & 0x1f;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		u32 scale = (opc == 2) ? 3 : 2;
		size_t elem = 1UL << scale;
		s64 offset = imm7 << scale;
		u64 base = get_xreg_sp(regs, rn);
		u64 addr, new_base = base;

		if (opc == 3 || type > 3 || (type == 0 && opc == 1))
			return -EOPNOTSUPP;
		if (type == 0 || type == 2) {
			addr = base + offset;
		} else if (type == 1) {
			addr = base;
			new_base = base + offset;
		} else {
			addr = base + offset;
			new_base = addr;
		}
		if (read_bytes_from_mm(ctx, page_va, src_page, untagged_addr(addr), buf, elem * 2))
			return -EFAULT;
		if (opc == 0) {
			set_reg_zr(regs, rt,  *(u32 *)buf);
			set_reg_zr(regs, rt2, *(u32 *)(buf + 4));
		} else if (opc == 1) {
			set_reg_zr(regs, rt,  (u64)sign_extend_u64(*(u32 *)buf, 32));
			set_reg_zr(regs, rt2, (u64)sign_extend_u64(*(u32 *)(buf + 4), 32));
		} else {
			set_reg_zr(regs, rt,  *(u64 *)buf);
			set_reg_zr(regs, rt2, *(u64 *)(buf + 8));
		}
		if (type == 1 || type == 3)
			set_xreg_sp(regs, rn, new_base);
		regs->pc += 4;
		return 0;
	}

	/* 5) LDR literal (PC-relative, V=0) */
	if ((insn & 0x3f000000) == 0x18000000) {
		u32 opc = (insn >> 30) & 3;
		s64 imm19 = sign_extend_u64((insn >> 5) & 0x7ffff, 19);
		u32 rt = insn & 0x1f;
		u64 addr = untagged_addr(regs->pc + (imm19 << 2));
		size_t nbytes = (opc == 1) ? 8 : 4;

		if (opc == 3)
			return -EOPNOTSUPP;
		if (read_bytes_from_mm(ctx, page_va, src_page, addr, buf, nbytes))
			return -EFAULT;
		if (opc == 0)
			set_reg_zr(regs, rt, *(u32 *)buf);
		else if (opc == 1)
			set_reg_zr(regs, rt, *(u64 *)buf);
		else
			set_reg_zr(regs, rt, (u64)sign_extend_u64(*(u32 *)buf, 32));
		regs->pc += 4;
		return 0;
	}

	/* 6) LDAR/LDARB/LDARH & LDAPR/LDAPRB/LDAPRH (load-acquire, V=0) */
	if ((insn & 0x3ffffc00) == 0x08dffc00 || (insn & 0x3ffffc00) == 0x38bfc000) {
		u32 size = (insn >> 30) & 3;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t nbytes = 1UL << size;
		u64 addr = untagged_addr(get_xreg_sp(regs, rn));

		if (read_bytes_from_mm(ctx, page_va, src_page, addr, buf, nbytes))
			return -EFAULT;
		smp_rmb();
		write_loaded_value(regs, rt, size, 1, buf);
		regs->pc += 4;
		return 0;
	}

	/* ======== B. NEON / FPSIMD LOADS (V=1) ======== */

	/* 7) SIMD/FP LDR unsigned immediate (B/H/S/D/Q) */
	if ((insn & 0x3f000000) == 0x3d000000) {
		u32 size = (insn >> 30) & 3;
		u32 opc  = (insn >> 22) & 3;
		u32 imm12 = (insn >> 10) & 0xfff;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		u32 scale;
		size_t nbytes;
		u64 addr;
		u8 vout[1][16];
		u32 vidx[1] = { rt };
		int rc;

		if (opc == 1) {
			scale = size;
			nbytes = 1UL << size;
		} else if (opc == 3 && size == 0) {
			scale = 4;
			nbytes = 16;
		} else {
			return -EOPNOTSUPP;
		}

		addr = untagged_addr(get_xreg_sp(regs, rn) + ((u64)imm12 << scale));
		memset(vout[0], 0, 16);
		if (read_bytes_from_mm(ctx, page_va, src_page, addr, vout[0], nbytes))
			return -EFAULT;

		rc = commit_user_vregs(vidx, vout, 1);
		if (rc)
			return rc;
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 8) SIMD/FP LDUR / pre-index / post-index (B/H/S/D/Q) */
	if ((insn & 0x3f200000) == 0x3c000000) {
		u32 size = (insn >> 30) & 3;
		u32 opc  = (insn >> 22) & 3;
		s64 simm9 = sign_extend_u64((insn >> 12) & 0x1ff, 9);
		u32 idx  = (insn >> 10) & 3;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t nbytes;
		u64 base = get_xreg_sp(regs, rn);
		u64 addr, new_base = base;
		u8 vout[1][16];
		u32 vidx[1] = { rt };
		int rc;

		if (idx == 2)
			return -EOPNOTSUPP;
		if (opc == 1)
			nbytes = 1UL << size;
		else if (opc == 3 && size == 0)
			nbytes = 16;
		else
			return -EOPNOTSUPP;

		if (idx == 0) {
			addr = base + simm9;
		} else if (idx == 1) {
			addr = base;
			new_base = base + simm9;
		} else {
			addr = base + simm9;
			new_base = addr;
		}

		memset(vout[0], 0, 16);
		if (read_bytes_from_mm(ctx, page_va, src_page, untagged_addr(addr), vout[0], nbytes))
			return -EFAULT;

		rc = commit_user_vregs(vidx, vout, 1);
		if (rc)
			return rc;
		if (idx == 1 || idx == 3)
			set_xreg_sp(regs, rn, new_base);
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 9) SIMD/FP LDR register offset (B/H/S/D/Q) */
	if ((insn & 0x3f200c00) == 0x3c200800) {
		u32 size = (insn >> 30) & 3;
		u32 opc  = (insn >> 22) & 3;
		u32 rm   = (insn >> 16) & 0x1f;
		u32 opt  = (insn >> 13) & 7;
		u32 sbit = (insn >> 12) & 1;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		u32 scale;
		size_t nbytes;
		u64 base = get_xreg_sp(regs, rn);
		u64 rm_val = (rm == 31) ? 0 : regs->regs[rm];
		u64 off;
		u8 vout[1][16];
		u32 vidx[1] = { rt };
		int rc;

		if (opc == 1) {
			scale = size;
			nbytes = 1UL << size;
		} else if (opc == 3 && size == 0) {
			scale = 4;
			nbytes = 16;
		} else {
			return -EOPNOTSUPP;
		}

		switch (opt) {
		case 2: off = (u32)rm_val; break;
		case 3: off = rm_val; break;
		case 6: off = (u64)sign_extend_u64(rm_val, 32); break;
		case 7: off = rm_val; break;
		default: return -EOPNOTSUPP;
		}
		if (sbit)
			off <<= scale;

		memset(vout[0], 0, 16);
		if (read_bytes_from_mm(ctx, page_va, src_page, untagged_addr(base + off), vout[0], nbytes))
			return -EFAULT;

		rc = commit_user_vregs(vidx, vout, 1);
		if (rc)
			return rc;
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 10) SIMD/FP LDP / LDNP (S/D/Q pair load) */
	if ((insn & 0x3e400000) == 0x2c400000) {
		u32 opc  = (insn >> 30) & 3;
		u32 type = (insn >> 23) & 7;
		s64 imm7 = sign_extend_u64((insn >> 15) & 0x7f, 7);
		u32 rt2  = (insn >> 10) & 0x1f;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		u32 scale = 2 + opc;
		size_t elem = 1UL << scale;
		s64 offset = imm7 << scale;
		u64 base = get_xreg_sp(regs, rn);
		u64 addr, new_base = base;
		u8 vout[2][16];
		u32 vidx[2] = { rt, rt2 };
		int rc;

		if (opc == 3 || type > 3)
			return -EOPNOTSUPP;
		if (type == 0 || type == 2) {
			addr = base + offset;
		} else if (type == 1) {
			addr = base;
			new_base = base + offset;
		} else {
			addr = base + offset;
			new_base = addr;
		}

		if (read_bytes_from_mm(ctx, page_va, src_page, untagged_addr(addr), buf, elem * 2))
			return -EFAULT;
		memset(vout, 0, sizeof(vout));
		memcpy(vout[0], buf, elem);
		memcpy(vout[1], buf + elem, elem);

		rc = commit_user_vregs(vidx, vout, 2);
		if (rc)
			return rc;
		if (type == 1 || type == 3)
			set_xreg_sp(regs, rn, new_base);
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 11) SIMD/FP LDR literal (S/D/Q) */
	if ((insn & 0x3f000000) == 0x1c000000) {
		u32 opc = (insn >> 30) & 3;
		s64 imm19 = sign_extend_u64((insn >> 5) & 0x7ffff, 19);
		u32 rt = insn & 0x1f;
		u64 addr = untagged_addr(regs->pc + (imm19 << 2));
		size_t nbytes;
		u8 vout[1][16];
		u32 vidx[1] = { rt };
		int rc;

		if (opc == 3)
			return -EOPNOTSUPP;
		nbytes = 4UL << opc;
		memset(vout[0], 0, 16);
		if (read_bytes_from_mm(ctx, page_va, src_page, addr, vout[0], nbytes))
			return -EFAULT;

		rc = commit_user_vregs(vidx, vout, 1);
		if (rc)
			return rc;
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 12) Advanced SIMD LD1/LD2/LD3/LD4 multiple structures (no-offset & post-index) */
	if ((insn & 0xbfff0000) == 0x0c400000 || (insn & 0xbfe00000) == 0x0cc00000) {
		u32 q      = (insn >> 30) & 1;
		u32 post   = (insn >> 23) & 1;
		u32 rm     = (insn >> 16) & 0x1f;
		u32 opcode = (insn >> 12) & 0x0f;
		u32 size   = (insn >> 10) & 3;
		u32 rn     = (insn >> 5) & 0x1f;
		u32 rt     = insn & 0x1f;
		size_t datasize = q ? 16 : 8;
		size_t esize = 1UL << size;
		size_t elements = datasize / esize;
		int nregs, selem, r;
		size_t total_bytes, e_idx;
		u64 base = get_xreg_sp(regs, rn);
		u8 vout[4][16];
		u32 vidx[4];
		int rc;

		switch (opcode) {
		case 0x7: nregs = 1; selem = 1; break; /* LD1 (1 reg) */
		case 0xa: nregs = 2; selem = 1; break; /* LD1 (2 regs) */
		case 0x6: nregs = 3; selem = 1; break; /* LD1 (3 regs) */
		case 0x2: nregs = 4; selem = 1; break; /* LD1 (4 regs) */
		case 0x8: nregs = 2; selem = 2; break; /* LD2 */
		case 0x4: nregs = 3; selem = 3; break; /* LD3 */
		case 0x0: nregs = 4; selem = 4; break; /* LD4 */
		default: return -EOPNOTSUPP;
		}
		if (size == 3 && !q && selem > 1)
			return -EOPNOTSUPP;

		total_bytes = (size_t)nregs * datasize;
		if (read_bytes_from_mm(ctx, page_va, src_page, untagged_addr(base), buf, total_bytes))
			return -EFAULT;

		memset(vout, 0, sizeof(vout));
		if (selem == 1) {
			for (r = 0; r < nregs; r++) {
				vidx[r] = (rt + r) & 31;
				memcpy(vout[r], buf + (size_t)r * datasize, datasize);
			}
		} else {
			for (r = 0; r < nregs; r++)
				vidx[r] = (rt + r) & 31;
			for (e_idx = 0; e_idx < elements; e_idx++) {
				for (r = 0; r < selem; r++) {
					memcpy(vout[r] + e_idx * esize,
					       buf + (e_idx * (size_t)selem + (size_t)r) * esize,
					       esize);
				}
			}
		}

		rc = commit_user_vregs(vidx, vout, nregs);
		if (rc)
			return rc;
		if (post) {
			u64 inc = (rm == 31) ? total_bytes : regs->regs[rm];
			set_xreg_sp(regs, rn, base + inc);
		}
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 13) Advanced SIMD LD1R (replicate single element to all lanes) */
	if ((insn & 0xbffff000) == 0x0d40c000 || (insn & 0xbfe0f000) == 0x0dc0c000) {
		u32 q    = (insn >> 30) & 1;
		u32 post = (insn >> 23) & 1;
		u32 rm   = (insn >> 16) & 0x1f;
		u32 size = (insn >> 10) & 3;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t datasize = q ? 16 : 8;
		size_t esize = 1UL << size;
		size_t off;
		u64 base = get_xreg_sp(regs, rn);
		u8 vout[1][16];
		u32 vidx[1] = { rt };
		int rc;

		if (read_bytes_from_mm(ctx, page_va, src_page, untagged_addr(base), buf, esize))
			return -EFAULT;
		memset(vout[0], 0, 16);
		for (off = 0; off < datasize; off += esize)
			memcpy(vout[0] + off, buf, esize);

		rc = commit_user_vregs(vidx, vout, 1);
		if (rc)
			return rc;
		if (post) {
			u64 inc = (rm == 31) ? esize : regs->regs[rm];
			set_xreg_sp(regs, rn, base + inc);
		}
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 14) Advanced SIMD LD1 single-element lane load (LD1 {vt.<T>}[index], [Xn]{, #imm/Xm}) */
	if ((insn & 0xbfff0000) == 0x0d400000 || (insn & 0xbfe00000) == 0x0dc00000) {
		u32 q    = (insn >> 30) & 1;
		u32 post = (insn >> 23) & 1;
		u32 rm   = (insn >> 16) & 0x1f;
		u32 opc3 = (insn >> 13) & 7;
		u32 s    = (insn >> 12) & 1;
		u32 size = (insn >> 10) & 3;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t esize = 0, lane = 0;
		u64 base = get_xreg_sp(regs, rn);
		u8 vtmp[16];

		if (opc3 == 0) { /* 8-bit */
			esize = 1;
			lane = (q << 3) | (s << 2) | size;
		} else if (opc3 == 2 && (size & 1) == 0) { /* 16-bit */
			esize = 2;
			lane = (q << 2) | (s << 1) | (size >> 1);
		} else if (opc3 == 4 && size == 0) { /* 32-bit */
			esize = 4;
			lane = (q << 1) | s;
		} else if (opc3 == 4 && size == 2 && s == 0) { /* 64-bit */
			esize = 8;
			lane = q;
		} else {
			return -EOPNOTSUPP;
		}

		if (read_bytes_from_mm(ctx, page_va, src_page, untagged_addr(base), buf, esize))
			return -EFAULT;
		if (!may_use_simd())
			return -EAGAIN;
		kernel_neon_begin();
		read_user_vreg_locked(rt, vtmp);
		memcpy(vtmp + lane * esize, buf, esize);
		write_user_vreg_locked(rt, vtmp);
		kernel_neon_end();

		if (post) {
			u64 inc = (rm == 31) ? esize : regs->regs[rm];
			set_xreg_sp(regs, rn, base + inc);
		}
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	return -EOPNOTSUPP;
}

/* ---------- ARM64 Policy B Dual-Write + Scalar/NEON/CAS Store Emulator ---------- */

static int get_writable_shadow_pages(struct shadow_mm_ctx *ctx,
				     unsigned long page_va,
				     bool force_write,
				     struct page **out_cow,
				     struct page **out_shadow)
{
	struct shadow_page_entry *e;
	struct page *orig = NULL, *cow = NULL, *sh = NULL, *new_cow = NULL;
	unsigned long flags;
	bool need_alloc = false;

	spin_lock_irqsave(&ctx->lock, flags);
	if (!ctx->dead) {
		e = find_entry_locked(ctx, page_va);
		if (e && e->state == STATE_SHADOW_EXEC) {
			if (!force_write && !(e->virt_prot & PROT_WRITE)) {
				spin_unlock_irqrestore(&ctx->lock, flags);
				return -EACCES;
			}
			sh = e->shadow_page;
			get_page(sh);
			if (e->orig_cow_page) {
				cow = e->orig_cow_page;
				get_page(cow);
			} else {
				orig = e->orig_page;
				get_page(orig);
				need_alloc = true;
			}
		}
	}
	spin_unlock_irqrestore(&ctx->lock, flags);

	if (!sh)
		return -ENOENT;

	if (need_alloc) {
		new_cow = alloc_page(GFP_KERNEL);
		if (!new_cow) {
			put_page(orig);
			put_page(sh);
			return -ENOMEM;
		}
		memcpy(page_address(new_cow), page_address(orig), PAGE_SIZE);
		put_page(orig);

		spin_lock_irqsave(&ctx->lock, flags);
		if (!ctx->dead) {
			e = find_entry_locked(ctx, page_va);
			if (e && e->state == STATE_SHADOW_EXEC) {
				if (!e->orig_cow_page) {
					e->orig_cow_page = new_cow;
					atomic64_inc(&stat_cow_pages_alloc);
					new_cow = NULL;
				}
				cow = e->orig_cow_page;
				get_page(cow);
			}
		}
		spin_unlock_irqrestore(&ctx->lock, flags);

		if (new_cow)
			put_page(new_cow);
		if (!cow) {
			put_page(sh);
			return -EAGAIN;
		}
	}

	*out_cow = cow;
	*out_shadow = sh;
	return 0;
}

static int shadow_write_single_page(struct shadow_mm_ctx *ctx,
				    unsigned long page_va, unsigned long poff,
				    const u8 *src, size_t chunk,
				    bool force_write)
{
	struct page *cow = NULL, *sh = NULL;
	struct shadow_page_entry *e;
	bool write_shadow = (atomic_read(&ctx->policy_mode) == 1);
	unsigned long flags;
	void *sh_dst;
	int rc;

	if (chunk == 0 || poff + chunk > PAGE_SIZE)
		return -EINVAL;

	rc = get_writable_shadow_pages(ctx, page_va, force_write, &cow, &sh);
	if (rc)
		return rc;

	sh_dst = (u8 *)page_address(sh) + poff;
	spin_lock_irqsave(&ctx->lock, flags);
	memcpy((u8 *)page_address(cow) + poff, src, chunk);
	if (write_shadow)
		memcpy(sh_dst, src, chunk);
	if (!ctx->dead) {
		e = find_entry_locked(ctx, page_va);
		if (e)
			e->cow_dirty = true;
	}
	spin_unlock_irqrestore(&ctx->lock, flags);

	if (write_shadow)
		caches_clean_inval_pou((unsigned long)sh_dst,
				       (unsigned long)sh_dst + chunk);
	else
		atomic64_inc(&stat_silent_discards);
	put_page(cow);
	put_page(sh);
	return 0;
}

/*
 * Write up to 64 bytes starting at target_va, supporting unaligned stores
 * crossing PAGE_SIZE boundaries (shadow<->shadow and shadow<->normal).
 * Policy A writes orig_cow_page only (silent discard on shadow_page);
 * Policy B dual-writes both orig_cow_page and shadow_page.
 * Pre-validates and pins all shadowed pages before writing any bytes.
 */
static int write_bytes_to_mm(struct shadow_mm_ctx *ctx,
			     unsigned long target_va,
			     const u8 *src, size_t len,
			     bool force_write)
{
	unsigned long cur_va = target_va;
	size_t off = 0;
	bool crossed = false;
	bool write_shadow = (atomic_read(&ctx->policy_mode) == 1);
	struct {
		unsigned long pva;
		unsigned long poff;
		size_t chunk;
		size_t src_off;
		struct page *cow;
		struct page *sh;
		bool is_shadow;
	} segs[2];
	int nsegs = 0, i, rc = 0;

	if (len == 0 || len > 64 || cur_va + len < cur_va)
		return -EINVAL;

	while (off < len) {
		unsigned long pva = cur_va & PAGE_MASK;
		unsigned long poff = cur_va & ~PAGE_MASK;
		size_t chunk = min_t(size_t, PAGE_SIZE - poff, len - off);
		struct page *cow = NULL, *sh = NULL;

		if (nsegs >= 2) {
			rc = -EINVAL;
			goto out_put;
		}
		if (nsegs > 0)
			crossed = true;

		rc = get_writable_shadow_pages(ctx, pva, force_write, &cow, &sh);
		if (rc == 0) {
			segs[nsegs].is_shadow = true;
			segs[nsegs].cow = cow;
			segs[nsegs].sh = sh;
		} else if (rc == -ENOENT) {
			segs[nsegs].is_shadow = false;
			segs[nsegs].cow = NULL;
			segs[nsegs].sh = NULL;
			rc = 0;
		} else {
			goto out_put;
		}

		segs[nsegs].pva = pva;
		segs[nsegs].poff = poff;
		segs[nsegs].chunk = chunk;
		segs[nsegs].src_off = off;
		nsegs++;

		cur_va += chunk;
		off += chunk;
	}

	for (i = 0; i < nsegs; i++) {
		if (segs[i].is_shadow) {
			unsigned long flags;
			struct shadow_page_entry *e;
			void *sh_dst = (u8 *)page_address(segs[i].sh) + segs[i].poff;

			spin_lock_irqsave(&ctx->lock, flags);
			memcpy((u8 *)page_address(segs[i].cow) + segs[i].poff,
			       src + segs[i].src_off, segs[i].chunk);
			if (write_shadow)
				memcpy(sh_dst, src + segs[i].src_off, segs[i].chunk);
			if (!ctx->dead) {
				e = find_entry_locked(ctx, segs[i].pva);
				if (e)
					e->cow_dirty = true;
			}
			spin_unlock_irqrestore(&ctx->lock, flags);

			if (write_shadow)
				caches_clean_inval_pou((unsigned long)sh_dst,
						       (unsigned long)sh_dst + segs[i].chunk);
			else
				atomic64_inc(&stat_silent_discards);
		} else {
			if (copy_to_user((void __user *)(segs[i].pva + segs[i].poff),
					 src + segs[i].src_off, segs[i].chunk)) {
				rc = -EFAULT;
				goto out_put;
			}
		}
	}

	if (crossed)
		atomic64_inc(&stat_cross_page_writes);

out_put:
	for (i = 0; i < nsegs; i++) {
		if (segs[i].cow) put_page(segs[i].cow);
		if (segs[i].sh) put_page(segs[i].sh);
	}
	return rc;
}

static int emulate_arm64_store(struct shadow_mm_ctx *ctx,
			       struct pt_regs *regs, u32 insn,
			       bool *is_neon_out)
{
	u8 buf[64];
	int rc;

	*is_neon_out = false;

	/* ======== A. SCALAR INTEGER STORES (V=0) ======== */

	/* 1) STR/STRB/STRH (unsigned immediate, V=0) */
	if ((insn & 0x3fc00000) == 0x39000000) {
		u32 size  = (insn >> 30) & 3;
		u32 imm12 = (insn >> 10) & 0xfff;
		u32 rn    = (insn >> 5) & 0x1f;
		u32 rt    = insn & 0x1f;
		size_t nbytes = 1UL << size;
		u64 addr = untagged_addr(get_xreg_sp(regs, rn) + ((u64)imm12 << size));
		u64 val = get_reg_zr(regs, rt);

		memcpy(buf, &val, nbytes);
		rc = write_bytes_to_mm(ctx, addr, buf, nbytes, false);
		if (rc)
			return rc;
		regs->pc += 4;
		return 0;
	}

	/* 2) STUR / pre-index / post-index (V=0) */
	if ((insn & 0x3fe00000) == 0x38000000) {
		u32 size  = (insn >> 30) & 3;
		s64 simm9 = sign_extend_u64((insn >> 12) & 0x1ff, 9);
		u32 idx   = (insn >> 10) & 3;
		u32 rn    = (insn >> 5) & 0x1f;
		u32 rt    = insn & 0x1f;
		size_t nbytes = 1UL << size;
		u64 base = get_xreg_sp(regs, rn);
		u64 addr, new_base = base;
		u64 val = get_reg_zr(regs, rt);

		if (idx == 2)
			return -EOPNOTSUPP;
		if (idx == 0) {
			addr = base + simm9;
		} else if (idx == 1) {
			addr = base;
			new_base = base + simm9;
		} else {
			addr = base + simm9;
			new_base = addr;
		}
		memcpy(buf, &val, nbytes);
		rc = write_bytes_to_mm(ctx, untagged_addr(addr), buf, nbytes, false);
		if (rc)
			return rc;
		if (idx == 1 || idx == 3)
			set_xreg_sp(regs, rn, new_base);
		regs->pc += 4;
		return 0;
	}

	/* 3) Store register (register offset, V=0) */
	if ((insn & 0x3fe00c00) == 0x38200800) {
		u32 size = (insn >> 30) & 3;
		u32 rm   = (insn >> 16) & 0x1f;
		u32 opt  = (insn >> 13) & 7;
		u32 sbit = (insn >> 12) & 1;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t nbytes = 1UL << size;
		u64 base = get_xreg_sp(regs, rn);
		u64 rm_val = (rm == 31) ? 0 : regs->regs[rm];
		u64 off, val = get_reg_zr(regs, rt);

		switch (opt) {
		case 2: off = (u32)rm_val; break;
		case 3: off = rm_val; break;
		case 6: off = (u64)sign_extend_u64(rm_val, 32); break;
		case 7: off = rm_val; break;
		default: return -EOPNOTSUPP;
		}
		if (sbit)
			off <<= size;
		memcpy(buf, &val, nbytes);
		rc = write_bytes_to_mm(ctx, untagged_addr(base + off), buf, nbytes, false);
		if (rc)
			return rc;
		regs->pc += 4;
		return 0;
	}

	/* 4) STP / STNP integer (V=0) */
	if ((insn & 0x3e400000) == 0x28000000) {
		u32 opc  = (insn >> 30) & 3;
		u32 type = (insn >> 23) & 7;
		s64 imm7 = sign_extend_u64((insn >> 15) & 0x7f, 7);
		u32 rt2  = (insn >> 10) & 0x1f;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		u32 scale;
		size_t elem;
		s64 offset;
		u64 base = get_xreg_sp(regs, rn);
		u64 addr, new_base = base;
		u64 v1 = get_reg_zr(regs, rt);
		u64 v2 = get_reg_zr(regs, rt2);

		if ((opc != 0 && opc != 2) || type > 3)
			return -EOPNOTSUPP;
		scale = (opc == 2) ? 3 : 2;
		elem = 1UL << scale;
		offset = imm7 << scale;

		if (type == 0 || type == 2) {
			addr = base + offset;
		} else if (type == 1) {
			addr = base;
			new_base = base + offset;
		} else {
			addr = base + offset;
			new_base = addr;
		}
		memcpy(buf, &v1, elem);
		memcpy(buf + elem, &v2, elem);
		rc = write_bytes_to_mm(ctx, untagged_addr(addr), buf, elem * 2, false);
		if (rc)
			return rc;
		if (type == 1 || type == 3)
			set_xreg_sp(regs, rn, new_base);
		regs->pc += 4;
		return 0;
	}

	/* 5) STLR/STLRB/STLRH (store-release, V=0) */
	if ((insn & 0x3ffffc00) == 0x089ffc00) {
		u32 size = (insn >> 30) & 3;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t nbytes = 1UL << size;
		u64 addr = untagged_addr(get_xreg_sp(regs, rn));
		u64 val = get_reg_zr(regs, rt);

		smp_wmb();
		memcpy(buf, &val, nbytes);
		rc = write_bytes_to_mm(ctx, addr, buf, nbytes, false);
		if (rc)
			return rc;
		regs->pc += 4;
		return 0;
	}

	/* 6) CAS/CASA/CASL/CASAL (ARMv8.1 LSE atomic compare-and-swap) */
	if ((insn & 0x3fa07c00) == 0x08a07c00) {
		u32 size = (insn >> 30) & 3;
		u32 rs   = (insn >> 16) & 0x1f;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t nbytes = 1UL << size;
		u64 addr = untagged_addr(get_xreg_sp(regs, rn));
		unsigned long pva = addr & PAGE_MASK;
		unsigned long poff = addr & ~PAGE_MASK;
		u64 mask = (nbytes == 8) ? ~0ULL : ((1ULL << (nbytes * 8)) - 1ULL);
		u64 cmp_val = get_reg_zr(regs, rs) & mask;
		u64 new_val = get_reg_zr(regs, rt) & mask;
		u64 old_val = 0;
		struct page *cow = NULL, *sh = NULL;
		struct shadow_page_entry *e;
		bool write_shadow = (atomic_read(&ctx->policy_mode) == 1);
		unsigned long flags;
		bool swapped = false;

		if (poff + nbytes > PAGE_SIZE)
			return -EOPNOTSUPP;
		rc = get_writable_shadow_pages(ctx, pva, false, &cow, &sh);
		if (rc)
			return rc;

		spin_lock_irqsave(&ctx->lock, flags);
		memcpy(&old_val, (u8 *)page_address(cow) + poff, nbytes);
		if (old_val == cmp_val) {
			memcpy((u8 *)page_address(cow) + poff, &new_val, nbytes);
			if (write_shadow)
				memcpy((u8 *)page_address(sh) + poff, &new_val, nbytes);
			if (!ctx->dead) {
				e = find_entry_locked(ctx, pva);
				if (e)
					e->cow_dirty = true;
			}
			swapped = true;
		}
		spin_unlock_irqrestore(&ctx->lock, flags);

		if (swapped) {
			if (write_shadow) {
				void *sh_dst = (u8 *)page_address(sh) + poff;
				caches_clean_inval_pou((unsigned long)sh_dst,
						       (unsigned long)sh_dst + nbytes);
			} else {
				atomic64_inc(&stat_silent_discards);
			}
		}
		put_page(cow);
		put_page(sh);
		set_reg_zr(regs, rs, old_val);
		regs->pc += 4;
		return 0;
	}

	/* ======== B. NEON / FPSIMD STORES (V=1) ======== */

	/* 7) SIMD/FP STR unsigned immediate (B/H/S/D/Q) */
	if ((insn & 0x3f000000) == 0x3d000000) {
		u32 size  = (insn >> 30) & 3;
		u32 opc   = (insn >> 22) & 3;
		u32 imm12 = (insn >> 10) & 0xfff;
		u32 rn    = (insn >> 5) & 0x1f;
		u32 rt    = insn & 0x1f;
		u32 scale;
		size_t nbytes;
		u64 addr;
		u8 vin[1][16];
		u32 vidx[1] = { rt };

		if (opc == 0) {
			scale = size;
			nbytes = 1UL << size;
		} else if (opc == 2 && size == 0) {
			scale = 4;
			nbytes = 16;
		} else {
			return -EOPNOTSUPP;
		}

		rc = read_user_vregs(vidx, vin, 1);
		if (rc)
			return rc;
		addr = untagged_addr(get_xreg_sp(regs, rn) + ((u64)imm12 << scale));
		rc = write_bytes_to_mm(ctx, addr, vin[0], nbytes, false);
		if (rc)
			return rc;
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 8) SIMD/FP STUR / pre-index / post-index (B/H/S/D/Q) */
	if ((insn & 0x3f200000) == 0x3c000000) {
		u32 size  = (insn >> 30) & 3;
		u32 opc   = (insn >> 22) & 3;
		s64 simm9 = sign_extend_u64((insn >> 12) & 0x1ff, 9);
		u32 idx   = (insn >> 10) & 3;
		u32 rn    = (insn >> 5) & 0x1f;
		u32 rt    = insn & 0x1f;
		size_t nbytes;
		u64 base = get_xreg_sp(regs, rn);
		u64 addr, new_base = base;
		u8 vin[1][16];
		u32 vidx[1] = { rt };

		if (idx == 2)
			return -EOPNOTSUPP;
		if (opc == 0)
			nbytes = 1UL << size;
		else if (opc == 2 && size == 0)
			nbytes = 16;
		else
			return -EOPNOTSUPP;

		if (idx == 0) {
			addr = base + simm9;
		} else if (idx == 1) {
			addr = base;
			new_base = base + simm9;
		} else {
			addr = base + simm9;
			new_base = addr;
		}

		rc = read_user_vregs(vidx, vin, 1);
		if (rc)
			return rc;
		rc = write_bytes_to_mm(ctx, untagged_addr(addr), vin[0], nbytes, false);
		if (rc)
			return rc;
		if (idx == 1 || idx == 3)
			set_xreg_sp(regs, rn, new_base);
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 9) SIMD/FP STR register offset (B/H/S/D/Q) */
	if ((insn & 0x3f200c00) == 0x3c200800) {
		u32 size = (insn >> 30) & 3;
		u32 opc  = (insn >> 22) & 3;
		u32 rm   = (insn >> 16) & 0x1f;
		u32 opt  = (insn >> 13) & 7;
		u32 sbit = (insn >> 12) & 1;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		u32 scale;
		size_t nbytes;
		u64 base = get_xreg_sp(regs, rn);
		u64 rm_val = (rm == 31) ? 0 : regs->regs[rm];
		u64 off;
		u8 vin[1][16];
		u32 vidx[1] = { rt };

		if (opc == 0) {
			scale = size;
			nbytes = 1UL << size;
		} else if (opc == 2 && size == 0) {
			scale = 4;
			nbytes = 16;
		} else {
			return -EOPNOTSUPP;
		}

		switch (opt) {
		case 2: off = (u32)rm_val; break;
		case 3: off = rm_val; break;
		case 6: off = (u64)sign_extend_u64(rm_val, 32); break;
		case 7: off = rm_val; break;
		default: return -EOPNOTSUPP;
		}
		if (sbit)
			off <<= scale;

		rc = read_user_vregs(vidx, vin, 1);
		if (rc)
			return rc;
		rc = write_bytes_to_mm(ctx, untagged_addr(base + off), vin[0], nbytes, false);
		if (rc)
			return rc;
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 10) SIMD/FP STP / STNP (S/D/Q pair store) */
	if ((insn & 0x3e400000) == 0x2c000000) {
		u32 opc  = (insn >> 30) & 3;
		u32 type = (insn >> 23) & 7;
		s64 imm7 = sign_extend_u64((insn >> 15) & 0x7f, 7);
		u32 rt2  = (insn >> 10) & 0x1f;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		u32 scale = 2 + opc;
		size_t elem = 1UL << scale;
		s64 offset = imm7 << scale;
		u64 base = get_xreg_sp(regs, rn);
		u64 addr, new_base = base;
		u8 vin[2][16];
		u32 vidx[2] = { rt, rt2 };

		if (opc == 3 || type > 3)
			return -EOPNOTSUPP;
		if (type == 0 || type == 2) {
			addr = base + offset;
		} else if (type == 1) {
			addr = base;
			new_base = base + offset;
		} else {
			addr = base + offset;
			new_base = addr;
		}

		rc = read_user_vregs(vidx, vin, 2);
		if (rc)
			return rc;
		memcpy(buf, vin[0], elem);
		memcpy(buf + elem, vin[1], elem);
		rc = write_bytes_to_mm(ctx, untagged_addr(addr), buf, elem * 2, false);
		if (rc)
			return rc;
		if (type == 1 || type == 3)
			set_xreg_sp(regs, rn, new_base);
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 11) Advanced SIMD ST1/ST2/ST3/ST4 multiple structures (no-offset & post-index) */
	if ((insn & 0xbfff0000) == 0x0c000000 || (insn & 0xbfe00000) == 0x0c800000) {
		u32 q      = (insn >> 30) & 1;
		u32 post   = (insn >> 23) & 1;
		u32 rm     = (insn >> 16) & 0x1f;
		u32 opcode = (insn >> 12) & 0x0f;
		u32 size   = (insn >> 10) & 3;
		u32 rn     = (insn >> 5) & 0x1f;
		u32 rt     = insn & 0x1f;
		size_t datasize = q ? 16 : 8;
		size_t esize = 1UL << size;
		size_t elements = datasize / esize;
		int nregs, selem, r;
		size_t total_bytes, e_idx;
		u64 base = get_xreg_sp(regs, rn);
		u8 vin[4][16];
		u32 vidx[4];

		switch (opcode) {
		case 0x7: nregs = 1; selem = 1; break;
		case 0xa: nregs = 2; selem = 1; break;
		case 0x6: nregs = 3; selem = 1; break;
		case 0x2: nregs = 4; selem = 1; break;
		case 0x8: nregs = 2; selem = 2; break;
		case 0x4: nregs = 3; selem = 3; break;
		case 0x0: nregs = 4; selem = 4; break;
		default: return -EOPNOTSUPP;
		}
		if (size == 3 && !q && selem > 1)
			return -EOPNOTSUPP;

		for (r = 0; r < nregs; r++)
			vidx[r] = (rt + r) & 31;
		rc = read_user_vregs(vidx, vin, nregs);
		if (rc)
			return rc;

		total_bytes = (size_t)nregs * datasize;
		if (selem == 1) {
			for (r = 0; r < nregs; r++)
				memcpy(buf + (size_t)r * datasize, vin[r], datasize);
		} else {
			for (e_idx = 0; e_idx < elements; e_idx++) {
				for (r = 0; r < selem; r++) {
					memcpy(buf + (e_idx * (size_t)selem + (size_t)r) * esize,
					       vin[r] + e_idx * esize, esize);
				}
			}
		}

		rc = write_bytes_to_mm(ctx, untagged_addr(base), buf, total_bytes, false);
		if (rc)
			return rc;
		if (post) {
			u64 inc = (rm == 31) ? total_bytes : regs->regs[rm];
			set_xreg_sp(regs, rn, base + inc);
		}
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	/* 12) Advanced SIMD ST1 single-element lane store */
	if ((insn & 0xbfff0000) == 0x0d000000 || (insn & 0xbfe00000) == 0x0d800000) {
		u32 q    = (insn >> 30) & 1;
		u32 post = (insn >> 23) & 1;
		u32 rm   = (insn >> 16) & 0x1f;
		u32 opc3 = (insn >> 13) & 7;
		u32 s    = (insn >> 12) & 1;
		u32 size = (insn >> 10) & 3;
		u32 rn   = (insn >> 5) & 0x1f;
		u32 rt   = insn & 0x1f;
		size_t esize = 0, lane = 0;
		u64 base = get_xreg_sp(regs, rn);
		u8 vin[1][16];
		u32 vidx[1] = { rt };

		if (opc3 == 0) {
			esize = 1;
			lane = (q << 3) | (s << 2) | size;
		} else if (opc3 == 2 && (size & 1) == 0) {
			esize = 2;
			lane = (q << 2) | (s << 1) | (size >> 1);
		} else if (opc3 == 4 && size == 0) {
			esize = 4;
			lane = (q << 1) | s;
		} else if (opc3 == 4 && size == 2 && s == 0) {
			esize = 8;
			lane = q;
		} else {
			return -EOPNOTSUPP;
		}

		rc = read_user_vregs(vidx, vin, 1);
		if (rc)
			return rc;
		rc = write_bytes_to_mm(ctx, untagged_addr(base), vin[0] + lane * esize, esize, false);
		if (rc)
			return rc;
		if (post) {
			u64 inc = (rm == 31) ? esize : regs->regs[rm];
			set_xreg_sp(regs, rn, base + inc);
		}
		*is_neon_out = true;
		regs->pc += 4;
		return 0;
	}

	return -EOPNOTSUPP;
}

static int fetch_user_insn(struct shadow_mm_ctx *ctx, unsigned long fault_page_va,
			   struct page *fault_shadow_page, unsigned long pc_va,
			   u32 *out_insn)
{
	unsigned long pc_page_va = pc_va & PAGE_MASK;

	if (pc_page_va == fault_page_va) {
		memcpy(out_insn, (u8 *)page_address(fault_shadow_page) + (pc_va & ~PAGE_MASK), 4);
		return 0;
	} else {
		struct page *pc_sh = NULL;
		unsigned long flags;

		spin_lock_irqsave(&ctx->lock, flags);
		if (!ctx->dead) {
			struct shadow_page_entry *pce = find_entry_locked(ctx, pc_page_va);
			if (pce && pce->state == STATE_SHADOW_EXEC) {
				pc_sh = pce->shadow_page;
				get_page(pc_sh);
			}
		}
		spin_unlock_irqrestore(&ctx->lock, flags);

		if (pc_sh) {
			memcpy(out_insn, (u8 *)page_address(pc_sh) + (pc_va & ~PAGE_MASK), 4);
			put_page(pc_sh);
			return 0;
		}
	}
	return copy_from_user(out_insn, (const void __user *)pc_va, 4) ? -EFAULT : 0;
}

/* ---------- 1. Fault Handler: fault_info[0x0f].fn ---------- */

/*
 * Tightened in-page self-read predicate:
 * ONLY allow reading shadow_page if the faulting instruction at pc_va on the SAME page is
 * literally an unrewritable ARM64 literal jump stub:
 *   +0x00: LDR Xt, #(4*k)  (0x58000000 | (k << 5) | rt, 2 <= k <= 8, rt != 31)
 *   +0x04: BR  Xt          (0xd61f0000 | (rt << 5))
 *   +0x08..(4*k-4): NOPs   (0xd503201f, e.g. LSPosed/Dobby 24-byte k=4 stub)
 *   +(4*k): .quad target_va (differs from orig_page)
 * Every other in-page read (literal pools, in-page gadgets, self-CRC) receives orig_page!
 */
static bool is_unrewritten_literal_jump_stub(unsigned long pc_va, u32 insn,
					     unsigned long far_va,
					     const u8 *sh_kaddr, const u8 *og_kaddr)
{
	unsigned long off = pc_va & ~PAGE_MASK;
	u32 rt, imm19, next_insn = 0, w;
	unsigned long delta, pad_off;

	if ((insn & 0xff000000u) != 0x58000000u)
		return false;
	rt = insn & 0x1fu;
	if (rt == 31)
		return false;
	imm19 = (insn >> 5) & 0x7ffffu;
	if (imm19 < 2 || imm19 > 8)
		return false;
	delta = (unsigned long)imm19 * 4UL;
	if (off + delta + 8 > PAGE_SIZE)
		return false;
	if (far_va != pc_va + delta)
		return false;
	memcpy(&next_insn, sh_kaddr + off + 4, 4);
	if (next_insn != (0xd61f0000u | (rt << 5)))
		return false;
	for (pad_off = 8; pad_off < delta; pad_off += 4) {
		memcpy(&w, sh_kaddr + off + pad_off, 4);
		if (w != 0xd503201fu)
			return false;
	}
	if (memcmp(sh_kaddr + off, og_kaddr + off, delta + 8) == 0)
		return false;
	return true;
}

struct shadow_fault_work {
	struct callback_head tw;
	unsigned long addr;
	unsigned long pc;
};

static bool shadow_has_pending_segv(void)
{
	bool pending;
	unsigned long flags;

	spin_lock_irqsave(&current->sighand->siglock, flags);
	pending = sigismember(&current->pending.signal, SIGSEGV);
	spin_unlock_irqrestore(&current->sighand->siglock, flags);
	return pending;
}

static void shadow_suppress_pending_segv(void)
{
	sigset_t mask;
	kernel_siginfo_t info;
	enum pid_type type;

	if (!sym_dequeue_signal)
		return;
	sigfillset(&mask);
	sigdelset(&mask, SIGSEGV);

	spin_lock_irq(&current->sighand->siglock);
	if (sigismember(&current->pending.signal, SIGSEGV))
		shadow_call_dequeue_signal(current, &mask, &info, &type);
	spin_unlock_irq(&current->sighand->siglock);
}

static void shadow_fault_task_work(struct callback_head *tw)
{
	struct shadow_fault_work *fw = container_of(tw, struct shadow_fault_work, tw);
	struct pt_regs *regs = task_pt_regs(current);
	unsigned long addr = fw->addr;
	unsigned long page_va = addr & PAGE_MASK;
	unsigned long pc_va;
	struct shadow_mm_ctx *ctx;
	struct shadow_page_entry *e;
	struct page *view_page = NULL, *shadow_page = NULL;
	unsigned long vprot = PROT_READ | PROT_EXEC;
	enum shadow_state st = 0;
	unsigned long flags;
	u32 insn = 0;
	bool is_neon = false;
	bool was_write_abort;
	int rc;

	if ((current->flags & PF_EXITING) || !current->mm || !regs || !user_mode(regs))
		goto out_free;

	pc_va = untagged_addr(regs->pc);
	if (pc_va != fw->pc)
		goto out_free;

	ctx = find_mm_ctx(current->mm);
	if (!ctx || atomic_read(&ctx->passthrough))
		goto out_free;

	spin_lock_irqsave(&ctx->lock, flags);
	e = find_entry_locked(ctx, page_va);
	if (e && e->state == STATE_SHADOW_EXEC) {
		view_page = entry_read_page_locked(e);
		shadow_page = e->shadow_page;
		vprot = e->virt_prot;
		st = e->state;
		get_page(view_page);
		get_page(shadow_page);
	}
	spin_unlock_irqrestore(&ctx->lock, flags);

	if (st != STATE_SHADOW_EXEC)
		goto out_free;

	/*
	 * Policy B virtual permission violation (executing a page whose virt_prot dropped
	 * PROT_EXEC while untouched vma->vm_flags still has VM_EXEC): deliver SIGSEGV directly.
	 */
	if (!(vprot & PROT_EXEC) && addr == pc_va) {
		if (sym_force_sig_fault)
			shadow_call_force_sig_fault(SIGSEGV, SEGV_ACCERR, (void __user *)addr);
		goto out_put;
	}

	if (fetch_user_insn(ctx, page_va, shadow_page, pc_va, &insn)) {
		atomic64_inc(&stat_unhandled_faults);
		if (!shadow_has_pending_segv() && sym_force_sig_fault)
			shadow_call_force_sig_fault(SIGSEGV, SEGV_ACCERR, (void __user *)addr);
		goto out_put;
	}

	/* Handle DC CVAU / IC IVAU cache maintenance fault on Execute-Only pages */
	if ((insn & 0xfffff000u) == 0xd50b7000u) {
		void *kaddr = page_address(shadow_page);
		caches_clean_inval_pou((unsigned long)kaddr,
				       (unsigned long)kaddr + PAGE_SIZE);
		regs->pc += 4;
		shadow_suppress_pending_segv();
		atomic64_inc(&stat_cm_faults);
		goto out_put;
	}

	/*
	 * Because untouched vma->vm_flags has VM_READ|VM_EXEC (without VM_WRITE):
	 *  - EL0 Read Fault (WnR=0): do_page_fault returns 0 without queuing SIGSEGV.
	 *  - EL0 Write Fault (WnR=1): do_page_fault hits bad_area and queues SIGSEGV before
	 *    get_signal() invokes task_work_run().
	 */
	was_write_abort = shadow_has_pending_segv();

	if (was_write_abort) {
		if (vprot & PROT_WRITE) {
			rc = emulate_arm64_store(ctx, regs, insn, &is_neon);
			if (rc == 0) {
				shadow_suppress_pending_segv();
				atomic64_inc(&stat_store_emul);
				if (is_neon)
					atomic64_inc(&stat_neon_write_faults);
				goto out_put;
			}
			pr_warn_ratelimited("shadowart: unsupported store insn=0x%08x pc=%#llx far=%#lx rc=%d\n",
					    insn, regs->pc, addr, rc);
		}
		/* Leave SIGSEGV pending for genuine RO violation */
		atomic64_inc(&stat_unhandled_faults);
		goto out_put;
	}

	/* EL0 Read Fault -> enforce PROT_NONE or emulate Load */
	if (vprot == PROT_NONE) {
		if (sym_force_sig_fault)
			shadow_call_force_sig_fault(SIGSEGV, SEGV_ACCERR, (void __user *)addr);
		goto out_put;
	}

	{
		bool same_page_pc = ((pc_va & PAGE_MASK) == page_va);
		struct page *src_page = view_page;

		if (same_page_pc) {
			if (is_unrewritten_literal_jump_stub(pc_va, insn, addr,
							     (const u8 *)page_address(shadow_page),
							     (const u8 *)page_address(view_page))) {
				src_page = shadow_page;
			} else {
				atomic64_inc(&stat_inpage_gadget_orig);
			}
		}

		rc = emulate_arm64_load(ctx, regs, insn, page_va, src_page, &is_neon);
		if (rc == 0) {
			if (src_page == shadow_page)
				atomic64_inc(&stat_self_read_faults);
			else
				atomic64_inc(&stat_ext_read_faults);
			if (is_neon)
				atomic64_inc(&stat_neon_read_faults);
			goto out_put;
		}
		pr_warn_ratelimited("shadowart: unsupported load insn=0x%08x pc=%#llx far=%#lx rc=%d\n",
				    insn, regs->pc, addr, rc);
		atomic64_inc(&stat_unhandled_faults);
		if (sym_force_sig_fault)
			shadow_call_force_sig_fault(SIGSEGV, SEGV_ACCERR, (void __user *)addr);
	}

out_put:
	put_page(view_page);
	put_page(shadow_page);
out_free:
	kfree(fw);
	atomic_dec(&g_inflight_works);
}

/*
 * Handle EL1 (kernel-mode) permission faults triggered when copy_from_user() /
 * get_user() / strncpy_from_user() executes ARM64 LDTR* against a STATE_SHADOW_EXEC
 * page (PTE_USER=0, PTE_RDONLY=1 while vma->vm_flags still has VM_READ).
 *
 * Without this handler, Linux 6.6 handle_mm_fault() returns 0 (VM_FAULT_MINOR)
 * without setting PTE_USER, causing an infinite EL1 LDTR fault loop that ignores
 * SIGKILL. We transparently emulate LDTR* from entry_read_page_locked() (orig_page
 * or Policy B orig_cow_page) and advance regs->pc += 4, falling back to
 * fixup_exception(regs) ONLY for LDTR* reads hitting virtual PROT_NONE or unmapped
 * cross-page boundaries. STTR* (opc == 0, EL1 writes) are never touched here so
 * do_page_fault() handles bad_area -> fixup_exception() once with zero panic risk.
 */
static void shadow_handle_el1_fault(struct shadow_mm_ctx *ctx,
				    struct pt_regs *regs,
				    unsigned long fault_addr)
{
	u32 insn = 0;
	u32 size, opc, rn, rt;
	s64 imm9;
	unsigned long load_va, cur_va;
	size_t len, off = 0;
	u8 buf[8] __aligned(8);
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	bool vma_ok = false;

	if (copy_from_kernel_nofault(&insn, (const void *)regs->pc, sizeof(insn)) != 0)
		return;

	/* ARM64 Unprivileged Load/Store: size[31:30] 111000 opc[23:22] 0 imm9 10 Rn Rt */
	if ((insn & 0x3f200c00u) != 0x38000800u)
		return;

	size = (insn >> 30) & 3u;
	opc  = (insn >> 22) & 3u;
	if (opc == 0)
		return; /* STTR* write: let do_page_fault() run bad_area -> fixup_exception */
	if ((opc == 2 && size == 3) || (opc == 3 && size >= 2))
		return;

	rn = (insn >> 5) & 0x1fu;
	rt = insn & 0x1fu;
	imm9 = sign_extend_u64((insn >> 12) & 0x1ffu, 9);
	load_va = untagged_addr((unsigned long)((s64)get_xreg_sp(regs, rn) + imm9));
	len = 1UL << size;

	if (load_va + len < load_va || fault_addr < load_va || fault_addr >= load_va + len)
		return;

	/* Verify VMA is live and VM_READ (not mid-munmap) before advancing regs->pc */
	if (!mmap_read_trylock(mm))
		return;
	vma = vma_lookup(mm, fault_addr);
	vma_ok = (vma && (vma->vm_flags & VM_READ));
	mmap_read_unlock(mm);
	if (!vma_ok)
		return;

	cur_va = load_va;
	while (off < len) {
		unsigned long pva = cur_va & PAGE_MASK;
		unsigned long poff = cur_va & ~PAGE_MASK;
		size_t chunk = min_t(size_t, PAGE_SIZE - poff, len - off);
		struct shadow_page_entry *e;
		struct page *view_page = NULL;
		bool prot_none = false;
		unsigned long flags;

		spin_lock_irqsave(&ctx->lock, flags);
		if (!ctx->dead) {
			e = find_entry_locked(ctx, pva);
			if (e && e->state == STATE_SHADOW_EXEC) {
				if (e->virt_prot == PROT_NONE) {
					prot_none = true;
				} else {
					view_page = entry_read_page_locked(e);
					get_page(view_page);
				}
			}
		}
		spin_unlock_irqrestore(&ctx->lock, flags);

		if (prot_none)
			goto do_fixup;

		if (view_page) {
			memcpy(buf + off, (const u8 *)page_address(view_page) + poff, chunk);
			put_page(view_page);
		} else {
			if (copy_from_user_nofault(buf + off, (const void __user *)cur_va, chunk) != 0)
				goto do_fixup;
		}
		cur_va += chunk;
		off += chunk;
	}

	if (write_loaded_value(regs, rt, size, opc, buf) == 0) {
		regs->pc += 4;
		atomic64_inc(&stat_el1_ldtr_emul);
		return;
	}

do_fixup:
	if (sym_fixup_exception && shadow_call_fixup_exception(regs))
		atomic64_inc(&stat_el1_fixups);
}

static void shadow_perf_fault_handler(struct perf_event *event,
				      struct perf_sample_data *data,
				      struct pt_regs *regs)
{
	unsigned long addr, page_va, flags;
	struct shadow_mm_ctx *ctx;
	struct shadow_page_entry *e;
	struct shadow_fault_work *fw;
	bool is_exec_shadow = false;

	/* Prevent perf_event_max_sample_rate throttling on high-rate CRC scans */
	event->hw.interrupts = 0;

	if (!regs || !current->mm || !data)
		return;
	if (atomic_read(&g_active_mm_cnt) == 0)
		return;

	ctx = find_mm_ctx(current->mm);
	if (!ctx || atomic_read(&ctx->passthrough))
		return;

	addr = untagged_addr((unsigned long)data->addr);
	if (!shadow_range_may_overlap(ctx, addr, 1))
		return;
	page_va = addr & PAGE_MASK;

	spin_lock_irqsave(&ctx->lock, flags);
	e = find_entry_locked(ctx, page_va);
	if (e && e->state == STATE_SHADOW_EXEC)
		is_exec_shadow = true;
	spin_unlock_irqrestore(&ctx->lock, flags);

	if (!is_exec_shadow)
		return;

	if (!user_mode(regs)) {
		shadow_handle_el1_fault(ctx, regs, addr);
		return;
	}

	fw = kmalloc(sizeof(*fw), GFP_ATOMIC);
	if (!fw)
		return;
	fw->addr = addr;
	fw->pc = untagged_addr(regs->pc);
	init_task_work(&fw->tw, shadow_fault_task_work);

	atomic_inc(&g_inflight_works);
	if (shadow_call_task_work_add(current, &fw->tw, TWA_SIGNAL) != 0) {
		atomic_dec(&g_inflight_works);
		kfree(fw);
	}
}

static int shadow_perf_cpu_online(unsigned int cpu)
{
	struct perf_event_attr attr = {
		.type           = PERF_TYPE_SOFTWARE,
		.size           = sizeof(struct perf_event_attr),
		.config         = PERF_COUNT_SW_PAGE_FAULTS,
		.sample_period  = 1,
		.sample_type    = PERF_SAMPLE_ADDR,
		.disabled       = 0,
		.exclude_kernel = 0,
		.exclude_hv     = 1,
	};
	struct perf_event *ev;

	if (per_cpu(shadow_perf_ev, cpu))
		return 0;
	ev = perf_event_create_kernel_counter(&attr, cpu, NULL,
					      shadow_perf_fault_handler, NULL);
	if (IS_ERR(ev)) {
		pr_err("shadowart: perf_event_create_kernel_counter(cpu=%u) failed: %ld\n",
		       cpu, PTR_ERR(ev));
		return PTR_ERR(ev);
	}
	per_cpu(shadow_perf_ev, cpu) = ev;
	return 0;
}

static int shadow_perf_cpu_offline(unsigned int cpu)
{
	struct perf_event *ev = per_cpu(shadow_perf_ev, cpu);

	per_cpu(shadow_perf_ev, cpu) = NULL;
	if (ev && !IS_ERR(ev))
		perf_event_release_kernel(ev);
	return 0;
}

/* ---------- 2. Passive mprotect Interceptor (No VMA Split + PTE_CONT + patch_refcnt + Policy A) ---------- */

static int shadow_open_patch_page(struct shadow_mm_ctx *ctx, struct mm_struct *mm,
				  struct vm_area_struct *vma, unsigned long page_va)
{
	struct shadow_page_entry *e, *new_e = NULL;
	struct page *new_shadow = NULL;
	struct page *orig_page = NULL;
	pte_t *cont_saved = NULL;
	spinlock_t *ptl;
	pte_t *ptep, orig_pte, target_patch_pte;
	pteval_t pval, xval;
	unsigned long flags;
	bool existed = false;
	bool need_pte_flip = false;

	/* Fast path: already shadowed (multi-hook / nested concurrent patch / unhook / re-hook) */
	spin_lock_irqsave(&ctx->lock, flags);
	e = find_entry_locked(ctx, page_va);
	if (e) {
		if (e->state == STATE_PATCHING) {
			e->patch_refcnt++;
			atomic64_inc(&stat_nested_patch_opens);
		} else {
			e->state = STATE_PATCHING;
			e->patch_refcnt = 1;
			target_patch_pte = e->patch_pte;
			need_pte_flip = true;
			update_exec_envelope_locked(ctx);
		}
		existed = true;
	}
	spin_unlock_irqrestore(&ctx->lock, flags);

	if (existed) {
		if (need_pte_flip) {
			ptep = walk_to_pte_lock(mm, page_va, &ptl);
			if (ptep) {
				shadow_write_pte_bbm(mm, page_va, ptep, target_patch_pte);
				pte_unmap_unlock(ptep, ptl);
			}
		}
		return 0;
	}

	/* Slow path: first time this page is being patched */
	new_shadow = alloc_page(GFP_KERNEL);
	new_e = kzalloc(sizeof(*new_e), GFP_KERNEL);
	if (!new_shadow || !new_e) {
		if (new_shadow) put_page(new_shadow);
		kfree(new_e);
		return -ENOMEM;
	}

#ifndef set_ptes
retry_pte_walk:
#endif
	/* Step 1: Read orig_pte & pin orig_page (under ptl ONLY, no ctx->lock) */
	ptep = walk_to_pte_lock(mm, page_va, &ptl);
	if (!ptep) {
		kfree(cont_saved);
		put_page(new_shadow);
		kfree(new_e);
		return -ENOENT;
	}
	orig_pte = ptep_get(ptep);
	if (!pte_present(orig_pte)) {
		pte_unmap_unlock(ptep, ptl);
		kfree(cont_saved);
		put_page(new_shadow);
		kfree(new_e);
		return -ENOENT;
	}
	if (pte_val(orig_pte) & PTE_CONT) {
#ifndef set_ptes
		if (!cont_saved) {
			pte_unmap_unlock(ptep, ptl);
			cont_saved = kmalloc_array(CONT_PTES, sizeof(pte_t), GFP_KERNEL);
			if (!cont_saved) {
				put_page(new_shadow);
				kfree(new_e);
				return -ENOMEM;
			}
			goto retry_pte_walk;
		}
#endif
		unfold_cont_pte_locked(mm, page_va, ptep, orig_pte, cont_saved);
		orig_pte = ptep_get(ptep);
	}
	orig_page = vm_normal_page(vma, page_va, orig_pte);
	if (!orig_page) {
		pte_unmap_unlock(ptep, ptl);
		kfree(cont_saved);
		put_page(new_shadow);
		kfree(new_e);
		return -EFAULT;
	}
	get_page(orig_page);
	pte_unmap_unlock(ptep, ptl);
	kfree(cont_saved);
	cont_saved = NULL;

	/* Step 2: Copy & flush caches OUTSIDE all spinlocks */
	memcpy(page_address(new_shadow), page_address(orig_page), PAGE_SIZE);
	caches_clean_inval_pou((unsigned long)page_address(new_shadow),
			       (unsigned long)page_address(new_shadow) + PAGE_SIZE);

	/* PATCHING PTE: RWX on shadow_page (clear PTE_RDONLY & PTE_CONT, set PTE_WRITE|PTE_DIRTY) */
	pval = shadow_pte_replace_phys(orig_pte, page_to_phys(new_shadow));
	pval &= ~(PTE_RDONLY | PTE_UXN | PTE_CONT);
	pval |= (PTE_USER | PTE_WRITE | PTE_DIRTY | PTE_PXN | PTE_VALID | PTE_AF);

	/* SHADOW_EXEC PTE: EL0 Execute-Only on shadow_page (PTE_USER=0, PTE_RDONLY=1, PTE_UXN=0) */
	xval = shadow_pte_replace_phys(orig_pte, page_to_phys(new_shadow));
	xval &= ~(PTE_USER | PTE_WRITE | PTE_UXN | PTE_CONT);
	xval |= (PTE_RDONLY | PTE_PXN | PTE_VALID | PTE_AF);

	new_e->page_va = page_va;
	new_e->orig_page = orig_page;
	new_e->orig_cow_page = NULL;
	new_e->shadow_page = new_shadow;
	new_e->orig_pte = __pte(pte_val(orig_pte) & ~PTE_CONT);
	new_e->patch_pte = __pte(pval);
	new_e->exec_pte = __pte(xval);
	new_e->noexec_pte = __pte(xval | PTE_UXN);
	new_e->state = STATE_PATCHING;
	new_e->patch_refcnt = 1;
	new_e->virt_prot = PROT_READ | PROT_EXEC;
	new_e->cow_dirty = false;

	/* Step 3: Register entry (under ctx->lock ONLY) */
	spin_lock_irqsave(&ctx->lock, flags);
	if (ctx->dead) {
		spin_unlock_irqrestore(&ctx->lock, flags);
		free_entry(new_e);
		return -EAGAIN;
	}
	e = find_entry_locked(ctx, page_va);
	if (e) {
		/* Concurrent thread created entry first: join its patch_refcnt cleanly */
		if (e->state == STATE_PATCHING) {
			e->patch_refcnt++;
			atomic64_inc(&stat_nested_patch_opens);
		} else {
			e->state = STATE_PATCHING;
			e->patch_refcnt = 1;
			target_patch_pte = e->patch_pte;
			need_pte_flip = true;
			update_exec_envelope_locked(ctx);
		}
		spin_unlock_irqrestore(&ctx->lock, flags);
		free_entry(new_e);
		if (need_pte_flip) {
			ptep = walk_to_pte_lock(mm, page_va, &ptl);
			if (ptep) {
				shadow_write_pte_bbm(mm, page_va, ptep, target_patch_pte);
				pte_unmap_unlock(ptep, ptl);
			}
		}
		return 0;
	}
	list_add(&new_e->node, &ctx->pages);
	spin_unlock_irqrestore(&ctx->lock, flags);

	/* Step 4: Install patch_pte via BBM (under ptl ONLY) */
	ptep = walk_to_pte_lock(mm, page_va, &ptl);
	if (ptep) {
		shadow_write_pte_bbm(mm, page_va, ptep, new_e->patch_pte);
		pte_unmap_unlock(ptep, ptl);
	}

	pr_info("shadowart: PATCH_OPEN pid=%d va=%#lx orig_pte=%#llx\n",
		current->tgid, page_va, (u64)pte_val(new_e->orig_pte));
	return 0;
}

static int rewrite_literal_jump_stubs(void *shadow_kaddr, const void *orig_kaddr)
{
	u8 *sh = (u8 *)shadow_kaddr;
	const u8 *og = (const u8 *)orig_kaddr;
	int rewritten = 0;
	unsigned long off;

	for (off = 0; off + 16 <= PAGE_SIZE; off += 4) {
		u32 w0, w1, rt, imm19, w;
		unsigned long delta, stub_len, pad_off;
		bool pads_ok = true;
		u64 target;
		u32 rep[5];
		int n_insns;

		memcpy(&w0, sh + off, 4);
		if ((w0 & 0xff000000u) != 0x58000000u)
			continue;
		rt = w0 & 0x1fu;
		if (rt == 31)
			continue;
		imm19 = (w0 >> 5) & 0x7ffffu;
		if (imm19 < 2 || imm19 > 8)
			continue;
		delta = (unsigned long)imm19 * 4UL;
		stub_len = delta + 8;
		if (off + stub_len > PAGE_SIZE)
			continue;

		memcpy(&w1, sh + off + 4, 4);
		if (w1 != (0xd61f0000u | (rt << 5)))
			continue;

		for (pad_off = 8; pad_off < delta; pad_off += 4) {
			memcpy(&w, sh + off + pad_off, 4);
			if (w != 0xd503201fu) {
				pads_ok = false;
				break;
			}
		}
		if (!pads_ok)
			continue;

		if (memcmp(sh + off, og + off, stub_len) == 0)
			continue;

		memcpy(&target, sh + off + delta, 8);
		if ((target >> 48) == 0) {
			rep[0] = 0xd2800000u | (((u32)(target & 0xffffULL)) << 5) | rt;
			rep[1] = 0xf2a00000u | (((u32)((target >> 16) & 0xffffULL)) << 5) | rt;
			rep[2] = 0xf2c00000u | (((u32)((target >> 32) & 0xffffULL)) << 5) | rt;
			rep[3] = 0xd61f0000u | (rt << 5);
			n_insns = 4;
		} else if (stub_len >= 20) {
			rep[0] = 0xd2800000u | (((u32)(target & 0xffffULL)) << 5) | rt;
			rep[1] = 0xf2a00000u | (((u32)((target >> 16) & 0xffffULL)) << 5) | rt;
			rep[2] = 0xf2c00000u | (((u32)((target >> 32) & 0xffffULL)) << 5) | rt;
			rep[3] = 0xf2e00000u | (((u32)((target >> 48) & 0xffffULL)) << 5) | rt;
			rep[4] = 0xd61f0000u | (rt << 5);
			n_insns = 5;
		} else {
			continue;
		}

		memcpy(sh + off, rep, (size_t)n_insns * 4);
		for (pad_off = (unsigned long)n_insns * 4; pad_off < stub_len; pad_off += 4) {
			u32 nop = 0xd503201fu;
			memcpy(sh + off + pad_off, &nop, 4);
		}

		rewritten++;
		off += stub_len - 4;
	}

	if (rewritten)
		atomic64_add(rewritten, &stat_stubs_rewritten);
	return rewritten;
}

/*
 * Policy B helper: Ensure a STATE_SHADOW_EXEC entry exists at page_va WITHOUT ever
 * exposing STATE_PATCHING (patch_pte). Used when Policy B mprotect or /proc/self/mem
 * touches a previously unshadowed page of target_so after STAGE_LOCKED.
 * Must be called with mmap_read_lock(mm) held and NO spinlocks held.
 */
static int shadow_ensure_exec_entry(struct shadow_mm_ctx *ctx, struct mm_struct *mm,
				    struct vm_area_struct *vma, unsigned long page_va)
{
	struct shadow_page_entry *e, *new_e = NULL;
	struct page *new_shadow = NULL, *orig_page = NULL;
	pte_t *cont_saved = NULL;
	spinlock_t *ptl;
	pte_t *ptep, orig_pte;
	pteval_t pval, xval;
	unsigned long flags;
	bool existed = false;

	spin_lock_irqsave(&ctx->lock, flags);
	if (!ctx->dead && find_entry_locked(ctx, page_va) != NULL)
		existed = true;
	spin_unlock_irqrestore(&ctx->lock, flags);
	if (existed)
		return 0;

	new_e = kzalloc(sizeof(*new_e), GFP_KERNEL);
	new_shadow = alloc_page(GFP_KERNEL);
	if (!new_e || !new_shadow) {
		if (new_shadow) put_page(new_shadow);
		kfree(new_e);
		return -ENOMEM;
	}

#ifndef set_ptes
retry_exec_pte_walk:
#endif
	ptep = walk_to_pte_lock(mm, page_va, &ptl);
	if (!ptep) {
		kfree(cont_saved);
		put_page(new_shadow);
		kfree(new_e);
		return -ENOENT;
	}
	orig_pte = ptep_get(ptep);
	if (!pte_present(orig_pte)) {
		pte_unmap_unlock(ptep, ptl);
		kfree(cont_saved);
		put_page(new_shadow);
		kfree(new_e);
		return -ENOENT;
	}
	if (pte_val(orig_pte) & PTE_CONT) {
#ifndef set_ptes
		if (!cont_saved) {
			pte_unmap_unlock(ptep, ptl);
			cont_saved = kmalloc_array(CONT_PTES, sizeof(pte_t), GFP_KERNEL);
			if (!cont_saved) {
				put_page(new_shadow);
				kfree(new_e);
				return -ENOMEM;
			}
			goto retry_exec_pte_walk;
		}
#endif
		unfold_cont_pte_locked(mm, page_va, ptep, orig_pte, cont_saved);
		orig_pte = ptep_get(ptep);
	}
	orig_page = vm_normal_page(vma, page_va, orig_pte);
	if (!orig_page) {
		pte_unmap_unlock(ptep, ptl);
		kfree(cont_saved);
		put_page(new_shadow);
		kfree(new_e);
		return -EFAULT;
	}
	get_page(orig_page);
	pte_unmap_unlock(ptep, ptl);
	kfree(cont_saved);

	memcpy(page_address(new_shadow), page_address(orig_page), PAGE_SIZE);
	caches_clean_inval_pou((unsigned long)page_address(new_shadow),
			       (unsigned long)page_address(new_shadow) + PAGE_SIZE);

	pval = shadow_pte_replace_phys(orig_pte, page_to_phys(new_shadow));
	pval &= ~(PTE_RDONLY | PTE_UXN | PTE_CONT);
	pval |= (PTE_USER | PTE_WRITE | PTE_DIRTY | PTE_PXN | PTE_VALID | PTE_AF);

	xval = shadow_pte_replace_phys(orig_pte, page_to_phys(new_shadow));
	xval &= ~(PTE_USER | PTE_WRITE | PTE_UXN | PTE_CONT);
	xval |= (PTE_RDONLY | PTE_PXN | PTE_VALID | PTE_AF);

	new_e->page_va = page_va;
	new_e->orig_page = orig_page;
	new_e->orig_cow_page = NULL;
	new_e->shadow_page = new_shadow;
	new_e->orig_pte = __pte(pte_val(orig_pte) & ~PTE_CONT);
	new_e->patch_pte = __pte(pval);
	new_e->exec_pte = __pte(xval);
	new_e->noexec_pte = __pte(xval | PTE_UXN);
	new_e->state = STATE_SHADOW_EXEC;
	new_e->patch_refcnt = 0;
	new_e->virt_prot = PROT_READ | PROT_EXEC;
	new_e->cow_dirty = false;

	spin_lock_irqsave(&ctx->lock, flags);
	if (ctx->dead) {
		spin_unlock_irqrestore(&ctx->lock, flags);
		free_entry(new_e);
		return -EAGAIN;
	}
	e = find_entry_locked(ctx, page_va);
	if (e) {
		spin_unlock_irqrestore(&ctx->lock, flags);
		free_entry(new_e);
		return 0;
	}
	list_add(&new_e->node, &ctx->pages);
	update_exec_envelope_locked(ctx);
	spin_unlock_irqrestore(&ctx->lock, flags);

	ptep = walk_to_pte_lock(mm, page_va, &ptl);
	if (ptep) {
		shadow_write_pte_bbm(mm, page_va, ptep, new_e->exec_pte);
		pte_unmap_unlock(ptep, ptl);
	}
	pr_info("shadowart: POLICY_B_ARM pid=%d va=%#lx (direct SHADOW_EXEC)\n",
		current->tgid, page_va);
	return 0;
}

static int shadow_close_patch_page(struct shadow_mm_ctx *ctx, struct mm_struct *mm,
				   unsigned long page_va)
{
	struct shadow_page_entry *e;
	struct shadow_page_entry *clean_to_free = NULL;
	struct page *shadow_page = NULL, *orig_page = NULL, *orig_cow_page = NULL;
	pte_t target_pte = __pte(0);
	spinlock_t *ptl;
	pte_t *ptep;
	unsigned long flags;
	bool is_clean = false;
	bool should_seal = false;
	int n_rewritten = 0;

	/* Step 1: Decrement patch_refcnt under ctx->lock; seal ONLY when refcnt reaches 0 */
	spin_lock_irqsave(&ctx->lock, flags);
	e = find_entry_locked(ctx, page_va);
	if (e && e->state == STATE_PATCHING) {
		if (e->patch_refcnt > 1) {
			e->patch_refcnt--;
			spin_unlock_irqrestore(&ctx->lock, flags);
			return 0;
		}
		e->patch_refcnt = 0;
		shadow_page = e->shadow_page;
		orig_page = e->orig_page;
		orig_cow_page = e->orig_cow_page;
		get_page(shadow_page);
		get_page(orig_page);
		if (orig_cow_page)
			get_page(orig_cow_page);
		should_seal = true;
	}
	spin_unlock_irqrestore(&ctx->lock, flags);

	if (!should_seal)
		return 0;

	/* Step 2: Outside spinlocks: rewrite stubs, compare, flush I-cache */
	n_rewritten = rewrite_literal_jump_stubs(page_address(shadow_page),
						 page_address(orig_page));
	is_clean = (memcmp(page_address(shadow_page), page_address(orig_page), PAGE_SIZE) == 0) &&
		   (!orig_cow_page ||
		    memcmp(page_address(orig_cow_page), page_address(orig_page), PAGE_SIZE) == 0);
	if (!is_clean) {
		void *kaddr = page_address(shadow_page);
		caches_clean_inval_pou((unsigned long)kaddr,
				       (unsigned long)kaddr + PAGE_SIZE);
	}
	put_page(shadow_page);
	put_page(orig_page);
	if (orig_cow_page)
		put_page(orig_cow_page);

	/* Step 3: Commit state transition (verify no concurrent open raced in) */
	spin_lock_irqsave(&ctx->lock, flags);
	e = find_entry_locked(ctx, page_va);
	if (!e || ctx->dead || e->state != STATE_PATCHING || e->patch_refcnt > 0) {
		spin_unlock_irqrestore(&ctx->lock, flags);
		return 0;
	}
	if (is_clean) {
		list_del(&e->node);
		target_pte = e->orig_pte;
		clean_to_free = e;
	} else {
		e->state = STATE_SHADOW_EXEC;
		e->virt_prot = PROT_READ | PROT_EXEC;
		target_pte = e->exec_pte;
	}
	update_exec_envelope_locked(ctx);
	spin_unlock_irqrestore(&ctx->lock, flags);

	/* Step 4: Install final PTE via BBM */
	ptep = walk_to_pte_lock(mm, page_va, &ptl);
	if (ptep) {
		shadow_write_pte_bbm(mm, page_va, ptep, target_pte);
		pte_unmap_unlock(ptep, ptl);
	}

	if (clean_to_free) {
		pr_info("shadowart: PATCH_CLEAN_REVERT pid=%d va=%#lx (matches original)\n",
			current->tgid, page_va);
		free_entry(clean_to_free);
	} else {
		pr_info("shadowart: PATCH_SEAL pid=%d va=%#lx (SHADOW_EXEC armed, stubs_rewritten=%d)\n",
			current->tgid, page_va, n_rewritten);
	}
	return 0;
}

/*
 * Locked-stage mprotect handler (shared by Policy A and Policy B):
 *  - Never exposes patch_pte (hardware PTE remains Execute-Only or noexec_pte).
 *  - Validates SELinux FILE__EXECMOD via security_file_mprotect(&fake_vma) BEFORE mutating state.
 *  - Updates per-page virt_prot and flips PTE_UXN when PROT_EXEC toggles.
 *  - In Policy B (dual-write), rewrites newly written literal jump stubs on shadow_page and
 *    flushes I-cache when sealing back to PROT_READ|PROT_EXEC; in Policy A (silent discard),
 *    shadow_page is untouched by post-lockdown writes.
 */
static long shadow_mprotect_locked(struct shadow_mm_ctx *ctx, struct mm_struct *mm,
				   unsigned long s, unsigned long e, unsigned long prot)
{
	struct vm_area_struct *vma, *fake_vma;
	unsigned long va;
	unsigned long clean_prot = prot & (PROT_READ | PROT_WRITE | PROT_EXEC);
	bool is_dual_write = (atomic_read(&ctx->policy_mode) == 1);
	long ret = 0;

	/* Pre-fault unshadowed pages outside mmap_lock if we will need to arm shadow entries */
	if ((clean_prot & PROT_WRITE) || !(clean_prot & PROT_EXEC)) {
		for (va = s; va < e; va += PAGE_SIZE) {
			if (!has_entry(ctx, va)) {
				u8 dummy;
				if (copy_from_user(&dummy, (const void __user *)va, 1))
					return -EFAULT;
			}
		}
	}

	fake_vma = kmalloc(sizeof(*fake_vma), GFP_KERNEL);
	if (!fake_vma)
		return -ENOMEM;

	atomic64_inc(&stat_mprotect_intercepts);
	mmap_read_lock(mm);
	vma = vma_lookup(mm, s);
	if (!vma || e > vma->vm_end || !is_target_vma(vma)) {
		ret = -EAGAIN;
		goto out_unlock;
	}

	/* Pass 1: Validate SELinux FILE__EXECMOD / security_file_mprotect across [s, e) */
	for (va = s; va < e; va += PAGE_SIZE) {
		unsigned long old_prot = PROT_READ | PROT_EXEC;
		bool dirty = false;
		unsigned long flags;
		struct shadow_page_entry *ent;
		int sec_rc = 0;

		spin_lock_irqsave(&ctx->lock, flags);
		if (!ctx->dead) {
			ent = find_entry_locked(ctx, va);
			if (ent) {
				old_prot = ent->virt_prot;
				dirty = ent->cow_dirty;
			}
		}
		spin_unlock_irqrestore(&ctx->lock, flags);

		memcpy(fake_vma, vma, sizeof(*fake_vma));
		vm_flags_init(fake_vma, (vma->vm_flags & ~VM_EXEC) |
					((old_prot & PROT_EXEC) ? VM_EXEC : 0));
		fake_vma->anon_vma = dirty ? (struct anon_vma *)1UL : vma->anon_vma;

		if (sym_security_file_mprotect)
			sec_rc = shadow_call_security_file_mprotect(fake_vma, clean_prot, clean_prot);
		if (sec_rc == 0 && enforce_execmod_compat &&
		    (clean_prot & PROT_EXEC) && !(old_prot & PROT_EXEC) && dirty)
			sec_rc = -EACCES;

		if (sec_rc) {
			if ((clean_prot & PROT_EXEC) && !(old_prot & PROT_EXEC) && dirty)
				atomic64_inc(&stat_execmod_denies);
			ret = sec_rc;
			goto out_unlock;
		}
	}

	/* Pass 2: Apply virt_prot, arm entries lazily, toggle PTE_UXN, and rewrite stubs on seal */
	for (va = s; va < e; va += PAGE_SIZE) {
		struct shadow_page_entry *ent, *clean_to_free = NULL;
		struct page *sh_pg = NULL, *og_pg = NULL, *cow_pg = NULL;
		unsigned long old_prot = PROT_READ | PROT_EXEC;
		pte_t desired_pte = __pte(0);
		bool need_pte_flip = false;
		bool need_seal_check = false;
		bool is_clean = false;
		unsigned long flags;

		if (!(clean_prot & PROT_WRITE) && (clean_prot & PROT_EXEC) && !has_entry(ctx, va))
			continue;

		ret = shadow_ensure_exec_entry(ctx, mm, vma, va);
		if (ret < 0) {
			if (ret == -EAGAIN)
				ret = 0;
			goto out_unlock;
		}

		spin_lock_irqsave(&ctx->lock, flags);
		ent = !ctx->dead ? find_entry_locked(ctx, va) : NULL;
		if (ent && ent->state == STATE_SHADOW_EXEC) {
			old_prot = ent->virt_prot;
			ent->virt_prot = clean_prot;
			if ((old_prot & PROT_EXEC) != (clean_prot & PROT_EXEC)) {
				desired_pte = (clean_prot & PROT_EXEC) ? ent->exec_pte : ent->noexec_pte;
				need_pte_flip = true;
			}
			if (!(clean_prot & PROT_WRITE) && (clean_prot & PROT_EXEC) && ent->cow_dirty) {
				sh_pg = ent->shadow_page;
				og_pg = ent->orig_page;
				cow_pg = ent->orig_cow_page;
				get_page(sh_pg);
				get_page(og_pg);
				if (cow_pg)
					get_page(cow_pg);
				need_seal_check = true;
			}
		}
		spin_unlock_irqrestore(&ctx->lock, flags);

		if (need_seal_check) {
			if (is_dual_write)
				rewrite_literal_jump_stubs(page_address(sh_pg), page_address(og_pg));
			is_clean = (memcmp(page_address(sh_pg), page_address(og_pg), PAGE_SIZE) == 0) &&
				   (!cow_pg ||
				    memcmp(page_address(cow_pg), page_address(og_pg), PAGE_SIZE) == 0);
			if (is_dual_write && !is_clean) {
				void *kaddr = page_address(sh_pg);
				caches_clean_inval_pou((unsigned long)kaddr,
						       (unsigned long)kaddr + PAGE_SIZE);
			}
			put_page(sh_pg);
			put_page(og_pg);
			if (cow_pg)
				put_page(cow_pg);

			if (is_clean) {
				spin_lock_irqsave(&ctx->lock, flags);
				ent = !ctx->dead ? find_entry_locked(ctx, va) : NULL;
				if (ent && ent->state == STATE_SHADOW_EXEC &&
				    !(ent->virt_prot & PROT_WRITE) && (ent->virt_prot & PROT_EXEC)) {
					list_del(&ent->node);
					desired_pte = ent->orig_pte;
					need_pte_flip = true;
					clean_to_free = ent;
					update_exec_envelope_locked(ctx);
				}
				spin_unlock_irqrestore(&ctx->lock, flags);
			}
		}

		if (need_pte_flip) {
			spinlock_t *ptl;
			pte_t *ptep = walk_to_pte_lock(mm, va, &ptl);
			if (ptep) {
				shadow_write_pte_bbm(mm, va, ptep, desired_pte);
				pte_unmap_unlock(ptep, ptl);
			}
		}

		if (clean_to_free) {
			pr_info("shadowart: PATCH_CLEAN_REVERT pid=%d va=%#lx (locked stage matches original)\n",
				current->tgid, va);
			free_entry(clean_to_free);
		}
	}

out_unlock:
	mmap_read_unlock(mm);
	kfree(fake_vma);
	return ret;
}

static long shadow_sys_mprotect(const struct pt_regs *regs)
{
	unsigned long start = untagged_addr(regs->regs[0]);
	size_t len = (size_t)regs->regs[1];
	unsigned long prot = regs->regs[2];
	struct mm_struct *mm = current->mm;
	unsigned long s, e, va;
	struct vm_area_struct *vma;
	bool all_target = false;
	bool any_target = false;
	struct shadow_mm_ctx *ctx;

	if (!mm || len == 0 || (start & ~PAGE_MASK))
		return orig_sys_mprotect(regs);

	s = start;
	e = PAGE_ALIGN(start + len);
	if (e <= s)
		return orig_sys_mprotect(regs);

	mmap_read_lock(mm);
	vma = vma_lookup(mm, s);
	if (vma && e <= vma->vm_end && is_target_vma(vma)) {
		all_target = true;
		any_target = true;
	} else if ((prot & PROT_WRITE) && (!vma || e > vma->vm_end)) {
		for (vma = find_vma(mm, s); vma && vma->vm_start < e;
		     vma = find_vma(mm, vma->vm_end)) {
			if (is_target_vma(vma)) {
				any_target = true;
				break;
			}
			if (vma->vm_end >= e || vma->vm_end < vma->vm_start)
				break;
		}
	}
	mmap_read_unlock(mm);

	if (!all_target) {
		/* Block cross-VMA mprotect(PROT_WRITE) overlapping target_so once STAGE_LOCKED */
		if (any_target && (prot & PROT_WRITE)) {
			ctx = find_mm_ctx(mm);
			if (ctx && !atomic_read(&ctx->passthrough) && atomic_read(&ctx->locked)) {
				atomic64_inc(&stat_locked_write_denies);
				return -EACCES;
			}
		}
		return orig_sys_mprotect(regs);
	}

	ctx = find_mm_ctx(mm);
	if (ctx) {
		/* Forked child of a shadowed parent -> stock mprotect passthrough */
		if (atomic_read(&ctx->passthrough)) {
			atomic64_inc(&stat_fork_mprotect_passthru);
			return orig_sys_mprotect(regs);
		}
		if (atomic_read(&ctx->locked)) {
			long rc_l = shadow_mprotect_locked(ctx, mm, s, e, prot);
			return (rc_l == -EAGAIN) ? orig_sys_mprotect(regs) : rc_l;
		}
	} else {
		/* Race-free check: if our real_parent already has a shadow_mm_ctx, we are a forked child */
		bool parent_shadowed = false;
		int uid_act;

		rcu_read_lock();
		{
			struct task_struct *parent = rcu_dereference(current->real_parent);
			struct mm_struct *pmm = parent ? READ_ONCE(parent->mm) : NULL;
			if (pmm && pmm != mm && find_mm_ctx(pmm))
				parent_shadowed = true;
		}
		rcu_read_unlock();
		if (parent_shadowed) {
			mark_mm_passthrough(mm);
			atomic64_inc(&stat_fork_mprotect_passthru);
			return orig_sys_mprotect(regs);
		}

		/* Per-UID & master switch check BEFORE creating shadow_mm_ctx */
		uid_act = resolve_uid_action(from_kuid(&init_user_ns, current_uid()));
		if (uid_act == UID_ACT_OFF)
			return orig_sys_mprotect(regs);

		ctx = get_or_create_mm_ctx(mm);
		if (IS_ERR(ctx))
			return orig_sys_mprotect(regs);
		if (atomic_read(&ctx->passthrough)) {
			atomic64_inc(&stat_fork_mprotect_passthru);
			return orig_sys_mprotect(regs);
		}
		atomic_set(&ctx->policy_mode, (uid_act == UID_ACT_POLICY_B) ? 1 : 0);
		if (atomic_read(&ctx->locked)) {
			long rc_l = shadow_mprotect_locked(ctx, mm, s, e, prot);
			return (rc_l == -EAGAIN) ? orig_sys_mprotect(regs) : rc_l;
		}
	}

	/* Fault in only UNSHADOWED pages before acquiring mmap_lock (safe with EPAN=1) */
	if (prot & PROT_WRITE) {
		for (va = s; va < e; va += PAGE_SIZE) {
			if (!has_entry(ctx, va)) {
				u8 dummy;
				if (copy_from_user(&dummy, (const void __user *)va, 1))
					return orig_sys_mprotect(regs);
			}
		}
	}

	atomic64_inc(&stat_mprotect_intercepts);

	mmap_read_lock(mm);
	vma = vma_lookup(mm, s);
	if (!vma || e > vma->vm_end || !is_target_vma(vma)) {
		mmap_read_unlock(mm);
		return orig_sys_mprotect(regs);
	}

	for (va = s; va < e; va += PAGE_SIZE) {
		int rc = 0;
		if (prot & PROT_WRITE)
			rc = shadow_open_patch_page(ctx, mm, vma, va);
		else if (prot & PROT_EXEC)
			rc = shadow_close_patch_page(ctx, mm, va);

		if (rc < 0 && rc != -EAGAIN) {
			mmap_read_unlock(mm);
			return orig_sys_mprotect(regs);
		}
	}
	mmap_read_unlock(mm);

	/* Return 0 without touching VMA flags -> zero VMA split */
	return 0;
}

/* ---------- 3. Automatic Stage Lockdown on First mmap(lockdown_prefix) ---------- */

static void shadow_mmap_lockdown_fd(int fd)
{
	struct mm_struct *mm = current->mm;
	struct shadow_mm_ctx *ctx;
	struct file *f;
	char *pathbuf, *p;
	size_t plen;

	if (!mm || fd < 0 || !lockdown_prefix || !lockdown_prefix[0])
		return;

	ctx = find_mm_ctx(mm);
	if (!ctx || atomic_read(&ctx->locked) || atomic_read(&ctx->passthrough))
		return;

	f = fget((unsigned int)fd);
	if (!f)
		return;

	pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (pathbuf) {
		p = d_path(&f->f_path, pathbuf, PATH_MAX);
		if (!IS_ERR(p)) {
			plen = strlen(lockdown_prefix);
			if (strncmp(p, lockdown_prefix, plen) == 0) {
				if (atomic_xchg(&ctx->locked, 1) == 0) {
					atomic64_inc(&stat_auto_lockdowns);
					pr_info("shadowart: AUTO_LOCKDOWN pid=%d path=%s\n",
						current->tgid, p);
				}
			}
		}
		kfree(pathbuf);
	}
	fput(f);
}

/* ---------- 4. GUP / Cross-Process Read Views ---------- */

static inline bool should_bypass_cross_read(struct mm_struct *target_mm)
{
	if (!allow_root_cross_read)
		return false;
	if (current->mm == target_mm)
		return false; /* Self-read via /proc/self/mem or process_vm_readv(getpid()) -> ALWAYS orig_page */
	if (uid_eq(current_uid(), GLOBAL_ROOT_UID)) {
		atomic64_inc(&stat_root_cross_bypass);
		return true;
	}
	return false;
}

static int sanitize_user_read_buf(struct mm_struct *target_mm,
				  unsigned long remote_va,
				  char __user *user_dst,
				  size_t len,
				  atomic64_t *counter)
{
	struct shadow_mm_ctx *ctx;
	unsigned long cur_va = untagged_addr(remote_va);
	unsigned long end_va = cur_va + len;
	size_t dst_off = 0;
	int fixed = 0;

	if (!target_mm || len == 0 || end_va < cur_va)
		return 0;

	ctx = find_mm_ctx(target_mm);
	if (!ctx || atomic_read(&ctx->passthrough))
		return 0;

	if (should_bypass_cross_read(target_mm))
		return 0;

	while (cur_va < end_va) {
		unsigned long page_va = cur_va & PAGE_MASK;
		unsigned long page_off = cur_va & ~PAGE_MASK;
		size_t chunk = min_t(size_t, PAGE_SIZE - page_off, end_va - cur_va);
		struct page *orig_page = NULL;
		struct shadow_page_entry *e;
		unsigned long flags;

		spin_lock_irqsave(&ctx->lock, flags);
		e = find_entry_locked(ctx, page_va);
		if (e && e->state == STATE_SHADOW_EXEC) {
			orig_page = entry_read_page_locked(e);
			get_page(orig_page);
		}
		spin_unlock_irqrestore(&ctx->lock, flags);

		if (orig_page) {
			if (copy_to_user(user_dst + dst_off,
					 (u8 *)page_address(orig_page) + page_off,
					 chunk) == 0)
				fixed++;
			put_page(orig_page);
		}

		cur_va += chunk;
		dst_off += chunk;
	}

	if (fixed && counter)
		atomic64_add(fixed, counter);
	return fixed;
}

static struct mm_struct *get_mm_by_vpid(pid_t pid)
{
	struct task_struct *task;
	struct mm_struct *mm = NULL;

	if (pid == task_tgid_vnr(current)) {
		if (current->mm && mmget_not_zero(current->mm))
			return current->mm;
		return NULL;
	}
	rcu_read_lock();
	task = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (task) {
		mm = get_task_mm(task);
		put_task_struct(task);
	}
	return mm;
}

static long shadow_sys_process_vm_readv(const struct pt_regs *regs)
{
	pid_t pid = (pid_t)regs->regs[0];
	const struct iovec __user *u_lvec = (const struct iovec __user *)regs->regs[1];
	unsigned long liovcnt = regs->regs[2];
	const struct iovec __user *u_rvec = (const struct iovec __user *)regs->regs[3];
	unsigned long riovcnt = regs->regs[4];
	long ret = orig_sys_process_vm_readv(regs);
	struct mm_struct *target_mm;
	struct iovec *lvec = NULL, *rvec = NULL;
	unsigned long li = 0, ri = 0;
	size_t loff = 0, roff = 0, remaining;

	if (ret <= 0 || liovcnt == 0 || riovcnt == 0 || liovcnt > 1024 || riovcnt > 1024)
		return ret;

	target_mm = get_mm_by_vpid(pid);
	if (!target_mm)
		return ret;
	if (!find_mm_ctx(target_mm)) {
		mmput(target_mm);
		return ret;
	}

	lvec = kmalloc_array(liovcnt, sizeof(*lvec), GFP_KERNEL);
	rvec = kmalloc_array(riovcnt, sizeof(*rvec), GFP_KERNEL);
	if (!lvec || !rvec ||
	    copy_from_user(lvec, u_lvec, liovcnt * sizeof(*lvec)) ||
	    copy_from_user(rvec, u_rvec, riovcnt * sizeof(*rvec))) {
		kfree(lvec);
		kfree(rvec);
		mmput(target_mm);
		return ret;
	}

	remaining = (size_t)ret;
	while (remaining > 0 && li < liovcnt && ri < riovcnt) {
		size_t lrem = lvec[li].iov_len - loff;
		size_t rrem = rvec[ri].iov_len - roff;
		size_t step = min(remaining, min(lrem, rrem));

		if (step > 0) {
			sanitize_user_read_buf(target_mm,
					       (unsigned long)rvec[ri].iov_base + roff,
					       (char __user *)lvec[li].iov_base + loff,
					       step, &stat_gup_pvm_fixes);
			remaining -= step;
			loff += step;
			roff += step;
		}
		if (loff >= lvec[li].iov_len) { li++; loff = 0; }
		if (roff >= rvec[ri].iov_len) { ri++; roff = 0; }
	}

	kfree(lvec);
	kfree(rvec);
	mmput(target_mm);
	return ret;
}

static ssize_t shadow_proc_mem_read(struct file *file, char __user *buf,
				    size_t count, loff_t *ppos)
{
	loff_t start_pos = ppos ? *ppos : 0;
	ssize_t ret = orig_proc_mem_read(file, buf, count, ppos);
	struct mm_struct *target_mm = file ? (struct mm_struct *)file->private_data : NULL;

	if (ret > 0 && target_mm && mmget_not_zero(target_mm)) {
		sanitize_user_read_buf(target_mm, (unsigned long)start_pos,
				       buf, (size_t)ret, &stat_gup_mem_fixes);
		mmput(target_mm);
	}
	return ret;
}

static ssize_t shadow_proc_mem_write_locked(struct shadow_mm_ctx *ctx,
					    struct mm_struct *target_mm,
					    const char __user *buf,
					    size_t count, loff_t *ppos)
{
	unsigned long start = untagged_addr((unsigned long)*ppos);
	unsigned long end = start + count;
	unsigned long s_page = start & PAGE_MASK;
	unsigned long e_page, va, cur_va;
	struct vm_area_struct *vma;
	bool fully_in_target = false;
	u8 *kbuf;
	ssize_t written = 0;

	if (end < start)
		return -EACCES;
	e_page = PAGE_ALIGN(end);

	mmap_read_lock(target_mm);
	vma = vma_lookup(target_mm, s_page);
	if (vma && e_page <= vma->vm_end && is_target_vma(vma))
		fully_in_target = true;
	mmap_read_unlock(target_mm);

	if (!fully_in_target) {
		atomic64_inc(&stat_mem_write_denies);
		return -EACCES;
	}

	if (current->mm == target_mm) {
		for (va = s_page; va < e_page; va += PAGE_SIZE) {
			if (!has_entry(ctx, va)) {
				u8 dummy;
				if (copy_from_user(&dummy, (const void __user *)va, 1))
					return -EFAULT;
			}
		}
	}

	mmap_read_lock(target_mm);
	vma = vma_lookup(target_mm, s_page);
	if (!vma || e_page > vma->vm_end || !is_target_vma(vma)) {
		mmap_read_unlock(target_mm);
		return -EACCES;
	}
	for (va = s_page; va < e_page; va += PAGE_SIZE) {
		int rc = shadow_ensure_exec_entry(ctx, target_mm, vma, va);
		if (rc < 0 && rc != -EAGAIN) {
			mmap_read_unlock(target_mm);
			return rc;
		}
	}
	mmap_read_unlock(target_mm);

	kbuf = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	cur_va = start;
	while ((size_t)written < count) {
		unsigned long pva = cur_va & PAGE_MASK;
		unsigned long poff = cur_va & ~PAGE_MASK;
		size_t chunk = min_t(size_t, PAGE_SIZE - poff, count - (size_t)written);
		int rc;

		if (copy_from_user(kbuf, buf + written, chunk)) {
			if (written == 0)
				written = -EFAULT;
			break;
		}
		rc = shadow_write_single_page(ctx, pva, poff, kbuf, chunk, true);
		if (rc) {
			if (written == 0)
				written = rc;
			break;
		}
		cur_va += chunk;
		written += chunk;
	}
	kfree(kbuf);

	if (written > 0) {
		*ppos += written;
		if (atomic_read(&ctx->policy_mode) == 1)
			atomic64_inc(&stat_mem_write_dual);
	}
	return written;
}

static ssize_t shadow_proc_mem_write(struct file *file, const char __user *buf,
				     size_t count, loff_t *ppos)
{
	struct mm_struct *target_mm = file ? (struct mm_struct *)file->private_data : NULL;
	struct shadow_mm_ctx *ctx;

	if (count > 0 && ppos && target_mm && mmget_not_zero(target_mm)) {
		ctx = find_mm_ctx(target_mm);
		if (ctx && !atomic_read(&ctx->passthrough) && atomic_read(&ctx->locked)) {
			if (range_overlaps_target_vma(target_mm, (unsigned long)*ppos, count)) {
				ssize_t rc = shadow_proc_mem_write_locked(
					ctx, target_mm, buf, count, ppos);
				mmput(target_mm);
				return rc;
			}
		}
		mmput(target_mm);
	}
	return orig_proc_mem_write(file, buf, count, ppos);
}

static long shadow_sys_ptrace(const struct pt_regs *regs)
{
	long request = (long)regs->regs[0];
	pid_t pid = (pid_t)regs->regs[1];
	unsigned long addr = regs->regs[2];
	char __user *data = (char __user *)regs->regs[3];
	long ret;

	if (request == PTRACE_POKETEXT || request == PTRACE_POKEDATA) {
		struct mm_struct *target_mm = get_mm_by_vpid(pid);
		if (target_mm) {
			struct shadow_mm_ctx *ctx = find_mm_ctx(target_mm);
			if (ctx && !atomic_read(&ctx->passthrough) && atomic_read(&ctx->locked) &&
			    range_overlaps_target_vma(target_mm, addr, sizeof(unsigned long))) {
				atomic64_inc(&stat_mem_write_denies);
				mmput(target_mm);
				return -EACCES;
			}
			mmput(target_mm);
		}
	}

	ret = orig_sys_ptrace(regs);

	if (ret == 0 && (request == PTRACE_PEEKTEXT || request == PTRACE_PEEKDATA)) {
		struct mm_struct *target_mm = get_mm_by_vpid(pid);
		if (target_mm) {
			sanitize_user_read_buf(target_mm, addr, data, sizeof(unsigned long), NULL);
			mmput(target_mm);
		}
	}
	return ret;
}

/* ---------- 5. fork() Isolation Guard + Child Passthrough ---------- */

struct fork_snap {
	unsigned long page_va;
	pte_t target_pte;
};

static void toggle_mm_shadows_for_fork(struct shadow_mm_ctx *ctx, struct mm_struct *mm,
				       bool to_orig)
{
	struct fork_snap snaps[64];
	int count = 0, i;
	struct shadow_page_entry *e;
	unsigned long flags;
	spinlock_t *ptl;
	pte_t *ptep;

	spin_lock_irqsave(&ctx->lock, flags);
	if (!ctx->dead) {
		list_for_each_entry(e, &ctx->pages, node) {
			if (e->state != STATE_SHADOW_EXEC || count >= 64)
				continue;
			snaps[count].page_va = e->page_va;
			snaps[count].target_pte = to_orig ? e->orig_pte :
				((e->virt_prot & PROT_EXEC) ? e->exec_pte : e->noexec_pte);
			count++;
		}
	}
	spin_unlock_irqrestore(&ctx->lock, flags);

	if (count == 0)
		return;

	mmap_read_lock(mm);
	for (i = 0; i < count; i++) {
		ptep = walk_to_pte_lock(mm, snaps[i].page_va, &ptl);
		if (ptep) {
			shadow_write_pte_bbm(mm, snaps[i].page_va, ptep, snaps[i].target_pte);
			pte_unmap_unlock(ptep, ptl);
		}
	}
	mmap_read_unlock(mm);
}

static void handle_fork_post(struct shadow_mm_ctx *ctx, struct mm_struct *mm, long child_pid)
{
	if (child_pid > 0) {
		struct mm_struct *child_mm = get_mm_by_vpid((pid_t)child_pid);
		if (child_mm) {
			if (child_mm != mm)
				mark_mm_passthrough(child_mm);
			mmput(child_mm);
		}
	}
	toggle_mm_shadows_for_fork(ctx, mm, false);
}

static long shadow_sys_clone(const struct pt_regs *regs)
{
	unsigned long clone_flags = regs->regs[0];
	struct mm_struct *mm = current->mm;
	struct shadow_mm_ctx *ctx = NULL;
	long ret;

	if (!(clone_flags & CLONE_VM) && mm) {
		ctx = find_mm_ctx(mm);
		if (ctx && !atomic_read(&ctx->passthrough)) {
			atomic64_inc(&stat_fork_guards);
			toggle_mm_shadows_for_fork(ctx, mm, true);
		} else {
			ctx = NULL;
		}
	}
	ret = orig_sys_clone(regs);
	if (ctx)
		handle_fork_post(ctx, mm, ret);
	return ret;
}

static long shadow_sys_clone3(const struct pt_regs *regs)
{
	const void __user *uargs = (const void __user *)regs->regs[0];
	size_t size = (size_t)regs->regs[1];
	u64 clone_flags = 0;
	struct mm_struct *mm = current->mm;
	struct shadow_mm_ctx *ctx = NULL;
	long ret;

	if (mm && size >= sizeof(u64) && copy_from_user(&clone_flags, uargs, sizeof(u64)) == 0) {
		if (!(clone_flags & CLONE_VM)) {
			ctx = find_mm_ctx(mm);
			if (ctx && !atomic_read(&ctx->passthrough)) {
				atomic64_inc(&stat_fork_guards);
				toggle_mm_shadows_for_fork(ctx, mm, true);
			} else {
				ctx = NULL;
			}
		}
	}
	ret = orig_sys_clone3(regs);
	if (ctx)
		handle_fork_post(ctx, mm, ret);
	return ret;
}

/* ---------- 5b. Self-Process Write/Send Scrubbing + Tracepoint Dispatch ---------- */

static inline loff_t shadow_pos_from_hilo(unsigned long high, unsigned long low)
{
	return (((loff_t)high << (BITS_PER_LONG / 2)) << (BITS_PER_LONG / 2)) | low;
}

static int shadow_copy_from_user_clean(struct shadow_mm_ctx *ctx, void *dst,
				       unsigned long src_uaddr, size_t len)
{
	unsigned long cur_va = untagged_addr(src_uaddr);
	size_t off = 0;

	if (len == 0)
		return 0;
	if (cur_va + len < cur_va)
		return -EFAULT;

	while (off < len) {
		unsigned long pva = cur_va & PAGE_MASK;
		unsigned long poff = cur_va & ~PAGE_MASK;
		size_t chunk = min_t(size_t, PAGE_SIZE - poff, len - off);
		struct shadow_page_entry *e;
		struct page *view_page = NULL;
		bool prot_none = false;
		unsigned long flags;

		spin_lock_irqsave(&ctx->lock, flags);
		if (!ctx->dead) {
			e = find_entry_locked(ctx, pva);
			if (e && e->state == STATE_SHADOW_EXEC) {
				if (e->virt_prot == PROT_NONE) {
					prot_none = true;
				} else {
					view_page = entry_read_page_locked(e);
					get_page(view_page);
				}
			}
		}
		spin_unlock_irqrestore(&ctx->lock, flags);

		if (prot_none)
			return -EFAULT;

		if (view_page) {
			memcpy((u8 *)dst + off, (const u8 *)page_address(view_page) + poff, chunk);
			put_page(view_page);
		} else {
			if (copy_from_user((u8 *)dst + off, (const void __user *)cur_va, chunk) != 0)
				return -EFAULT;
		}
		cur_va += chunk;
		off += chunk;
	}
	return 0;
}

static long shadow_kernel_write_buf(unsigned int fd, unsigned long ubuf, size_t count,
				    bool use_pos, loff_t pos_val,
				    syscall_fn_t orig_fn, const struct pt_regs *regs)
{
	struct mm_struct *mm = current->mm;
	struct shadow_mm_ctx *ctx;
	struct file *file;
	void *kbuf;
	size_t kbuf_sz, done = 0;
	loff_t pos = pos_val, *ppos = NULL;
	bool need_pos_lock = false;
	ssize_t ret = 0;

	if (!mm || count == 0)
		return orig_fn(regs);
	if (use_pos && pos_val < 0)
		return -EINVAL;

	ctx = find_mm_ctx(mm);
	if (!ctx || atomic_read(&ctx->passthrough) ||
	    !shadow_range_has_exec_page(ctx, ubuf, count))
		return orig_fn(regs);

	file = fget(fd);
	if (!file)
		return -EBADF;
	if (!(file->f_mode & FMODE_WRITE)) {
		fput(file);
		return -EBADF;
	}
	if (!(file->f_mode & FMODE_CAN_WRITE)) {
		fput(file);
		return -EINVAL;
	}
	if (use_pos && !(file->f_mode & FMODE_PWRITE)) {
		fput(file);
		return -ESPIPE;
	}
	if (!file->f_op || !file->f_op->write_iter || file->f_op->write) {
		fput(file);
		return orig_fn(regs);
	}
	if (!access_ok((const void __user *)ubuf, count)) {
		fput(file);
		return -EFAULT;
	}
	if (count > MAX_RW_COUNT)
		count = MAX_RW_COUNT;

	kbuf_sz = min_t(size_t, count, 65536UL);
	kbuf = kvmalloc(kbuf_sz, GFP_KERNEL);
	if (!kbuf) {
		fput(file);
		return -ENOMEM;
	}

	if (use_pos) {
		ppos = &pos;
	} else {
		if (!(file->f_mode & FMODE_STREAM)) {
			need_pos_lock = !!(file->f_mode & FMODE_ATOMIC_POS);
			if (need_pos_lock)
				mutex_lock(&file->f_pos_lock);
			pos = file->f_pos;
			ppos = &pos;
		}
	}

	while (done < count) {
		size_t chunk = min_t(size_t, kbuf_sz, count - done);
		ssize_t w;

		if (shadow_copy_from_user_clean(ctx, kbuf, ubuf + done, chunk) != 0) {
			if (done == 0)
				ret = -EFAULT;
			break;
		}
		w = kernel_write(file, kbuf, chunk, ppos);
		if (w < 0) {
			if (done == 0)
				ret = w;
			break;
		}
		done += (size_t)w;
		if ((size_t)w < chunk)
			break;
	}

	if (!use_pos && done > 0 && ppos)
		file->f_pos = pos;
	if (need_pos_lock)
		mutex_unlock(&file->f_pos_lock);

	kvfree(kbuf);
	fput(file);
	atomic64_inc(&stat_el1_write_scrubs);
	return done > 0 ? (long)done : (long)ret;
}

static long shadow_sys_write(const struct pt_regs *regs)
{
	return shadow_kernel_write_buf((unsigned int)regs->regs[0],
				       regs->regs[1], (size_t)regs->regs[2],
				       false, 0, orig_sys_write, regs);
}

static long shadow_sys_pwrite64(const struct pt_regs *regs)
{
	return shadow_kernel_write_buf((unsigned int)regs->regs[0],
				       regs->regs[1], (size_t)regs->regs[2],
				       true, (loff_t)regs->regs[3],
				       orig_sys_pwrite64, regs);
}

static long shadow_kernel_writev_common(unsigned int fd,
					const struct iovec __user *uvec,
					unsigned long vlen,
					bool use_pos, loff_t pos_val,
					unsigned int rwf_flags,
					syscall_fn_t orig_fn,
					const struct pt_regs *regs)
{
	struct mm_struct *mm = current->mm;
	struct shadow_mm_ctx *ctx;
	struct iovec stack_iov[8];
	struct iovec *iovs = stack_iov;
	struct file *file;
	bool any_exec = false, need_pos_lock = false;
	size_t total = 0, done = 0;
	unsigned long i;
	loff_t pos = pos_val, *ppos = NULL;
	ssize_t ret = 0;

	if (!mm || vlen == 0 || vlen > UIO_MAXIOV || rwf_flags != 0)
		return orig_fn(regs);
	if (use_pos && pos_val < 0)
		return -EINVAL;

	ctx = find_mm_ctx(mm);
	if (!ctx || atomic_read(&ctx->passthrough))
		return orig_fn(regs);

	if (vlen > ARRAY_SIZE(stack_iov)) {
		iovs = kmalloc_array(vlen, sizeof(*iovs), GFP_KERNEL);
		if (!iovs)
			return -ENOMEM;
	}
	if (shadow_copy_from_user_clean(ctx, iovs, (unsigned long)uvec,
					vlen * sizeof(*iovs)) != 0) {
		if (iovs != stack_iov)
			kfree(iovs);
		return -EFAULT;
	}

	for (i = 0; i < vlen; i++) {
		size_t ilen = iovs[i].iov_len;
		if (ilen == 0)
			continue;
		if (!access_ok(iovs[i].iov_base, ilen)) {
			if (iovs != stack_iov)
				kfree(iovs);
			return -EFAULT;
		}
		if (ilen > MAX_RW_COUNT - total) {
			ilen = MAX_RW_COUNT - total;
			iovs[i].iov_len = ilen;
		}
		total += ilen;
		if (!any_exec &&
		    shadow_range_has_exec_page(ctx, (unsigned long)iovs[i].iov_base, ilen))
			any_exec = true;
	}

	if (!any_exec || total == 0) {
		if (iovs != stack_iov)
			kfree(iovs);
		return orig_fn(regs);
	}

	file = fget(fd);
	if (!file) {
		if (iovs != stack_iov)
			kfree(iovs);
		return -EBADF;
	}
	if (!(file->f_mode & FMODE_WRITE)) {
		fput(file);
		if (iovs != stack_iov)
			kfree(iovs);
		return -EBADF;
	}
	if (!(file->f_mode & FMODE_CAN_WRITE)) {
		fput(file);
		if (iovs != stack_iov)
			kfree(iovs);
		return -EINVAL;
	}
	if (use_pos && !(file->f_mode & FMODE_PWRITE)) {
		fput(file);
		if (iovs != stack_iov)
			kfree(iovs);
		return -ESPIPE;
	}
	if (!file->f_op || !file->f_op->write_iter || file->f_op->write) {
		fput(file);
		if (iovs != stack_iov)
			kfree(iovs);
		return orig_fn(regs);
	}

	if (use_pos) {
		ppos = &pos;
	} else if (!(file->f_mode & FMODE_STREAM)) {
		need_pos_lock = !!(file->f_mode & FMODE_ATOMIC_POS);
		if (need_pos_lock)
			mutex_lock(&file->f_pos_lock);
		pos = file->f_pos;
		ppos = &pos;
	}

	if (total <= 65536UL) {
		u8 *kbuf = kvmalloc(total, GFP_KERNEL);
		size_t off = 0;

		if (!kbuf) {
			ret = -ENOMEM;
			goto out_unlock;
		}
		for (i = 0; i < vlen && off < total; i++) {
			size_t ilen = min_t(size_t, iovs[i].iov_len, total - off);
			if (ilen == 0)
				continue;
			if (shadow_copy_from_user_clean(ctx, kbuf + off,
							(unsigned long)iovs[i].iov_base,
							ilen) != 0) {
				kvfree(kbuf);
				ret = -EFAULT;
				goto out_unlock;
			}
			off += ilen;
		}
		ret = kernel_write(file, kbuf, total, ppos);
		if (ret > 0)
			done = (size_t)ret;
		kvfree(kbuf);
	} else {
		u8 *kbuf = kvmalloc(65536UL, GFP_KERNEL);
		if (!kbuf) {
			ret = -ENOMEM;
			goto out_unlock;
		}
		for (i = 0; i < vlen; i++) {
			size_t ilen = iovs[i].iov_len, ioff = 0;
			bool stop = false;
			while (ioff < ilen) {
				size_t chunk = min_t(size_t, 65536UL, ilen - ioff);
				ssize_t w;
				if (shadow_copy_from_user_clean(ctx, kbuf,
								(unsigned long)iovs[i].iov_base + ioff,
								chunk) != 0) {
					if (done == 0)
						ret = -EFAULT;
					stop = true;
					break;
				}
				w = kernel_write(file, kbuf, chunk, ppos);
				if (w < 0) {
					if (done == 0)
						ret = w;
					stop = true;
					break;
				}
				done += (size_t)w;
				ioff += (size_t)w;
				if ((size_t)w < chunk) {
					stop = true;
					break;
				}
			}
			if (stop)
				break;
		}
		kvfree(kbuf);
	}

out_unlock:
	if (!use_pos && done > 0 && ppos)
		file->f_pos = pos;
	if (need_pos_lock)
		mutex_unlock(&file->f_pos_lock);
	fput(file);
	if (iovs != stack_iov)
		kfree(iovs);
	atomic64_inc(&stat_el1_write_scrubs);
	return done > 0 ? (long)done : (long)ret;
}

static long shadow_sys_writev(const struct pt_regs *regs)
{
	return shadow_kernel_writev_common((unsigned int)regs->regs[0],
					   (const struct iovec __user *)regs->regs[1],
					   regs->regs[2], false, 0, 0,
					   orig_sys_writev, regs);
}

static long shadow_sys_pwritev(const struct pt_regs *regs)
{
	loff_t pos = shadow_pos_from_hilo(regs->regs[4], regs->regs[3]);
	return shadow_kernel_writev_common((unsigned int)regs->regs[0],
					   (const struct iovec __user *)regs->regs[1],
					   regs->regs[2], true, pos, 0,
					   orig_sys_pwritev, regs);
}

static long shadow_sys_pwritev2(const struct pt_regs *regs)
{
	loff_t pos = shadow_pos_from_hilo(regs->regs[4], regs->regs[3]);
	unsigned int rwf_flags = (unsigned int)regs->regs[5];
	bool use_pos = (pos != -1);

	return shadow_kernel_writev_common((unsigned int)regs->regs[0],
					   (const struct iovec __user *)regs->regs[1],
					   regs->regs[2], use_pos, pos, rwf_flags,
					   orig_sys_pwritev2, regs);
}

static long shadow_sys_sendto(const struct pt_regs *regs)
{
	unsigned int fd = (unsigned int)regs->regs[0];
	unsigned long ubuf = regs->regs[1];
	size_t len = (size_t)regs->regs[2];
#ifdef MSG_CMSG_COMPAT
	unsigned int sflags = (unsigned int)regs->regs[3] & ~MSG_CMSG_COMPAT;
#else
	unsigned int sflags = (unsigned int)regs->regs[3];
#endif
	unsigned long uaddr = regs->regs[4];
	int addr_len = (int)regs->regs[5];
	struct mm_struct *mm = current->mm;
	struct shadow_mm_ctx *ctx;
	struct file *file;
	struct socket *sock;
	struct sockaddr_storage address;
	struct msghdr msg = {};
	struct kvec kvec;
	void *kbuf;
	long ret;

	if (!mm || len == 0 || len > (4UL << 20))
		return orig_sys_sendto(regs);
	ctx = find_mm_ctx(mm);
	if (!ctx || atomic_read(&ctx->passthrough) ||
	    !shadow_range_has_exec_page(ctx, ubuf, len))
		return orig_sys_sendto(regs);

	file = fget(fd);
	if (!file)
		return -EBADF;
	sock = sock_from_file(file);
	if (!sock) {
		fput(file);
		return -ENOTSOCK;
	}

	if (uaddr && addr_len != 0) {
		if (addr_len < 0 || addr_len > (int)sizeof(address)) {
			fput(file);
			return -EINVAL;
		}
		if (shadow_copy_from_user_clean(ctx, &address, uaddr, (size_t)addr_len) != 0) {
			fput(file);
			return -EFAULT;
		}
		msg.msg_name = &address;
		msg.msg_namelen = addr_len;
	}

	kbuf = kvmalloc(len, GFP_KERNEL);
	if (!kbuf) {
		fput(file);
		return -ENOMEM;
	}
	if (shadow_copy_from_user_clean(ctx, kbuf, ubuf, len) != 0) {
		kvfree(kbuf);
		fput(file);
		return -EFAULT;
	}

	if (file->f_flags & O_NONBLOCK)
		sflags |= MSG_DONTWAIT;
	msg.msg_flags = sflags;
	kvec.iov_base = kbuf;
	kvec.iov_len = len;
	ret = kernel_sendmsg(sock, &msg, &kvec, 1, len);

	kvfree(kbuf);
	fput(file);
	atomic64_inc(&stat_el1_write_scrubs);
	return ret;
}

static long shadow_sys_sendmsg(const struct pt_regs *regs)
{
	unsigned int fd = (unsigned int)regs->regs[0];
	unsigned long umsg_ptr = regs->regs[1];
#ifdef MSG_CMSG_COMPAT
	unsigned int sflags = (unsigned int)regs->regs[2] & ~MSG_CMSG_COMPAT;
#else
	unsigned int sflags = (unsigned int)regs->regs[2];
#endif
	struct mm_struct *mm = current->mm;
	struct shadow_mm_ctx *ctx;
	struct user_msghdr umsg;
	struct iovec stack_iov[8];
	struct iovec *iovs = stack_iov;
	struct file *file;
	struct socket *sock;
	struct sockaddr_storage address;
	struct msghdr msg = {};
	struct kvec kvec;
	u8 *kbuf;
	size_t total = 0, off = 0;
	unsigned long i;
	bool any_exec = false;
	long ret;

	if (!mm || !umsg_ptr)
		return orig_sys_sendmsg(regs);
	ctx = find_mm_ctx(mm);
	if (!ctx || atomic_read(&ctx->passthrough))
		return orig_sys_sendmsg(regs);

	if (shadow_copy_from_user_clean(ctx, &umsg, umsg_ptr, sizeof(umsg)) != 0)
		return -EFAULT;
	if (umsg.msg_controllen != 0 || umsg.msg_iovlen == 0 || umsg.msg_iovlen > UIO_MAXIOV)
		return orig_sys_sendmsg(regs);

	if (umsg.msg_iovlen > ARRAY_SIZE(stack_iov)) {
		iovs = kmalloc_array(umsg.msg_iovlen, sizeof(*iovs), GFP_KERNEL);
		if (!iovs)
			return -ENOMEM;
	}
	if (shadow_copy_from_user_clean(ctx, iovs, (unsigned long)umsg.msg_iov,
					umsg.msg_iovlen * sizeof(*iovs)) != 0) {
		if (iovs != stack_iov)
			kfree(iovs);
		return -EFAULT;
	}

	for (i = 0; i < umsg.msg_iovlen; i++) {
		size_t ilen = iovs[i].iov_len;
		if (ilen == 0)
			continue;
		if (ilen > (4UL << 20) - total) {
			if (iovs != stack_iov)
				kfree(iovs);
			return orig_sys_sendmsg(regs);
		}
		total += ilen;
		if (!any_exec &&
		    shadow_range_has_exec_page(ctx, (unsigned long)iovs[i].iov_base, ilen))
			any_exec = true;
	}
	if (!any_exec || total == 0) {
		if (iovs != stack_iov)
			kfree(iovs);
		return orig_sys_sendmsg(regs);
	}

	file = fget(fd);
	if (!file) {
		if (iovs != stack_iov)
			kfree(iovs);
		return -EBADF;
	}
	sock = sock_from_file(file);
	if (!sock) {
		fput(file);
		if (iovs != stack_iov)
			kfree(iovs);
		return -ENOTSOCK;
	}

	if (umsg.msg_name && umsg.msg_namelen > 0) {
		if (umsg.msg_namelen > sizeof(address)) {
			fput(file);
			if (iovs != stack_iov)
				kfree(iovs);
			return -EINVAL;
		}
		if (shadow_copy_from_user_clean(ctx, &address,
						(unsigned long)umsg.msg_name,
						umsg.msg_namelen) != 0) {
			fput(file);
			if (iovs != stack_iov)
				kfree(iovs);
			return -EFAULT;
		}
		msg.msg_name = &address;
		msg.msg_namelen = umsg.msg_namelen;
	}

	kbuf = kvmalloc(total, GFP_KERNEL);
	if (!kbuf) {
		fput(file);
		if (iovs != stack_iov)
			kfree(iovs);
		return -ENOMEM;
	}
	for (i = 0; i < umsg.msg_iovlen; i++) {
		size_t ilen = iovs[i].iov_len;
		if (ilen == 0)
			continue;
		if (shadow_copy_from_user_clean(ctx, kbuf + off,
						(unsigned long)iovs[i].iov_base,
						ilen) != 0) {
			kvfree(kbuf);
			fput(file);
			if (iovs != stack_iov)
				kfree(iovs);
			return -EFAULT;
		}
		off += ilen;
	}

	if (file->f_flags & O_NONBLOCK)
		sflags |= MSG_DONTWAIT;
	msg.msg_flags = sflags;
	kvec.iov_base = kbuf;
	kvec.iov_len = total;
	ret = kernel_sendmsg(sock, &msg, &kvec, 1, total);

	kvfree(kbuf);
	fput(file);
	if (iovs != stack_iov)
		kfree(iovs);
	atomic64_inc(&stat_el1_write_scrubs);
	return ret;
}

static bool shadow_iovecs_may_overlap(struct shadow_mm_ctx *ctx,
				      const struct iovec __user *uvec,
				      unsigned long vlen)
{
	struct iovec iovs[8];
	unsigned long i;

	if (!uvec || vlen == 0)
		return false;
	if (atomic64_read(&ctx->exec_max_va) == 0)
		return false;
	if (vlen > ARRAY_SIZE(iovs))
		return true;
	if (shadow_range_may_overlap(ctx, (unsigned long)uvec, vlen * sizeof(*iovs)))
		return true;
	if (copy_from_user_nofault(iovs, uvec, vlen * sizeof(*iovs)) != 0)
		return true;
	for (i = 0; i < vlen; i++) {
		if (shadow_range_may_overlap(ctx, (unsigned long)iovs[i].iov_base,
					     iovs[i].iov_len))
			return true;
	}
	return false;
}

static bool shadow_msghdr_may_overlap(struct shadow_mm_ctx *ctx,
				      const struct user_msghdr __user *umsg_ptr)
{
	struct user_msghdr umsg;

	if (!umsg_ptr)
		return false;
	if (atomic64_read(&ctx->exec_max_va) == 0)
		return false;
	if (shadow_range_may_overlap(ctx, (unsigned long)umsg_ptr, sizeof(umsg)))
		return true;
	if (copy_from_user_nofault(&umsg, umsg_ptr, sizeof(umsg)) != 0)
		return true;
	if (umsg.msg_name && umsg.msg_namelen > 0 &&
	    shadow_range_may_overlap(ctx, (unsigned long)umsg.msg_name, umsg.msg_namelen))
		return true;
	return shadow_iovecs_may_overlap(ctx, umsg.msg_iov, umsg.msg_iovlen);
}

static int shadow_proc_mem_release(struct inode *inode, struct file *file)
{
	int ret = orig_proc_mem_release ? orig_proc_mem_release(inode, file) : 0;

	module_put(THIS_MODULE);
	return ret;
}

struct shadow_sc_work {
	struct callback_head tw;
	long orig_scno;
	u64 orig_x0;
	int mmap_fd;
};

static void shadow_syscall_task_work(struct callback_head *tw)
{
	struct shadow_sc_work *w = container_of(tw, struct shadow_sc_work, tw);
	struct pt_regs *regs = task_pt_regs(current);
	long ret = -ENOSYS;

	if ((current->flags & PF_EXITING) || !regs || !user_mode(regs))
		goto out_free;

	if (w->orig_scno == __NR_mmap) {
		shadow_mmap_lockdown_fd(w->mmap_fd);
		goto out_free;
	}

	/* Restore original arg0 & syscallno before executing sleepable handler */
	regs->regs[0] = w->orig_x0;
	regs->orig_x0 = w->orig_x0;
	regs->syscallno = (int)w->orig_scno;

	switch (w->orig_scno) {
	case __NR_mprotect:
		ret = shadow_sys_mprotect(regs);
		break;
	case __NR_clone:
		ret = shadow_sys_clone(regs);
		break;
	case __NR_clone3:
		ret = shadow_sys_clone3(regs);
		break;
	case __NR_process_vm_readv:
		ret = shadow_sys_process_vm_readv(regs);
		break;
	case __NR_ptrace:
		ret = shadow_sys_ptrace(regs);
		break;
	case __NR_write:
		ret = shadow_sys_write(regs);
		break;
	case __NR_pwrite64:
		ret = shadow_sys_pwrite64(regs);
		break;
	case __NR_writev:
		ret = shadow_sys_writev(regs);
		break;
	case __NR_pwritev:
		ret = shadow_sys_pwritev(regs);
		break;
	case __NR_pwritev2:
		ret = shadow_sys_pwritev2(regs);
		break;
	case __NR_sendto:
		ret = shadow_sys_sendto(regs);
		break;
	case __NR_sendmsg:
		ret = shadow_sys_sendmsg(regs);
		break;
	default:
		break;
	}

	regs->regs[0] = (u64)ret;

out_free:
	kfree(w);
	atomic_dec(&g_inflight_works);
}

static bool shadow_defer_syscall(struct pt_regs *regs, long id)
{
	struct shadow_sc_work *w = kmalloc(sizeof(*w), GFP_ATOMIC);

	if (!w)
		return false;
	w->orig_scno = id;
	w->orig_x0 = regs->orig_x0;
	w->mmap_fd = -1;
	init_task_work(&w->tw, shadow_syscall_task_work);

	atomic_inc(&g_inflight_works);
	if (shadow_call_task_work_add(current, &w->tw, TWA_SIGNAL) != 0) {
		atomic_dec(&g_inflight_works);
		kfree(w);
		return false;
	}
	/* Standard ARM64 el0_svc_common protocol: NO_SYSCALL (-1) skips invoke_syscall */
	regs->syscallno = -1;
	return true;
}

static void shadow_tp_sys_enter(void *data, struct pt_regs *regs, long id)
{
	struct mm_struct *mm;
	struct shadow_mm_ctx *ctx;

	if (!regs || !user_mode(regs) || is_compat_task())
		return;
	mm = current->mm;
	if (!mm)
		return;

	switch (id) {
	case __NR_mprotect:
		ctx = find_mm_ctx(mm);
		if (ctx) {
			if (atomic_read(&ctx->passthrough))
				return;
		} else {
			if (resolve_uid_action(from_kuid(&init_user_ns, current_uid())) == UID_ACT_OFF)
				return;
		}
		shadow_defer_syscall(regs, id);
		break;

	case __NR_clone:
		if (regs->orig_x0 & CLONE_VM)
			return;
		if (atomic_read(&g_active_mm_cnt) == 0)
			return;
		ctx = find_mm_ctx(mm);
		if (!ctx || atomic_read(&ctx->passthrough))
			return;
		shadow_defer_syscall(regs, id);
		break;

	case __NR_clone3:
		if (atomic_read(&g_active_mm_cnt) == 0)
			return;
		ctx = find_mm_ctx(mm);
		if (!ctx || atomic_read(&ctx->passthrough))
			return;
		shadow_defer_syscall(regs, id);
		break;

	case __NR_process_vm_readv:
	case __NR_ptrace:
		if (atomic_read(&g_active_mm_cnt) == 0)
			return;
		shadow_defer_syscall(regs, id);
		break;

	case __NR_write:
	case __NR_pwrite64:
	case __NR_sendto:
		if (atomic_read(&g_active_mm_cnt) == 0)
			return;
		ctx = find_mm_ctx(mm);
		if (!ctx || atomic_read(&ctx->passthrough))
			return;
		if (!shadow_range_may_overlap(ctx, regs->regs[1], (size_t)regs->regs[2]))
			return;
		shadow_defer_syscall(regs, id);
		break;

	case __NR_writev:
	case __NR_pwritev:
	case __NR_pwritev2:
		if (atomic_read(&g_active_mm_cnt) == 0)
			return;
		ctx = find_mm_ctx(mm);
		if (!ctx || atomic_read(&ctx->passthrough))
			return;
		if (!shadow_iovecs_may_overlap(ctx, (const struct iovec __user *)regs->regs[1],
					       regs->regs[2]))
			return;
		shadow_defer_syscall(regs, id);
		break;

	case __NR_sendmsg:
		if (atomic_read(&g_active_mm_cnt) == 0)
			return;
		ctx = find_mm_ctx(mm);
		if (!ctx || atomic_read(&ctx->passthrough))
			return;
		if (!shadow_msghdr_may_overlap(ctx, (const struct user_msghdr __user *)regs->regs[1]))
			return;
		shadow_defer_syscall(regs, id);
		break;

	default:
		break;
	}
}

static void shadow_tp_sys_exit(void *data, struct pt_regs *regs, long ret)
{
	long id;

	if (!regs || !user_mode(regs) || is_compat_task())
		return;
	id = (long)regs->syscallno;
	if (id < 0)
		return;

	if ((id == __NR_openat
#ifdef __NR_openat2
	     || id == __NR_openat2
#endif
	    ) && ret >= 0 && ret <= INT_MAX) {
		if (atomic_read(&g_active_mm_cnt) > 0) {
			struct file *f = fget((unsigned int)ret);
			if (f) {
				if (READ_ONCE(f->f_op) == k_proc_mem_fops &&
				    try_module_get(THIS_MODULE)) {
					WRITE_ONCE(*(const struct file_operations **)&f->f_op,
						   &shadow_proc_mem_fops);
				}
				fput(f);
			}
		}
		return;
	}

	if (id == __NR_mmap && !IS_ERR_VALUE(ret) && atomic_read(&g_active_mm_cnt) > 0) {
		unsigned long flags = regs->regs[3];
		int fd = (int)(long)regs->regs[4];
		struct mm_struct *mm = current->mm;
		struct shadow_mm_ctx *ctx;

		if (!mm || (flags & MAP_ANONYMOUS) || fd < 0)
			return;
		if (!lockdown_prefix || !lockdown_prefix[0])
			return;
		ctx = find_mm_ctx(mm);
		if (!ctx || atomic_read(&ctx->locked) || atomic_read(&ctx->passthrough))
			return;

		{
			struct shadow_sc_work *w = kmalloc(sizeof(*w), GFP_ATOMIC);
			if (!w)
				return;
			w->orig_scno = __NR_mmap;
			w->orig_x0 = 0;
			w->mmap_fd = fd;
			init_task_work(&w->tw, shadow_syscall_task_work);
			atomic_inc(&g_inflight_works);
			if (shadow_call_task_work_add(current, &w->tw, TWA_SIGNAL) != 0) {
				atomic_dec(&g_inflight_works);
				kfree(w);
			}
		}
	}
}

/* ---------- 6. Root-only Control Parameter (lock_pid) ---------- */

/* Write "<pid>" to lock (STAGE_LOCKED), "-<pid>" to unlock (STAGE_INIT) */
static int lock_pid_set(const char *val, const struct kernel_param *kp)
{
	long pid_val = 0;
	bool do_lock = true;
	struct mm_struct *mm;
	struct shadow_mm_ctx *ctx;
	int rc;

	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID))
		return -EPERM;

	rc = kstrtol(val, 10, &pid_val);
	if (rc || pid_val == 0)
		return -EINVAL;
	if (pid_val < 0) {
		do_lock = false;
		pid_val = -pid_val;
	}

	mm = get_mm_by_vpid((pid_t)pid_val);
	if (!mm)
		return -ESRCH;

	ctx = get_or_create_mm_ctx(mm);
	if (IS_ERR(ctx)) {
		mmput(mm);
		return PTR_ERR(ctx);
	}
	atomic_set(&ctx->locked, do_lock ? 1 : 0);
	if (do_lock)
		atomic64_inc(&stat_manual_lockdowns);
	pr_info("shadowart: MANUAL_%s pid=%ld\n", do_lock ? "LOCKDOWN" : "UNLOCK", pid_val);
	mmput(mm);
	return 0;
}

static const struct kernel_param_ops lock_pid_ops = {
	.set = lock_pid_set,
};
module_param_cb(lock_pid, &lock_pid_ops, NULL, 0200);
MODULE_PARM_DESC(lock_pid, "Root-only: write <pid> to lock or -<pid> to unlock STAGE_LOCKED");

/*
 * Per-UID policy control:
 *   Write "<uid>:<0|1|2>" -> 0=OFF, 1=Policy A, 2=Policy B
 *   Write "<uid>:-"       -> remove rule (falls back to default_enabled/policy_mode)
 *   Write "clear"         -> clear all UID rules
 *   Read                  -> list all active "<uid>:<action>" rules
 */
static int uid_rules_set(const char *val, const struct kernel_param *kp)
{
	char buf[64];
	char *p, *colon;
	unsigned long uid_ul = 0;
	struct shadow_uid_table *old_tbl, *new_tbl = NULL;
	int i, old_cnt, new_cnt, idx = -1, rc = 0;
	u8 new_act = 0;
	bool is_clear = false, is_del = false;

	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID))
		return -EPERM;

	strscpy(buf, val, sizeof(buf));
	p = strim(buf);
	if (!p[0])
		return -EINVAL;

	if (strcmp(p, "clear") == 0) {
		is_clear = true;
	} else {
		colon = strchr(p, ':');
		if (!colon || colon == p || !colon[1])
			return -EINVAL;
		*colon = '\0';
		rc = kstrtoul(p, 10, &uid_ul);
		if (rc || uid_ul > U32_MAX)
			return -EINVAL;

		if (colon[1] == '-' && colon[2] == '\0') {
			is_del = true;
		} else if (colon[2] == '\0' && colon[1] >= '0' && colon[1] <= '2') {
			new_act = (u8)(colon[1] - '0');
		} else {
			return -EINVAL;
		}
	}

	mutex_lock(&g_uid_write_mutex);
	old_tbl = rcu_dereference_protected(g_uid_tbl, lockdep_is_held(&g_uid_write_mutex));
	old_cnt = old_tbl ? old_tbl->count : 0;

	if (is_clear) {
		rcu_assign_pointer(g_uid_tbl, NULL);
		if (old_tbl)
			kfree_rcu(old_tbl, rcu);
		mutex_unlock(&g_uid_write_mutex);
		pr_info("shadowart: UID_RULES_CLEAR\n");
		return 0;
	}

	for (i = 0; i < old_cnt; i++) {
		if (old_tbl->rules[i].uid == (u32)uid_ul) {
			idx = i;
			break;
		}
	}

	if (is_del) {
		if (idx < 0) {
			mutex_unlock(&g_uid_write_mutex);
			return 0;
		}
		new_cnt = old_cnt - 1;
	} else {
		if (idx >= 0) {
			new_cnt = old_cnt;
		} else {
			if (old_cnt >= MAX_UID_RULES) {
				mutex_unlock(&g_uid_write_mutex);
				return -ENOSPC;
			}
			new_cnt = old_cnt + 1;
		}
	}

	if (new_cnt > 0) {
		new_tbl = kmalloc(struct_size(new_tbl, rules, new_cnt), GFP_KERNEL);
		if (!new_tbl) {
			mutex_unlock(&g_uid_write_mutex);
			return -ENOMEM;
		}
		new_tbl->count = new_cnt;
		if (is_del) {
			int out = 0;
			for (i = 0; i < old_cnt; i++) {
				if (i != idx)
					new_tbl->rules[out++] = old_tbl->rules[i];
			}
		} else {
			if (old_cnt > 0)
				memcpy(new_tbl->rules, old_tbl->rules,
				       (size_t)old_cnt * sizeof(struct shadow_uid_rule));
			if (idx >= 0) {
				new_tbl->rules[idx].action = new_act;
			} else {
				new_tbl->rules[old_cnt].uid = (u32)uid_ul;
				new_tbl->rules[old_cnt].action = new_act;
			}
		}
	}

	rcu_assign_pointer(g_uid_tbl, new_tbl);
	if (old_tbl)
		kfree_rcu(old_tbl, rcu);
	mutex_unlock(&g_uid_write_mutex);
	return 0;
}

static int uid_rules_get(char *buffer, const struct kernel_param *kp)
{
	struct shadow_uid_table *tbl;
	int i, len = 0;

	rcu_read_lock();
	tbl = rcu_dereference(g_uid_tbl);
	if (tbl) {
		for (i = 0; i < tbl->count; i++) {
			len += scnprintf(buffer + len, PAGE_SIZE - len, "%u:%u\n",
					 tbl->rules[i].uid, tbl->rules[i].action);
			if (len >= PAGE_SIZE - 24)
				break;
		}
	}
	rcu_read_unlock();
	return len;
}

static const struct kernel_param_ops uid_rules_ops = {
	.set = uid_rules_set,
	.get = uid_rules_get,
};
module_param_cb(uid_rules, &uid_rules_ops, NULL, 0644);
MODULE_PARM_DESC(uid_rules, "Per-UID rules: write '<uid>:<0|1|2>', '<uid>:-', or 'clear'; read lists active rules");

static int target_so_set(const char *val, const struct kernel_param *kp)
{
	char tmp[sizeof(target_so_buf)];
	unsigned long flags;
	char *trimmed;

	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID))
		return -EPERM;
	strscpy(tmp, val, sizeof(tmp));
	trimmed = strim(tmp);
	spin_lock_irqsave(&g_cfg_lock, flags);
	strscpy(target_so_buf, trimmed, sizeof(target_so_buf));
	spin_unlock_irqrestore(&g_cfg_lock, flags);
	return 0;
}

static int target_so_get(char *buffer, const struct kernel_param *kp)
{
	unsigned long flags;
	int len;

	spin_lock_irqsave(&g_cfg_lock, flags);
	len = scnprintf(buffer, PAGE_SIZE, "%s\n", target_so_buf);
	spin_unlock_irqrestore(&g_cfg_lock, flags);
	return len;
}

static const struct kernel_param_ops target_so_ops = {
	.set = target_so_set,
	.get = target_so_get,
};
module_param_cb(target_so, &target_so_ops, NULL, 0644);
MODULE_PARM_DESC(target_so, "Comma-separated target shared library basenames to protect (e.g. libart.so)");

static int status_get(char *buffer, const struct kernel_param *kp)
{
	char so_copy[sizeof(target_so_buf)];
	unsigned long flags;
	struct shadow_mm_ctx *ctx;
	struct shadow_uid_table *tbl;
	int bkt, active_mms = 0, rule_cnt = 0;

	rcu_read_lock();
	hash_for_each_rcu(g_mm_htable, bkt, ctx, hash_node) {
		if (!READ_ONCE(ctx->dead) && !atomic_read(&ctx->passthrough))
			active_mms++;
	}
	tbl = rcu_dereference(g_uid_tbl);
	if (tbl)
		rule_cnt = tbl->count;
	rcu_read_unlock();

	spin_lock_irqsave(&g_cfg_lock, flags);
	strscpy(so_copy, target_so_buf, sizeof(so_copy));
	spin_unlock_irqrestore(&g_cfg_lock, flags);

	return scnprintf(buffer, PAGE_SIZE,
			 "enabled=%d\ndefault_enabled=%d\npolicy_mode=%d\ntarget_so=%s\n"
			 "cfi=%d\npage_size=%lu\nrule_count=%d\nactive_mms=%d\n"
			 "mprotect=%lld\next_reads=%lld\nneon_reads=%lld\nstore_emul=%lld\n"
			 "cow_pg=%lld\nlock_denies=%lld\nmem_w_denies=%lld\nmem_w_dual=%lld\n"
			 "silent_discards=%lld\nexecmod_denies=%lld\ncont_unfolds=%lld\n"
			 "el1_writes=%lld\nel1_ldtr=%lld\nel1_fixups=%lld\nunhandled=%lld\n",
			 READ_ONCE(enabled) ? 1 : 0,
			 READ_ONCE(default_enabled) ? 1 : 0,
			 READ_ONCE(policy_mode),
			 so_copy,
			 IS_ENABLED(CONFIG_CFI_CLANG) ? 1 : 0,
			 PAGE_SIZE,
			 rule_cnt,
			 active_mms,
			 atomic64_read(&stat_mprotect_intercepts),
			 atomic64_read(&stat_ext_read_faults),
			 atomic64_read(&stat_neon_read_faults),
			 atomic64_read(&stat_store_emul),
			 atomic64_read(&stat_cow_pages_alloc),
			 atomic64_read(&stat_locked_write_denies),
			 atomic64_read(&stat_mem_write_denies),
			 atomic64_read(&stat_mem_write_dual),
			 atomic64_read(&stat_silent_discards),
			 atomic64_read(&stat_execmod_denies),
			 atomic64_read(&stat_cont_unfolds),
			 atomic64_read(&stat_el1_write_scrubs),
			 atomic64_read(&stat_el1_ldtr_emul),
			 atomic64_read(&stat_el1_fixups),
			 atomic64_read(&stat_unhandled_faults));
}

static const struct kernel_param_ops status_ops = {
	.get = status_get,
};
module_param_cb(status, &status_ops, NULL, 0444);
MODULE_PARM_DESC(status, "Read-only live kernel module status and counters");

/* ---------- Module Init / Exit ---------- */

static int __init shadowart_init(void)
{
	int ret;

	shadow_wq = alloc_workqueue("shadowart_wq", WQ_UNBOUND, 0);
	if (!shadow_wq)
		return -ENOMEM;

	ret = resolve_kallsyms();
	if (ret) {
		destroy_workqueue(shadow_wq);
		pr_err("shadowart: resolve_kallsyms failed: %d\n", ret);
		return ret;
	}

	k_sys_call_table = (const syscall_fn_t *)shadow_kallsyms_lookup("sys_call_table");
	k_proc_mem_fops  = (const struct file_operations *)shadow_kallsyms_lookup("proc_mem_operations");
	tp_sys_enter     = (struct tracepoint *)shadow_kallsyms_lookup("__tracepoint_sys_enter");
	tp_sys_exit      = (struct tracepoint *)shadow_kallsyms_lookup("__tracepoint_sys_exit");
	sym_security_file_mprotect = (security_file_mprotect_fn_t)shadow_kallsyms_lookup("security_file_mprotect");
	sym_force_sig_fault        = (force_sig_fault_fn_t)shadow_kallsyms_lookup("force_sig_fault");
	sym_task_work_add          = (task_work_add_fn_t)shadow_kallsyms_lookup("task_work_add");
	sym_dequeue_signal         = (dequeue_signal_fn_t)shadow_kallsyms_lookup("dequeue_signal");
	sym_fixup_exception        = (fixup_exception_fn_t)shadow_kallsyms_lookup("fixup_exception");

	if (!k_sys_call_table || !k_proc_mem_fops || !tp_sys_enter || !tp_sys_exit ||
	    !sym_task_work_add || !sym_dequeue_signal) {
		destroy_workqueue(shadow_wq);
		pr_err("shadowart: missing symbols sct=%px proc_mem=%px tp_en=%px tp_ex=%px tw=%px dq=%px\n",
		       k_sys_call_table, k_proc_mem_fops, tp_sys_enter, tp_sys_exit,
		       sym_task_work_add, sym_dequeue_signal);
		return -ENOENT;
	}

	/* Read-only lookup of stock syscall & proc_mem handlers (ZERO .rodata writes!) */
	orig_sys_mprotect         = k_sys_call_table[__NR_mprotect];
	orig_sys_clone            = k_sys_call_table[__NR_clone];
	orig_sys_clone3           = k_sys_call_table[__NR_clone3];
	orig_sys_process_vm_readv = k_sys_call_table[__NR_process_vm_readv];
	orig_sys_ptrace           = k_sys_call_table[__NR_ptrace];
	orig_sys_write            = k_sys_call_table[__NR_write];
	orig_sys_pwrite64         = k_sys_call_table[__NR_pwrite64];
	orig_sys_writev           = k_sys_call_table[__NR_writev];
	orig_sys_pwritev          = k_sys_call_table[__NR_pwritev];
	orig_sys_pwritev2         = k_sys_call_table[__NR_pwritev2];
	orig_sys_sendto           = k_sys_call_table[__NR_sendto];
	orig_sys_sendmsg          = k_sys_call_table[__NR_sendmsg];
	orig_proc_mem_read        = k_proc_mem_fops->read;
	orig_proc_mem_write       = k_proc_mem_fops->write;
	orig_proc_mem_release     = k_proc_mem_fops->release;

	shadow_proc_mem_fops         = *k_proc_mem_fops;
	shadow_proc_mem_fops.read    = shadow_proc_mem_read;
	shadow_proc_mem_fops.write   = shadow_proc_mem_write;
	shadow_proc_mem_fops.release = shadow_proc_mem_release;

	ret = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "shadowart:perf",
				shadow_perf_cpu_online, shadow_perf_cpu_offline);
	if (ret < 0) {
		destroy_workqueue(shadow_wq);
		pr_err("shadowart: cpuhp_setup_state failed: %d\n", ret);
		return ret;
	}
	shadow_cpuhp_state = ret;

	ret = tracepoint_probe_register(tp_sys_enter, shadow_tp_sys_enter, NULL);
	if (ret) {
		cpuhp_remove_state(shadow_cpuhp_state);
		shadow_cpuhp_state = -1;
		destroy_workqueue(shadow_wq);
		pr_err("shadowart: register sys_enter tracepoint failed: %d\n", ret);
		return ret;
	}
	tp_enter_installed = true;

	ret = tracepoint_probe_register(tp_sys_exit, shadow_tp_sys_exit, NULL);
	if (ret) {
		tracepoint_probe_unregister(tp_sys_enter, shadow_tp_sys_enter, NULL);
		tp_enter_installed = false;
		cpuhp_remove_state(shadow_cpuhp_state);
		shadow_cpuhp_state = -1;
		destroy_workqueue(shadow_wq);
		pr_err("shadowart: register sys_exit tracepoint failed: %d\n", ret);
		return ret;
	}
	tp_exit_installed = true;

	pr_info("shadowart: loaded! mode=zero_rodata target_so='%s' lockdown_prefix='%s' enabled=%d default_enabled=%d policy_mode=%d sec_mprotect=%d fixup_ex=%d CFI=%d PAGE_SIZE=%lu CONT_PTES=%lu EPAN=%d\n",
		target_so_buf, lockdown_prefix,
		enabled ? 1 : 0, default_enabled ? 1 : 0, policy_mode,
		sym_security_file_mprotect ? 1 : 0,
		sym_fixup_exception ? 1 : 0,
		IS_ENABLED(CONFIG_CFI_CLANG) ? 1 : 0,
		PAGE_SIZE, (unsigned long)CONT_PTES,
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
		cpus_have_final_cap(ARM64_HAS_EPAN) ? 1 : 0);
#else
		cpus_have_const_cap(ARM64_HAS_EPAN) ? 1 : 0);
#endif
	return 0;
}

static void __exit shadowart_exit(void)
{
	LIST_HEAD(remaining_ctxs);
	struct shadow_mm_ctx *ctx, *ctmp;
	struct hlist_node *htmp;
	struct shadow_uid_table *old_tbl;
	unsigned long flags;
	int bkt, wait_iter = 0;

	if (tp_exit_installed) {
		tracepoint_probe_unregister(tp_sys_exit, shadow_tp_sys_exit, NULL);
		tp_exit_installed = false;
	}
	if (tp_enter_installed) {
		tracepoint_probe_unregister(tp_sys_enter, shadow_tp_sys_enter, NULL);
		tp_enter_installed = false;
	}
	if (shadow_cpuhp_state >= 0) {
		cpuhp_remove_state(shadow_cpuhp_state);
		shadow_cpuhp_state = -1;
	}

	tracepoint_synchronize_unregister();
	while (atomic_read(&g_inflight_works) > 0 && wait_iter++ < 200)
		msleep(5);
	synchronize_rcu();

	spin_lock_irqsave(&g_mm_lock, flags);
	hash_for_each_safe(g_mm_htable, bkt, htmp, ctx, hash_node) {
		hash_del_rcu(&ctx->hash_node);
		ctx->in_htable = false;
		list_add(&ctx->unload_node, &remaining_ctxs);
	}
	atomic_set(&g_active_mm_cnt, 0);
	spin_unlock_irqrestore(&g_mm_lock, flags);

	synchronize_rcu();

	list_for_each_entry_safe(ctx, ctmp, &remaining_ctxs, unload_node) {
		LIST_HEAD(to_free);
		struct shadow_page_entry *e, *etmp;
		struct mm_struct *mm = ctx->mm;

		list_del_init(&ctx->unload_node);
		spin_lock_irqsave(&ctx->lock, flags);
		WRITE_ONCE(ctx->dead, true);
		list_splice_init(&ctx->pages, &to_free);
		update_exec_envelope_locked(ctx);
		spin_unlock_irqrestore(&ctx->lock, flags);

		if (mm && mmget_not_zero(mm)) {
			mmap_read_lock(mm);
			list_for_each_entry_safe(e, etmp, &to_free, node) {
				list_del(&e->node);
				restore_entry_pte_nolock(mm, e);
				free_entry(e);
			}
			mmap_read_unlock(mm);
			mmput(mm);
		} else {
			list_for_each_entry_safe(e, etmp, &to_free, node) {
				list_del(&e->node);
				free_entry(e);
			}
		}

		if (atomic_xchg(&ctx->put_scheduled, 1) == 0)
			mmu_notifier_put(&ctx->mn);
	}

	mutex_lock(&g_uid_write_mutex);
	old_tbl = rcu_dereference_protected(g_uid_tbl, lockdep_is_held(&g_uid_write_mutex));
	rcu_assign_pointer(g_uid_tbl, NULL);
	if (old_tbl)
		kfree_rcu(old_tbl, rcu);
	mutex_unlock(&g_uid_write_mutex);

	destroy_workqueue(shadow_wq);
	mmu_notifier_synchronize();
	rcu_barrier();

	pr_info("shadowart: unloaded | policy=%d mprotect=%lld ext_reads=%lld neon_reads=%lld cross_page=%lld self_reads=%lld inpage_orig=%lld stubs=%lld cont_unfolds=%lld nested_open=%lld auto_lock=%lld man_lock=%lld lock_denies=%lld mem_w_denies=%lld store_emul=%lld neon_wr=%lld cross_wr=%lld cow_pg=%lld execmod_denies=%lld mem_w_dual=%lld silent_disc=%lld cm=%lld el1_writes=%lld el1_ldtr=%lld el1_fixups=%lld unhandled=%lld pvm=%lld mem=%lld root_bypass=%lld forks=%lld fork_pt=%lld mn_rel=%lld mn_inv=%lld\n",
		policy_mode,
		atomic64_read(&stat_mprotect_intercepts),
		atomic64_read(&stat_ext_read_faults),
		atomic64_read(&stat_neon_read_faults),
		atomic64_read(&stat_cross_page_reads),
		atomic64_read(&stat_self_read_faults),
		atomic64_read(&stat_inpage_gadget_orig),
		atomic64_read(&stat_stubs_rewritten),
		atomic64_read(&stat_cont_unfolds),
		atomic64_read(&stat_nested_patch_opens),
		atomic64_read(&stat_auto_lockdowns),
		atomic64_read(&stat_manual_lockdowns),
		atomic64_read(&stat_locked_write_denies),
		atomic64_read(&stat_mem_write_denies),
		atomic64_read(&stat_store_emul),
		atomic64_read(&stat_neon_write_faults),
		atomic64_read(&stat_cross_page_writes),
		atomic64_read(&stat_cow_pages_alloc),
		atomic64_read(&stat_execmod_denies),
		atomic64_read(&stat_mem_write_dual),
		atomic64_read(&stat_silent_discards),
		atomic64_read(&stat_cm_faults),
		atomic64_read(&stat_el1_write_scrubs),
		atomic64_read(&stat_el1_ldtr_emul),
		atomic64_read(&stat_el1_fixups),
		atomic64_read(&stat_unhandled_faults),
		atomic64_read(&stat_gup_pvm_fixes),
		atomic64_read(&stat_gup_mem_fixes),
		atomic64_read(&stat_root_cross_bypass),
		atomic64_read(&stat_fork_guards),
		atomic64_read(&stat_fork_mprotect_passthru),
		atomic64_read(&stat_mn_releases),
		atomic64_read(&stat_mn_invalidates));
}

module_init(shadowart_init);
module_exit(shadowart_exit);
