#include <compiler.h>
#include <kpmodule.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <linux/kallsyms.h>
#include <linux/err.h>
#include <syscall.h>
#include <kputils.h>
#include <hook.h>
#define HIDEPATH_NAME "HidePath"
#define HIDE_PROC_NAME HIDEPATH_NAME
KPM_NAME(HIDEPATH_NAME);
KPM_VERSION("0.1");
KPM_LICENSE("GPL v2");
KPM_AUTHOR("FreeAsCrazy");
KPM_DESCRIPTION("按 UID(>=10000) 和绝对路径隐藏文件/目录；syscall + VFS + readdir 拦截；通过 /proc/HidePath 或 ctl0 控制，默认隐藏自身，/proc/KernelSpoof 为可 rest 恢复的预设规则；规则仅驻内存，不防 root/ADB。");
#define HASH_SIZE       65536
#ifndef PATH_MAX
#define PATH_MAX        4096
#endif
#define PATH_BUF_LEN    PATH_MAX
#define DIR_HASH_SIZE   8192
/*
 * Linux/Android 单次 read/write 的 MAX_RW_COUNT 为
 * INT_MAX & PAGE_MASK；常见 4K 页为 0x7ffff000。
 * 这是内核 API 边界，不是 HidePath 自定义的规则上限。
 */
#define HIDE_MAX_RW_COUNT 0x7ffff000UL
#define HIDE_PROC_PATH  "/proc/" HIDE_PROC_NAME
#define HIDE_EXTRA_PROC_PATH "/proc/KernelSpoof"
#define HIDE_CALLER_ALL ((uid_t)-1)
/* 预设规则：启动时自动 add，del 可删除，rest 可恢复。 */
static const char *const g_presets[] = {
    HIDE_EXTRA_PROC_PATH,
};
#ifndef AT_FDCWD
#define AT_FDCWD -100
#endif
#ifndef LOOKUP_FOLLOW
#define LOOKUP_FOLLOW 1
#endif
#ifndef LOOKUP_PARENT
#define LOOKUP_PARENT 0x0008
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef AT_SYMLINK_FOLLOW
#define AT_SYMLINK_FOLLOW 0x400
#endif
#ifndef IN_DONT_FOLLOW
#define IN_DONT_FOLLOW 0x02000000U
#endif
/* arm64 用户态 O_NOFOLLOW=0x8000，通用头文件为 0x20000。 */
#define HIDE_O_NOFOLLOW (0x8000 | 0x20000)
#ifndef ENOENT
#define ENOENT 2
#endif
#ifndef EACCES
#define EACCES 13
#endif
#ifndef ENOSYS
#define ENOSYS 38
#endif
struct vfsmount;
struct dentry;
struct inode;
struct file;
struct task_struct;
/* 与内核 struct path 布局一致。 */
struct kp_path {
    struct vfsmount *mnt;
    struct dentry *dentry;
};
_Static_assert(sizeof(struct kp_path) == 16, "struct path size mismatch");
_Static_assert(offsetof(struct kp_path, dentry) == 8,
               "struct path::dentry offset mismatch");
struct hide_rule {
    uid_t caller;
    u8 used;
    struct hide_rule *next_hash;
    struct hide_rule *next_used;
    struct hide_rule *prev_used;
    char path[];             /* 按实际路径长度分配 */
};
struct dir_ctx_entry {
    void *ctx;
    struct dir_ctx_entry *next;
    char path[PATH_BUF_LEN];
    char full[PATH_BUF_LEN]; /* filldir 使用的工作区，避免路径栈帧 */
};
struct hide_buf {
    char *data;
    size_t len;
    size_t cap;
};
typedef int (*user_path_at_empty_fn)(int dfd, const char __user *name,
                                     unsigned flags, struct kp_path *path,
                                     int *empty);
typedef int (*kern_path_fn)(const char *name, unsigned int flags,
                            struct kp_path *path);
typedef char *(*d_path_fn)(const struct kp_path *path, char *buf, int buflen);
typedef void (*path_put_fn)(const struct kp_path *path);
typedef char *(*dentry_path_raw_fn)(struct dentry *dentry, char *buf,
                                    int buflen);
/* Linux 4.19 struct file_operations；只依赖字段顺序，不依赖字段类型。 */
typedef long (*kp_proc_read_fn)(void *file, char __user *buf,
                                unsigned long count, loff_t *ppos);
typedef long (*kp_proc_write_fn)(void *file, const char __user *buf,
                                 unsigned long count, loff_t *ppos);
struct kp_file_operations {
    void *owner;
    void *llseek;
    kp_proc_read_fn read;
    kp_proc_write_fn write;
    void *read_iter;
    void *write_iter;
    void *iterate;
    void *iterate_shared;
    void *poll;
    void *unlocked_ioctl;
    void *compat_ioctl;
    void *mmap;
    unsigned long mmap_supported_flags;
    void *open;
    void *flush;
    void *release;
    void *fsync;
    void *fasync;
    void *lock;
    void *sendpage;
    void *get_unmapped_area;
    void *check_flags;
    void *flock;
    void *splice_write;
    void *splice_read;
    void *setlease;
    void *fallocate;
    void *show_fdinfo;
    void *copy_file_range;
    void *clone_file_range;
    void *dedupe_file_range;
    void *fadvise;
};
_Static_assert(offsetof(struct kp_file_operations, read) == 16,
               "file_operations::read offset mismatch");
_Static_assert(offsetof(struct kp_file_operations, write) == 24,
               "file_operations::write offset mismatch");
_Static_assert(offsetof(struct kp_file_operations, open) == 104,
               "file_operations::open offset mismatch");
typedef void *(*proc_create_fn)(const char *name, unsigned short mode,
                                void *parent,
                                const struct kp_file_operations *fops);
typedef void (*remove_proc_entry_fn)(const char *name, void *parent);
typedef unsigned long (*raw_spin_lock_irqsave_fn)(void *lock);
typedef void (*raw_spin_unlock_irqrestore_fn)(void *lock, unsigned long flags);
typedef void *(*vmalloc_fn)(unsigned long size);
typedef void (*vfree_fn)(const void *addr);
typedef void (*msleep_fn)(unsigned int msecs);
/* 本地自旋锁；优先使用内核 raw spinlock。 */
struct kp_local_lock {
    volatile u32 lock;
};
static raw_spin_lock_irqsave_fn g_raw_spin_lock_irqsave;
static raw_spin_unlock_irqrestore_fn g_raw_spin_unlock_irqrestore;
static vmalloc_fn g_vmalloc;
static vfree_fn g_vfree;
static msleep_fn g_msleep;
static user_path_at_empty_fn g_user_path_at_empty;
static kern_path_fn g_kern_path;
static d_path_fn g_d_path;
static path_put_fn g_path_put;
static dentry_path_raw_fn g_dentry_path_raw;
/* Linux 4.19：f_u 16 字节，f_path 偏移 16。 */
struct kp_file_prefix {
    u64 f_u[2];
    struct kp_path f_path;
};
static struct hide_rule *g_rule_hash[HASH_SIZE];
static struct hide_rule *g_used_head;
static struct hide_rule *g_used_tail;
static int g_rule_count;
static int g_core_ready;
static volatile int g_active_hooks;
static struct kp_local_lock g_rule_lock;
static struct dir_ctx_entry *g_dir_hash[DIR_HASH_SIZE];
static int g_dir_count;
static struct kp_local_lock g_dir_lock;
static volatile int g_self_hide;
static int g_stopping;
static int g_cmd_busy;
static int g_syscall_hook_count;
static int g_vfs_hook_count;
static int g_filldir_count;
static proc_create_fn g_proc_create;
static remove_proc_entry_fn g_proc_remove;
static void *g_proc_entry;
static char *g_proc_out;
static size_t g_proc_out_len;
static size_t g_proc_out_pos;
static int g_proc_active;
static int g_proc_stopping;
static struct kp_local_lock g_proc_lock;
static struct kp_file_operations hide_proc_fops;
static inline unsigned long kp_local_irq_save(void)
{
    unsigned long flags;
    asm volatile("mrs %0, daif\n\t"
                 "msr daifset, #2"
                 : "=r"(flags)
                 :
                 : "memory");
    return flags;
}
static inline void kp_local_irq_restore(unsigned long flags)
{
    asm volatile("msr daif, %0" : : "r"(flags) : "memory");
}
static unsigned long kp_local_lock_irqsave(struct kp_local_lock *lock)
{
    unsigned long flags;
    unsigned int val;
    unsigned int fail;
    if (g_raw_spin_lock_irqsave && g_raw_spin_unlock_irqrestore)
        return g_raw_spin_lock_irqsave((void *)&lock->lock);
    flags = kp_local_irq_save();
    asm volatile("1: ldaxr %w0, [%2]\n\t"
                 "   cbnz  %w0, 2f\n\t"
                 "   stxr  %w1, %w3, [%2]\n\t"
                 "   cbnz  %w1, 1b\n\t"
                 "   b     3f\n\t"
                 "2: yield\n\t"
                 "   ldxr  %w0, [%2]\n\t"
                 "   cbz   %w0, 1b\n\t"
                 "   b     2b\n\t"
                 "3:"
                 : "=&r"(val), "=&r"(fail)
                 : "r"(&lock->lock), "r"(1U)
                 : "memory");
    return flags;
}
static void kp_local_unlock_irqrestore(struct kp_local_lock *lock,
                                       unsigned long flags)
{
    if (g_raw_spin_lock_irqsave && g_raw_spin_unlock_irqrestore) {
        g_raw_spin_unlock_irqrestore((void *)&lock->lock, flags);
        return;
    }
    asm volatile("stlr %w1, [%0]"
                 :
                 : "r"(&lock->lock), "r"(0U)
                 : "memory");
    kp_local_irq_restore(flags);
}
#define HIDE_HOOK_LOCAL_MAGIC 0x4846524bU
/* 停止后拒绝新 hook；卸载前等待在途回调退出。 */
static int hide_hook_enter(void)
{
    unsigned long flags = kp_local_lock_irqsave(&g_rule_lock);
    int ok;
    if (g_stopping) {
        ok = 0;
    } else {
        g_active_hooks++;
        ok = 1;
    }
    kp_local_unlock_irqrestore(&g_rule_lock, flags);
    return ok;
}
static void hide_hook_leave(void)
{
    unsigned long flags = kp_local_lock_irqsave(&g_rule_lock);
    if (g_active_hooks > 0)
        g_active_hooks--;
    kp_local_unlock_irqrestore(&g_rule_lock, flags);
}
static int hide_proc_enter(void)
{
    unsigned long flags = kp_local_lock_irqsave(&g_proc_lock);
    int ok;
    if (g_proc_stopping) {
        ok = 0;
    } else {
        g_proc_active++;
        ok = 1;
    }
    kp_local_unlock_irqrestore(&g_proc_lock, flags);
    return ok;
}
static void hide_proc_leave(void)
{
    unsigned long flags = kp_local_lock_irqsave(&g_proc_lock);
    if (g_proc_active > 0)
        g_proc_active--;
    kp_local_unlock_irqrestore(&g_proc_lock, flags);
}
static size_t hide_strlen(const char *s)
{
    const char *p = s;
    while (p && *p)
        p++;
    return p ? (size_t)(p - s) : 0;
}
static void hide_memcpy(void *dst, const void *src, size_t n)
{
    unsigned char *d = dst;
    const unsigned char *s = src;
    if (!d || !s || !n)
        return;
    while (n--)
        *d++ = *s++;
}
static int hide_streq(const char *a, const char *b)
{
    if (!a || !b)
        return a == b;
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return *a == *b;
}
static int hide_prefix_eq(const char *s, const char *prefix, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (!s[i] || s[i] != prefix[i])
            return 0;
    }
    return 1;
}
static int hide_is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' ||
           c == '\f' || c == '\v';
}
static const char *hide_skip_space(const char *p)
{
    while (p && *p && hide_is_space(*p))
        p++;
    return p;
}
/* 去掉 /proc/self/root、/proc/<pid>/root 等一层或多层前缀。 */
static const char *hide_proc_root_alias(const char *path)
{
    const char *orig = path;
    if (!path)
        return 0;
    for (;;) {
        const char *next = 0;
        if (hide_prefix_eq(path, "/proc/self/root", 15) &&
            (path[15] == '/' || path[15] == '\0')) {
            if (!path[15])
                break;
            next = path + 15;
        } else if (hide_prefix_eq(path, "/proc/thread-self/root", 22) &&
                   (path[22] == '/' || path[22] == '\0')) {
            if (!path[22])
                break;
            next = path + 22;
        } else if (hide_prefix_eq(path, "/proc/", 6)) {
            const char *p = path + 6;
            if (*p >= '0' && *p <= '9') {
                while (*p >= '0' && *p <= '9')
                    p++;
                if (hide_prefix_eq(p, "/root", 5) &&
                    (p[5] == '/' || p[5] == '\0')) {
                    if (!p[5])
                        break;
                    next = p + 5;
                }
            }
        }
        if (!next)
            break;
        path = next;
    }
    return path != orig ? path : 0;
}
/* 规范化绝对路径：折叠 //、去尾 /、拒绝 . 和 ..。 */
static int hide_normalize(const char *in, char *out, size_t size)
{
    size_t i = 1;
    size_t o = 0;
    if (!in || in[0] != '/' || size < 2)
        return 0;
    out[o++] = '/';
    while (in[i]) {
        size_t start;
        size_t len;
        while (in[i] == '/')
            i++;
        if (!in[i])
            break;
        start = i;
        while (in[i] && in[i] != '/') {
            if (in[i] == '\n' || in[i] == '\r')
                return 0;
            i++;
        }
        len = i - start;
        if (len == 1 && in[start] == '.')
            return 0;
        if (len == 2 && in[start] == '.' && in[start + 1] == '.')
            return 0;
        if (o > 1) {
            if (o + 1 >= size)
                return 0;
            out[o++] = '/';
        }
        if (o + len >= size)
            return 0;
        hide_memcpy(out + o, in + start, len);
        o += len;
    }
    out[o] = '\0';
    return 1;
}
/*
 * 规则入口使用严格路径：输入必须与归一化结果完全一致。
 * 根路径 "/" 结构上合法，但由规则入口单独拒绝。
 */
static int hide_is_normal_path(const char *path)
{
    char normalized[PATH_BUF_LEN];

    return hide_normalize(path, normalized, sizeof(normalized)) &&
           hide_streq(path, normalized);
}
static int hide_join_path(const char *parent, size_t plen,
                          const char *name, size_t nlen,
                          char *out, size_t size)
{
    size_t len;
    if (!parent || !name || !out || !plen || !nlen || !size)
        return 0;
    if (plen > 1 && parent[plen - 1] == '/')
        plen--;
    if (plen + (parent[plen - 1] == '/' ? 0 : 1) + nlen >= size)
        return 0;
    hide_memcpy(out, parent, plen);
    len = plen;
    if (parent[plen - 1] != '/')
        out[len++] = '/';
    hide_memcpy(out + len, name, nlen);
    out[len + nlen] = '\0';
    return 1;
}
static const char *hide_last_component(const char *raw)
{
    const char *base = raw;

    if (!raw)
        return 0;
    for (const char *p = raw; *p; p++) {
        if (*p == '/')
            base = p + 1;
    }
    return base;
}
static long hide_read_user_path(const char __user *filename,
                                char *out, size_t size)
{
    if (!filename || !out || !size)
        return -EINVAL;
    return compat_strncpy_from_user(out, filename, (long)size);
}
static int hide_has_dot_component(const char *path)
{
    const char *p = path;
    if (!p)
        return 0;
    while (*p) {
        const char *start;
        size_t len;
        while (*p == '/')
            p++;
        if (!*p)
            break;
        start = p;
        while (*p && *p != '/')
            p++;
        len = (size_t)(p - start);
        if (len == 1 && start[0] == '.')
            return 1;
        if (len == 2 && start[0] == '.' && start[1] == '.')
            return 1;
    }
    return 0;
}
static u32 hide_hash_key(uid_t caller, const char *path)
{
    u32 h = 2166136261u;
    const unsigned char *p = (const unsigned char *)path;
    h ^= (u32)caller;
    h *= 16777619u;
    while (p && *p) {
        h ^= *p++;
        h *= 16777619u;
    }
    return h;
}
static struct hide_rule *hide_hash_find_locked(uid_t caller, const char *path)
{
    u32 h = hide_hash_key(caller, path) & (HASH_SIZE - 1);
    struct hide_rule *r;
    for (r = g_rule_hash[h]; r; r = r->next_hash) {
        if (r->used && r->caller == caller && hide_streq(r->path, path))
            return r;
    }
    return 0;
}
static void hide_hash_insert_locked(struct hide_rule *r)
{
    u32 h = hide_hash_key(r->caller, r->path) & (HASH_SIZE - 1);
    r->next_hash = g_rule_hash[h];
    g_rule_hash[h] = r;
}
static void hide_hash_remove_locked(struct hide_rule *r)
{
    u32 h = hide_hash_key(r->caller, r->path) & (HASH_SIZE - 1);
    struct hide_rule **link = &g_rule_hash[h];
    while (*link) {
        if (*link == r) {
            *link = r->next_hash;
            r->next_hash = 0;
            return;
        }
        link = &(*link)->next_hash;
    }
}
static void hide_rule_used_add_locked(struct hide_rule *r)
{
    r->prev_used = g_used_tail;
    r->next_used = 0;
    if (g_used_tail)
        g_used_tail->next_used = r;
    else
        g_used_head = r;
    g_used_tail = r;
}
static void hide_rule_used_del_locked(struct hide_rule *r)
{
    if (r->prev_used)
        r->prev_used->next_used = r->next_used;
    else
        g_used_head = r->next_used;
    if (r->next_used)
        r->next_used->prev_used = r->prev_used;
    else
        g_used_tail = r->prev_used;
    r->prev_used = 0;
    r->next_used = 0;
}
static void hide_rule_unlink_locked(struct hide_rule *r)
{
    hide_hash_remove_locked(r);
    hide_rule_used_del_locked(r);
    r->used = 0;
    g_rule_count--;
}
static int hide_rules_hit_locked(uid_t caller, char *path)
{
    size_t len;
    struct hide_rule *r;
    r = hide_hash_find_locked(caller, path);
    if (r)
        return 1;
    r = hide_hash_find_locked(HIDE_CALLER_ALL, path);
    if (r)
        return 1;
    len = hide_strlen(path);
    if (!len)
        return 0;
    while (len > 1) {
        size_t p = len;
        char saved;
        while (p > 1 && path[p - 1] != '/')
            p--;
        if (p <= 1)
            break;
        saved = path[p - 1];
        path[p - 1] = '\0';
        len = p - 1;
        /* 所有规则都作为屏障，阻止 /link/child 旁路。 */
        r = hide_hash_find_locked(caller, path);
        if (r) {
            path[p - 1] = saved;
            return 1;
        }
        r = hide_hash_find_locked(HIDE_CALLER_ALL, path);
        if (r) {
            path[p - 1] = saved;
            return 1;
        }
        path[p - 1] = saved;
    }
    return 0;
}
static int __attribute__((noinline))
hide_rule_add(const char *raw_path, uid_t caller)
{
    unsigned long flags;
    struct hide_rule *r;
    struct hide_rule *new_rule;
    struct hide_rule *victims = 0;
    struct hide_rule *next;
    size_t len;
    int duplicate = 0;
    if (!raw_path)
        return -EINVAL;
    if (!hide_is_normal_path(raw_path))
        return -EINVAL;
    if (hide_streq(raw_path, "/"))
        return -EPERM;
    len = hide_strlen(raw_path);
    /* 规则节点按实际路径长度分配，避免每个节点占满 PATH_MAX。 */
    new_rule = (struct hide_rule *)g_vmalloc(sizeof(*new_rule) + len + 1);
    if (!new_rule)
        return -ENOMEM;
    hide_memcpy(new_rule->path, raw_path, len + 1);
    new_rule->caller = caller;
    new_rule->used = 1;
    new_rule->next_hash = 0;
    new_rule->next_used = 0;
    new_rule->prev_used = 0;

    flags = kp_local_lock_irqsave(&g_rule_lock);
    r = hide_hash_find_locked(caller, new_rule->path);
    if (r) {
        duplicate = 1;
    } else if (caller == HIDE_CALLER_ALL) {
        /* 通配规则覆盖同路径的全部显式 UID 规则。 */
        for (r = g_used_head; r; r = next) {
            next = r->next_used;
            if (r->caller == HIDE_CALLER_ALL)
                continue;
            if (!hide_streq(r->path, new_rule->path))
                continue;
            hide_rule_unlink_locked(r);
            r->next_hash = victims;
            victims = r;
        }
        hide_hash_insert_locked(new_rule);
        hide_rule_used_add_locked(new_rule);
        g_rule_count++;
    } else {
        /* 显式 UID 覆盖同路径的通配规则。 */
        r = hide_hash_find_locked(HIDE_CALLER_ALL, new_rule->path);
        if (r) {
            hide_rule_unlink_locked(r);
            r->next_hash = victims;
            victims = r;
        }
        hide_hash_insert_locked(new_rule);
        hide_rule_used_add_locked(new_rule);
        g_rule_count++;
    }
    kp_local_unlock_irqrestore(&g_rule_lock, flags);

    if (duplicate)
        g_vfree(new_rule);
    while (victims) {
        next = victims->next_hash;
        g_vfree(victims);
        victims = next;
    }
    return 0;
}
static int hide_presets_install(void)
{
    int i;
    for (i = 0; i < (int)(sizeof(g_presets) / sizeof(g_presets[0])); i++) {
        int err = hide_rule_add(g_presets[i], HIDE_CALLER_ALL);
        if (err)
            return err;
    }
    return 0;
}
static int __attribute__((noinline))
hide_rule_del(const char *raw_path, uid_t caller)
{
    unsigned long flags;
    struct hide_rule *r;
    if (!raw_path)
        return -EINVAL;
    if (!hide_is_normal_path(raw_path))
        return -EINVAL;
    if (hide_streq(raw_path, "/"))
        return -EINVAL;
    flags = kp_local_lock_irqsave(&g_rule_lock);
    r = hide_hash_find_locked(caller, raw_path);
    if (r) {
        hide_rule_unlink_locked(r);
        kp_local_unlock_irqrestore(&g_rule_lock, flags);
        g_vfree(r);
        return 0;
    }
    kp_local_unlock_irqrestore(&g_rule_lock, flags);
    return -ENOENT;
}
static void hide_rule_clear(uid_t caller, int all)
{
    struct hide_rule *r;
    struct hide_rule *next;
    struct hide_rule *free_list = 0;
    unsigned long flags;
    flags = kp_local_lock_irqsave(&g_rule_lock);
    for (r = g_used_head; r; r = next) {
        next = r->next_used;
        if (!all && r->caller != caller)
            continue;
        hide_rule_unlink_locked(r);
        r->next_hash = free_list;
        free_list = r;
    }
    kp_local_unlock_irqrestore(&g_rule_lock, flags);
    while (free_list) {
        next = free_list->next_hash;
        g_vfree(free_list);
        free_list = next;
    }
}
static int hide_cmd_try_begin(void)
{
    unsigned long flags = kp_local_lock_irqsave(&g_rule_lock);
    int ok = !g_cmd_busy;
    if (ok)
        g_cmd_busy = 1;
    kp_local_unlock_irqrestore(&g_rule_lock, flags);
    return ok;
}
static void hide_cmd_end(void)
{
    unsigned long flags = kp_local_lock_irqsave(&g_rule_lock);
    g_cmd_busy = 0;
    kp_local_unlock_irqrestore(&g_rule_lock, flags);
}
static int hide_should_check(void)
{
    unsigned long flags;
    int has;
    int self;
    int stopping;
    if (current_uid() < 10000)
        return 0;
    flags = kp_local_lock_irqsave(&g_rule_lock);
    stopping = g_stopping;
    self = g_self_hide;
    has = stopping ? 0 : (self || g_rule_count > 0);
    kp_local_unlock_irqrestore(&g_rule_lock, flags);
    return has;
}
static int hide_is_proc_path(const char *path, const char *target)
{
    size_t len;
    size_t tlen;
    if (!path || !target)
        return 0;
    len = hide_strlen(path);
    tlen = hide_strlen(target);
    while (len > 1 && path[len - 1] == '/')
        len--;
    return len == tlen && hide_prefix_eq(path, target, len);
}
static int hide_is_self_proc_path(const char *path)
{
    if (!g_self_hide || !path)
        return 0;
    return hide_is_proc_path(path, HIDE_PROC_PATH);
}
static int hide_path_hidden_scratch(const char *path, char *scratch)
{
    const char *alias;
    unsigned long flags;
    uid_t uid;
    int hit;
    int self;
    int count;
    if (!path || !path[0] || !scratch)
        return 0;
    uid = current_uid();
    if (uid < 10000)
        return 0;
    /* 快速路径：大多数普通路径不需要做规范化。 */
    if (hide_is_self_proc_path(path))
        return 1;
    alias = hide_proc_root_alias(path);
    if (alias) {
        if (hide_is_self_proc_path(alias))
            return 1;
        path = alias;
    }
    flags = kp_local_lock_irqsave(&g_rule_lock);
    self = g_self_hide;
    count = g_rule_count;
    kp_local_unlock_irqrestore(&g_rule_lock, flags);
    if (!count)
        return 0;
    if (!hide_normalize(path, scratch, PATH_BUF_LEN))
        return 0;
    if (self && hide_is_self_proc_path(scratch))
        return 1;
    flags = kp_local_lock_irqsave(&g_rule_lock);
    hit = hide_rules_hit_locked(uid, scratch);
    kp_local_unlock_irqrestore(&g_rule_lock, flags);
    return hit;
}
static int hide_build_proc_path(int dfd, const char *extra,
                                char *out, size_t size)
{
    int n;
    if (!out || !size)
        return 0;
    if (extra && extra[0] == '/') {
        n = snprintf(out, size, "%s", extra);
    } else if (dfd == AT_FDCWD) {
        n = snprintf(out, size, "/proc/self/cwd%s%s",
                     extra ? "/" : "", extra ? extra : "");
    } else if (dfd >= 0) {
        n = snprintf(out, size, "/proc/self/fd/%d%s%s",
                     dfd, extra ? "/" : "", extra ? extra : "");
    } else {
        return 0;
    }
    return n > 0 && n < (int)size;
}
/* 解析内核路径；extra 为空表示 cwd/fd 本身。 */
static int hide_resolve_kernel_path(int dfd, const char *extra,
                                    unsigned flags, char *out, size_t size)
{
    struct kp_path p;
    char *res;
    int ok = 0;
    if (!g_kern_path || !g_d_path || !g_path_put ||
        !out || !size || !hide_build_proc_path(dfd, extra, out, size))
        return 0;
    memset(&p, 0, sizeof(p));
    if (g_kern_path(out, flags, &p))
        return 0;
    if (p.dentry && p.mnt) {
        res = g_d_path(&p, out, (int)size);
        if (!IS_ERR(res)) {
            if (res != out) {
                size_t rlen = hide_strlen(res);
                if (rlen < size) {
                    hide_memcpy(out, res, rlen + 1);
                    ok = 1;
                }
            } else {
                ok = 1;
            }
        }
        g_path_put(&p);
    }
    return ok;
}
static int __attribute__((noinline))
hide_get_parent_path(const char __user *filename, int dfd,
                     char *out, size_t size)
{
    struct kp_path p;
    char *raw;
    char *res;
    long len;
    int empty = 0;
    int ok = 0;

    if (!filename || !g_user_path_at_empty || !g_d_path || !g_path_put ||
        !out || !size)
        return 0;
    raw = (char *)g_vmalloc(PATH_BUF_LEN);
    if (!raw)
        return 0;
    len = hide_read_user_path(filename, raw, PATH_BUF_LEN);
    if (len > 0 && hide_last_component(raw) == raw) {
        ok = hide_resolve_kernel_path(dfd, 0, LOOKUP_FOLLOW, out, size);
        goto out;
    }
    memset(&p, 0, sizeof(p));
    if (g_user_path_at_empty(dfd, filename,
                             LOOKUP_PARENT | LOOKUP_FOLLOW, &p, &empty))
        goto out;
    if (!empty && p.dentry && p.mnt) {
        res = g_d_path(&p, out, (int)size);
        if (!IS_ERR(res)) {
            if (res != out) {
                size_t rlen = hide_strlen(res);
                if (rlen < size) {
                    hide_memcpy(out, res, rlen + 1);
                    ok = 1;
                }
            } else {
                ok = 1;
            }
        }
    }
    if (p.dentry && p.mnt)
        g_path_put(&p);
out:
    g_vfree(raw);
    return ok;
}

static int __attribute__((noinline))
hide_parent_target_hidden(const char *parent, const char *name)
{
    char *work;
    char *joined;
    char *resolved;
    int hidden = 0;

    if (!parent || !name)
        return 0;
    work = (char *)g_vmalloc(PATH_BUF_LEN * 2);
    if (!work)
        return 0;
    joined = work;
    resolved = work + PATH_BUF_LEN;

    if (hide_path_hidden_scratch(parent, joined)) {
        hidden = 1;
        goto out;
    }
    if (!hide_join_path(parent, hide_strlen(parent),
                        name, hide_strlen(name), joined, PATH_BUF_LEN))
        goto out;
    if (hide_path_hidden_scratch(joined, joined)) {
        hidden = 1;
        goto out;
    }
    if (joined[0] &&
        hide_resolve_kernel_path(AT_FDCWD, joined, LOOKUP_FOLLOW,
                                 resolved, PATH_BUF_LEN))
        hidden = hide_path_hidden_scratch(resolved, joined);
out:
    g_vfree(work);
    return hidden;
}

static int __attribute__((noinline))
hide_path_barrier(char *raw, int dfd, int include_full, char *scratch)
{
    size_t len;
    size_t i;
    if (!raw || !scratch || !g_kern_path)
        return 0;
    len = hide_strlen(raw);
    if (!len)
        return 0;
    for (i = 0; i < len; i++) {
        int hit;
        if (raw[i] != '/' || i == 0)
            continue;
        raw[i] = '\0';
        if (!hide_resolve_kernel_path(dfd, raw, 0, scratch, PATH_BUF_LEN))
            hit = 0;
        else
            hit = hide_path_hidden_scratch(scratch, scratch);
        raw[i] = '/';
        if (hit)
            return 1;
    }
    /* 含 . 或 .. 时同时检查完整词法路径，防止屏障旁路。 */
    if (!include_full)
        return 0;
    if (!hide_resolve_kernel_path(dfd, raw, 0, scratch, PATH_BUF_LEN))
        return 0;
    return hide_path_hidden_scratch(scratch, scratch);
}
static int __attribute__((noinline))
hide_user_path(const char __user *filename, int dfd, int follow)
{
    char *work;
    char *raw;
    char *parent;
    struct kp_path path;
    char *res;
    const char *base;
    long len;
    int empty;
    int hidden = 0;
    unsigned lookup = follow ? LOOKUP_FOLLOW : 0;

    if (!filename || !hide_should_check())
        return 0;
    /*
     * 路径 hook 不能再持有多个 PATH_MAX 栈缓冲。
     * raw/parent 使用动态工作区，避免压垮 16 KB 内核栈。
     */
    work = (char *)g_vmalloc(PATH_BUF_LEN * 2);
    if (!work)
        return 0;
    raw = work;
    parent = work + PATH_BUF_LEN;

    len = hide_read_user_path(filename, raw, PATH_BUF_LEN);
    if (len <= 0)
        goto out;
    base = hide_last_component(raw);
    if (raw[0] == '/') {
        if (hide_has_dot_component(raw) &&
            hide_path_barrier(raw, AT_FDCWD, 1, parent)) {
            hidden = 1;
            goto out;
        }
        if (hide_path_hidden_scratch(raw, parent)) {
            hidden = 1;
            goto out;
        }
    } else if (hide_path_barrier(raw, dfd,
                                 hide_has_dot_component(raw), parent)) {
        hidden = 1;
        goto out;
    }
    if (!g_user_path_at_empty || !g_d_path || !g_path_put)
        goto out;
    memset(&path, 0, sizeof(path));
    empty = 0;
    if (!g_user_path_at_empty(dfd, filename, lookup, &path, &empty)) {
        if (!empty) {
            res = g_d_path(&path, parent, PATH_BUF_LEN);
            if (!IS_ERR(res) && hide_path_hidden_scratch(res, raw))
                hidden = 1;
        }
        if (path.dentry && path.mnt)
            g_path_put(&path);
        goto out;
    }
    if (hide_get_parent_path(filename, dfd, parent, PATH_BUF_LEN)) {
        if (hide_parent_target_hidden(parent, base))
            hidden = 1;
    }
out:
    g_vfree(work);
    return hidden;
}

static void hide_deny_fargs(void *fargs, int err)
{
    hook_fargs4_t *args = (hook_fargs4_t *)fargs;
    args->skip_origin = 1;
    args->ret = (uint64_t)err;
}

static void hide_deny_user_path(void *fargs, int path_arg, int dirfd_arg,
                                int follow, int err)
{
    const char __user *filename;
    int dfd;

    filename = (const char __user *)syscall_argn(fargs, path_arg);
    if (!filename)
        return;
    dfd = dirfd_arg >= 0 ? (int)syscall_argn(fargs, dirfd_arg) : AT_FDCWD;
    if (hide_user_path(filename, dfd, follow))
        hide_deny_fargs(fargs, err);
}

static void hide_deny_two_paths(void *fargs, int old_path_arg, int old_dfd_arg,
                                int new_path_arg, int new_dfd_arg,
                                int old_follow)
{
    const char __user *old_path;
    const char __user *new_path;
    int old_dfd;
    int new_dfd;

    old_path = (const char __user *)syscall_argn(fargs, old_path_arg);
    new_path = (const char __user *)syscall_argn(fargs, new_path_arg);
    old_dfd = (int)syscall_argn(fargs, old_dfd_arg);
    new_dfd = (int)syscall_argn(fargs, new_dfd_arg);
    if (old_path && hide_user_path(old_path, old_dfd, old_follow)) {
        hide_deny_fargs(fargs, -ENOENT);
    } else if (new_path && hide_user_path(new_path, new_dfd, 0)) {
        hide_deny_fargs(fargs, -EACCES);
    }
}

/* symlinkat 相对 target 以链接父目录为基准。 */
static int __attribute__((noinline))
hide_deny_symlink_target(void *fargs, int target_arg,
                         int link_arg, int link_dirfd_arg)
{
    const char __user *target;
    const char __user *link;
    char *target_buf;
    char *parent;
    long len;
    int dfd;
    int hidden;

    target = (const char __user *)syscall_argn(fargs, target_arg);
    link = (const char __user *)syscall_argn(fargs, link_arg);
    if (!target || !link)
        return 0;
    target_buf = (char *)g_vmalloc(PATH_BUF_LEN);
    if (!target_buf)
        return 0;
    len = hide_read_user_path(target, target_buf, PATH_BUF_LEN);
    if (len <= 0) {
        g_vfree(target_buf);
        return 0;
    }
    if (target_buf[0] == '/') {
        hidden = hide_user_path(target, AT_FDCWD, 0);
        g_vfree(target_buf);
        return hidden;
    }
    dfd = link_dirfd_arg >= 0 ? (int)syscall_argn(fargs, link_dirfd_arg)
                             : AT_FDCWD;
    parent = (char *)g_vmalloc(PATH_BUF_LEN);
    if (!parent) {
        g_vfree(target_buf);
        return 0;
    }
    if (!hide_get_parent_path(link, dfd, parent, PATH_BUF_LEN)) {
        g_vfree(parent);
        g_vfree(target_buf);
        return 0;
    }
    hidden = hide_parent_target_hidden(parent, target_buf);
    g_vfree(parent);
    g_vfree(target_buf);
    return hidden;
}

struct path_hook_install {
    int nr;
    int narg;
    void (*before)(void *, void *);
    int path_arg;
    int dirfd_arg;
    int flags_arg;
    u32 flags_mask;
    int follow;
    int follow_mode;
    int err;
    const char *name;
};

#define FOLLOW_FIXED        0
#define FOLLOW_UNLESS_FLAG  1
#define FOLLOW_IF_FLAG      2

static void before_path_hook(void *fargs, void *udata)
{
    const struct path_hook_install *h = udata;
    int follow;

    if (!h || !hide_hook_enter())
        return;
    follow = h->follow;
    if (h->flags_arg >= 0) {
        u32 flags = (u32)syscall_argn(fargs, h->flags_arg);
        if (h->follow_mode == FOLLOW_UNLESS_FLAG)
            follow = !(flags & h->flags_mask);
        else
            follow = (flags & h->flags_mask) != 0;
    }
    hide_deny_user_path(fargs, h->path_arg, h->dirfd_arg, follow, h->err);
    hide_hook_leave();
}

#define PATH_HOOK(nr_, narg_, name_, path_, dfd_, follow_, err_) \
    { (nr_), (narg_), before_path_hook, (path_), (dfd_), -1, 0, \
      (follow_), FOLLOW_FIXED, (err_), (name_) }

#define PATH_HOOK_FLAG(nr_, narg_, name_, path_, dfd_, farg_, mask_, mode_, err_) \
    { (nr_), (narg_), before_path_hook, (path_), (dfd_), (farg_), (mask_), \
      0, (mode_), (err_), (name_) }

#define PATH_HOOK_SPECIAL(nr_, narg_, before_, name_) \
    { (nr_), (narg_), (before_), 0, 0, 0, 0, 0, 0, 0, (name_) }

static void before_symlinkat(void *fargs, void *udata)
{
    const char __user *link;
    int dfd;
    (void)udata;
    if (!hide_hook_enter())
        return;
    if (hide_deny_symlink_target(fargs, 0, 1, 2)) {
        hide_deny_fargs(fargs, -ENOENT);
    } else {
        link = (const char __user *)syscall_argn(fargs, 1);
        dfd = (int)syscall_argn(fargs, 2);
        if (link && hide_user_path(link, dfd, 0))
            hide_deny_fargs(fargs, -EACCES);
    }
    hide_hook_leave();
}
static void before_renameat(void *fargs, void *udata)
{
    (void)udata;
    if (!hide_hook_enter())
        return;
    hide_deny_two_paths(fargs, 1, 0, 3, 2, 0);
    hide_hook_leave();
}
static void before_renameat2(void *fargs, void *udata)
{
    u32 flags;
    (void)udata;
    if (!hide_hook_enter())
        return;
    flags = (u32)syscall_argn(fargs, 4);
    hide_deny_two_paths(fargs, 1, 0, 3, 2,
                        (flags & AT_SYMLINK_FOLLOW) != 0);
    hide_hook_leave();
}
static void before_linkat(void *fargs, void *udata)
{
    u32 flags;
    (void)udata;
    if (!hide_hook_enter())
        return;
    flags = (u32)syscall_argn(fargs, 4);
    hide_deny_two_paths(fargs, 1, 0, 3, 2,
                        (flags & AT_SYMLINK_FOLLOW) != 0);
    hide_hook_leave();
}

static const struct path_hook_install path_hooks[] = {
    PATH_HOOK(__NR_faccessat, 4, "faccessat", 1, 0, 1, -ENOENT),
    PATH_HOOK_FLAG(__NR_faccessat2, 4, "faccessat2", 1, 0, 3,
                   AT_SYMLINK_NOFOLLOW, FOLLOW_UNLESS_FLAG, -ENOENT),
    PATH_HOOK_FLAG(__NR_openat, 4, "openat", 1, 0, 2,
                   HIDE_O_NOFOLLOW, FOLLOW_UNLESS_FLAG, -ENOENT),
    PATH_HOOK_FLAG(__NR3264_fstatat, 4, "newfstatat", 1, 0, 3,
                   AT_SYMLINK_NOFOLLOW, FOLLOW_UNLESS_FLAG, -ENOENT),
    PATH_HOOK_FLAG(__NR_statx, 5, "statx", 1, 0, 2,
                   AT_SYMLINK_NOFOLLOW, FOLLOW_UNLESS_FLAG, -ENOENT),
    PATH_HOOK(__NR_readlinkat, 4, "readlinkat", 1, 0, 0, -ENOENT),
    PATH_HOOK(__NR_mkdirat, 3, "mkdirat", 1, 0, 0, -EACCES),
    PATH_HOOK(__NR_unlinkat, 3, "unlinkat", 1, 0, 0, -ENOENT),
    PATH_HOOK(__NR_mknodat, 4, "mknodat", 1, 0, 0, -EACCES),
    PATH_HOOK(__NR_getxattr, 4, "getxattr", 0, -1, 1, -ENOENT),
    PATH_HOOK(__NR_lgetxattr, 4, "lgetxattr", 0, -1, 0, -ENOENT),
    PATH_HOOK(__NR_listxattr, 3, "listxattr", 0, -1, 1, -ENOENT),
    PATH_HOOK(__NR_llistxattr, 3, "llistxattr", 0, -1, 0, -ENOENT),
    PATH_HOOK(__NR_setxattr, 5, "setxattr", 0, -1, 1, -EACCES),
    PATH_HOOK(__NR_lsetxattr, 5, "lsetxattr", 0, -1, 0, -EACCES),
    PATH_HOOK(__NR_removexattr, 2, "removexattr", 0, -1, 1, -EACCES),
    PATH_HOOK(__NR_lremovexattr, 2, "lremovexattr", 0, -1, 0, -EACCES),
    PATH_HOOK(__NR_chdir, 1, "chdir", 0, -1, 1, -ENOENT),
    PATH_HOOK(__NR_fchmodat, 4, "fchmodat", 1, 0, 1, -ENOENT),
    PATH_HOOK_FLAG(__NR_fchownat, 5, "fchownat", 1, 0, 4,
                   AT_SYMLINK_NOFOLLOW, FOLLOW_UNLESS_FLAG, -ENOENT),
    PATH_HOOK_FLAG(__NR_utimensat, 4, "utimensat", 1, 0, 3,
                   AT_SYMLINK_NOFOLLOW, FOLLOW_UNLESS_FLAG, -ENOENT),
    PATH_HOOK(__NR_execve, 3, "execve", 0, -1, 1, -ENOENT),
    PATH_HOOK_FLAG(__NR_execveat, 5, "execveat", 1, 0, 4,
                   AT_SYMLINK_NOFOLLOW, FOLLOW_UNLESS_FLAG, -ENOENT),
    PATH_HOOK_FLAG(__NR_inotify_add_watch, 3, "inotify_add_watch", 1, -1, 2,
                   IN_DONT_FOLLOW, FOLLOW_UNLESS_FLAG, -ENOENT),
    PATH_HOOK_FLAG(__NR_name_to_handle_at, 5, "name_to_handle_at", 1, 0, 4,
                   AT_SYMLINK_FOLLOW, FOLLOW_IF_FLAG, -ENOENT),
    PATH_HOOK_SPECIAL(__NR_symlinkat, 3, before_symlinkat, "symlinkat"),
    PATH_HOOK_SPECIAL(__NR_renameat, 4, before_renameat, "renameat"),
    PATH_HOOK_SPECIAL(__NR_renameat2, 5, before_renameat2, "renameat2"),
    PATH_HOOK_SPECIAL(__NR_linkat, 5, before_linkat, "linkat"),
};

/* 通用 callback 的 udata 指向表项；特殊 callback 不需要。 */
static void *path_hook_udata(int i)
{
    return path_hooks[i].before == before_path_hook
               ? (void *)&path_hooks[i]
               : 0;
}


static unsigned int hide_dir_ctx_hash(const void *ctx)
{
    unsigned long v = (unsigned long)ctx;
    v ^= v >> 33;
    v *= 0xff51afd7ed558ccdUL;
    v ^= v >> 33;
    return (unsigned int)(v & (DIR_HASH_SIZE - 1));
}
static void hide_dir_ctx_copy_path(char *dst, const char *src)
{
    size_t len = hide_strlen(src);
    if (len >= PATH_BUF_LEN)
        len = PATH_BUF_LEN - 1;
    hide_memcpy(dst, src, len);
    dst[len] = '\0';
}
/*
 * readdir 上下文按需分配，不设置固定槽位。哈希桶只负责索引，
 * 冲突通过链表处理，因此并发数量只受内存限制。
 */
static int hide_dir_ctx_add(void *ctx, const char *path)
{
    unsigned long flags;
    unsigned int bucket;
    struct dir_ctx_entry *e;
    struct dir_ctx_entry *new_entry;
    if (!ctx || !path)
        return 0;
    bucket = hide_dir_ctx_hash(ctx);
    flags = kp_local_lock_irqsave(&g_dir_lock);
    for (e = g_dir_hash[bucket]; e; e = e->next) {
        if (e->ctx == ctx) {
            hide_dir_ctx_copy_path(e->path, path);
            kp_local_unlock_irqrestore(&g_dir_lock, flags);
            return 1;
        }
    }
    kp_local_unlock_irqrestore(&g_dir_lock, flags);

    /* vmalloc 可能睡眠，必须在自旋锁外分配。 */
    new_entry = (struct dir_ctx_entry *)g_vmalloc(sizeof(*new_entry));
    if (!new_entry)
        return 0;
    new_entry->ctx = ctx;
    new_entry->next = 0;
    hide_dir_ctx_copy_path(new_entry->path, path);

    flags = kp_local_lock_irqsave(&g_dir_lock);
    for (e = g_dir_hash[bucket]; e; e = e->next) {
        if (e->ctx == ctx) {
            hide_dir_ctx_copy_path(e->path, path);
            kp_local_unlock_irqrestore(&g_dir_lock, flags);
            g_vfree(new_entry);
            return 1;
        }
    }
    new_entry->next = g_dir_hash[bucket];
    g_dir_hash[bucket] = new_entry;
    g_dir_count++;
    kp_local_unlock_irqrestore(&g_dir_lock, flags);
    return 1;
}
/*
 * filldir 只在本线程的 iterate_dir 生命周期内调用。
 * 返回上下文指针后，调用者使用其 path/full 工作区，不再复制到栈上。
 */
static struct dir_ctx_entry *hide_dir_ctx_find(void *ctx)
{
    unsigned long flags;
    unsigned int bucket;
    struct dir_ctx_entry *e;
    struct dir_ctx_entry *found = 0;
    if (!ctx)
        return 0;
    bucket = hide_dir_ctx_hash(ctx);
    flags = kp_local_lock_irqsave(&g_dir_lock);
    for (e = g_dir_hash[bucket]; e; e = e->next) {
        if (e->ctx == ctx) {
            found = e;
            break;
        }
    }
    kp_local_unlock_irqrestore(&g_dir_lock, flags);
    return found;
}
static void hide_dir_ctx_remove(void *ctx)
{
    unsigned long flags;
    unsigned int bucket;
    struct dir_ctx_entry **link;
    struct dir_ctx_entry *victim = 0;
    if (!ctx)
        return;
    bucket = hide_dir_ctx_hash(ctx);
    flags = kp_local_lock_irqsave(&g_dir_lock);
    link = &g_dir_hash[bucket];
    while (*link) {
        if ((*link)->ctx == ctx) {
            victim = *link;
            *link = victim->next;
            g_dir_count--;
            break;
        }
        link = &(*link)->next;
    }
    kp_local_unlock_irqrestore(&g_dir_lock, flags);
    if (victim)
        g_vfree(victim);
}
static void hide_dir_ctx_clear(void)
{
    struct dir_ctx_entry *e;
    struct dir_ctx_entry *next;
    int i;
    for (i = 0; i < DIR_HASH_SIZE; i++) {
        e = g_dir_hash[i];
        g_dir_hash[i] = 0;
        while (e) {
            next = e->next;
            g_vfree(e);
            e = next;
        }
    }
    g_dir_count = 0;
}
static void before_filldir(hook_fargs8_t *args, void *udata)
{
    struct dir_ctx_entry *entry;
    const char *name;
    size_t plen;
    size_t nlen;
    (void)udata;
    if (!hide_hook_enter())
        return;
    if (!args || !hide_should_check())
        goto out;
    name = (const char *)args->arg1;
    nlen = (unsigned int)args->arg2;
    if (!name || !nlen || nlen >= PATH_BUF_LEN)
        goto out;
    entry = hide_dir_ctx_find((void *)args->arg0);
    if (!entry)
        goto out;
    plen = hide_strlen(entry->path);
    if (!hide_join_path(entry->path, plen, name, nlen,
                        entry->full, sizeof(entry->full)))
        goto out;
    if (hide_path_hidden_scratch(entry->full, entry->full)) {
        args->skip_origin = 1;
        args->ret = 0;
    }
out:
    hide_hook_leave();
}
static void before_iterate_dir(void *fargs, void *udata)
{
    hook_fargs8_t *args = (hook_fargs8_t *)fargs;
    char path[PATH_BUF_LEN];
    struct kp_file_prefix *fp;
    char *res;
    (void)udata;
    if (!args)
        return;
    if (!hide_hook_enter()) {
        args->local.data0 = 0;
        return;
    }
    args->local.data0 = HIDE_HOOK_LOCAL_MAGIC;
    if (!hide_should_check() || !g_d_path)
        return;
    fp = (struct kp_file_prefix *)args->arg0;
    if (!fp)
        return;
    res = g_d_path(&fp->f_path, path, sizeof(path));
    if (!res || IS_ERR(res))
        return;
    if (hide_path_hidden_scratch(res, path)) {
        args->skip_origin = 1;
        args->ret = (uint64_t)-ENOENT;
        return;
    }
    hide_dir_ctx_add((void *)args->arg1, res);
}
static void after_iterate_dir(void *fargs, void *udata)
{
    hook_fargs8_t *args = (hook_fargs8_t *)fargs;
    (void)udata;
    if (!args || args->local.data0 != HIDE_HOOK_LOCAL_MAGIC)
        return;
    hide_dir_ctx_remove((void *)args->arg1);
    args->local.data0 = 0;
    hide_hook_leave();
}
static int hide_vfs_path_hidden(const struct kp_path *path)
{
    char buf[PATH_BUF_LEN];
    char *res;
    if (!path || !g_d_path)
        return 0;
    res = g_d_path(path, buf, sizeof(buf));
    if (!res || IS_ERR(res))
        return 0;
    return hide_path_hidden_scratch(res, buf);
}
static int hide_vfs_dentry_hidden(const void *dentry)
{
    char buf[PATH_BUF_LEN];
    char *res;
    if (!dentry || !g_dentry_path_raw)
        return 0;
    res = g_dentry_path_raw((struct dentry *)dentry, buf, sizeof(buf));
    if (!res || IS_ERR(res))
        return 0;
    return hide_path_hidden_scratch(res, buf);
}
enum vfs_hook_kind {
    VFS_PATH,
    VFS_DENTRY,
    VFS_RENAME,
    VFS_LINK,
};
struct vfs_hook_desc {
    const char *name;
    int narg;
    int kind;
    int arg;
    int arg2;
    int err;
};
static const struct vfs_hook_desc vfs_hooks[] = {
    { "may_open",             3, VFS_PATH,   0, 0, -ENOENT },
    { "vfs_open",             2, VFS_PATH,   0, 0, -ENOENT },
    /* vfs_getattr 会调用 nosec，只 hook nosec 一次。 */
    { "vfs_getattr_nosec",    4, VFS_PATH,   0, 0, -ENOENT },
    { "vfs_readlink",         3, VFS_DENTRY, 0, 0, -ENOENT },
    { "vfs_statfs",           2, VFS_PATH,   0, 0, -ENOENT },
    { "vfs_unlink",           3, VFS_DENTRY, 1, 0, -ENOENT },
    { "vfs_rmdir",            2, VFS_DENTRY, 1, 0, -ENOENT },
    { "vfs_mkdir",            3, VFS_DENTRY, 1, 0, -EACCES },
    { "vfs_mknod",            4, VFS_DENTRY, 1, 0, -EACCES },
    { "vfs_rename",           6, VFS_RENAME, 1, 3, 0 },
    { "vfs_link",             4, VFS_LINK,   0, 2, 0 },
    { "vfs_symlink",          3, VFS_DENTRY, 1, 0, -EACCES },
    { "vfs_setxattr",         5, VFS_DENTRY, 0, 0, -EACCES },
    { "vfs_getxattr",         4, VFS_DENTRY, 0, 0, -ENOENT },
    { "vfs_listxattr",        3, VFS_DENTRY, 0, 0, -ENOENT },
    { "vfs_removexattr",      2, VFS_DENTRY, 0, 0, -EACCES },
    { "vfs_truncate",         2, VFS_PATH,   0, 0, -ENOENT },
    { "notify_change",        3, VFS_DENTRY, 0, 0, -ENOENT },
};
#define VFS_HOOK_COUNT (sizeof(vfs_hooks) / sizeof(vfs_hooks[0]))
static unsigned long g_vfs_addrs[VFS_HOOK_COUNT];
static int g_vfs_installed[VFS_HOOK_COUNT];
static unsigned long g_iterate_addr;
static int g_iterate_installed;
static void before_vfs(void *fargs, void *udata)
{
    const struct vfs_hook_desc *h = udata;
    hook_fargs8_t *args = (hook_fargs8_t *)fargs;
    int hidden = 0;
    int err = h->err;
    if (!hide_hook_enter())
        return;
    if (!args || !hide_should_check()) {
        hide_hook_leave();
        return;
    }
    switch (h->kind) {
    case VFS_PATH:
        hidden = hide_vfs_path_hidden((const struct kp_path *)args->args[h->arg]);
        break;
    case VFS_DENTRY:
        hidden = hide_vfs_dentry_hidden((const void *)args->args[h->arg]);
        break;
    case VFS_RENAME:
        if (hide_vfs_dentry_hidden((const void *)args->args[h->arg])) {
            hidden = 1;
            err = -ENOENT;
        } else if (hide_vfs_dentry_hidden(
                       (const void *)args->args[h->arg2])) {
            hidden = 1;
            err = -EACCES;
        }
        break;
    case VFS_LINK:
        if (hide_vfs_dentry_hidden((const void *)args->args[h->arg])) {
            hidden = 1;
            err = -ENOENT;
        } else if (hide_vfs_dentry_hidden(
                       (const void *)args->args[h->arg2])) {
            hidden = 1;
            err = -EACCES;
        }
        break;
    default:
        break;
    }
    if (hidden)
        hide_deny_fargs(fargs, err);
    hide_hook_leave();
}
static unsigned long g_filldir_addrs[2];
static void install_syscall(int nr, int narg, void *before, void *udata,
                            const char *name)
{
    hook_err_t err = hook_syscalln(nr, narg, before, 0, udata);
    if (err)
        pr_err("HidePath: hook %s failed: %d\n", name, err);
    else {
        g_syscall_hook_count++;
        pr_info("HidePath: hooked %s\n", name);
    }
}
static void install_path_hooks(void)
{
    int i;
    for (i = 0; i < (int)(sizeof(path_hooks) / sizeof(path_hooks[0])); i++)
        install_syscall(path_hooks[i].nr, path_hooks[i].narg,
                        path_hooks[i].before, path_hook_udata(i),
                        path_hooks[i].name);
}
static void install_filldir_symbol(const char *name)
{
    unsigned long addr;
    hook_err_t err;
    if (!kallsyms_lookup_name ||
        g_filldir_count >= (int)(sizeof(g_filldir_addrs) /
                                 sizeof(g_filldir_addrs[0])))
        return;
    addr = kallsyms_lookup_name(name);
    if (!addr) {
        pr_warn("HidePath: %s not found\n", name);
        return;
    }
    err = hook_wrap((void *)addr, 6, before_filldir, 0, 0);
    if (err) {
        pr_err("HidePath: hook %s failed: %d\n", name, err);
        return;
    }
    g_filldir_addrs[g_filldir_count++] = addr;
    pr_info("HidePath: hooked %s\n", name);
}
static void install_filldir_hooks(void)
{
    install_filldir_symbol("filldir64");
    install_filldir_symbol("filldir");
}
static void install_vfs_hook(const struct vfs_hook_desc *h)
{
    unsigned long addr;
    hook_err_t err;
    int i;
    if (!kallsyms_lookup_name)
        return;
    addr = kallsyms_lookup_name(h->name);
    if (!addr) {
        pr_warn("HidePath: %s not found\n", h->name);
        return;
    }
    for (i = 0; i < (int)VFS_HOOK_COUNT; i++) {
        if (&vfs_hooks[i] == h)
            break;
    }
    if (i >= (int)VFS_HOOK_COUNT)
        return;
    err = hook_wrap((void *)addr, h->narg, before_vfs, 0, (void *)h);
    if (err) {
        pr_err("HidePath: hook %s failed: %d\n", h->name, err);
        return;
    }
    g_vfs_addrs[i] = addr;
    g_vfs_installed[i] = 1;
    g_vfs_hook_count++;
    pr_info("HidePath: hooked %s\n", h->name);
}
static void install_iterate_hooks(void)
{
    unsigned long addr;
    hook_err_t err;
    if (!kallsyms_lookup_name)
        return;
    addr = kallsyms_lookup_name("iterate_dir");
    if (!addr) {
        pr_warn("HidePath: iterate_dir not found\n");
        return;
    }
    err = hook_wrap((void *)addr, 2, before_iterate_dir, after_iterate_dir, 0);
    if (err) {
        pr_err("HidePath: hook iterate_dir failed: %d\n", err);
        return;
    }
    g_iterate_addr = addr;
    g_iterate_installed = 1;
    g_vfs_hook_count++;
    pr_info("HidePath: hooked iterate_dir\n");
}
static int hide_has_vfs_path_hook(void)
{
    int i;
    for (i = 0; i < (int)VFS_HOOK_COUNT; i++) {
        if (g_vfs_installed[i])
            return 1;
    }
    return 0;
}
static int init_symbols(void)
{
    if (!kallsyms_lookup_name) {
        pr_err("HidePath: kallsyms_lookup_name unavailable\n");
        return -ENOSYS;
    }
    g_raw_spin_lock_irqsave = (raw_spin_lock_irqsave_fn)
        kallsyms_lookup_name("_raw_spin_lock_irqsave");
    g_raw_spin_unlock_irqrestore = (raw_spin_unlock_irqrestore_fn)
        kallsyms_lookup_name("_raw_spin_unlock_irqrestore");
    g_vmalloc = (vmalloc_fn)kallsyms_lookup_name("vmalloc");
    g_vfree = (vfree_fn)kallsyms_lookup_name("vfree");
    g_msleep = (msleep_fn)kallsyms_lookup_name("msleep");
    g_user_path_at_empty = (user_path_at_empty_fn)
        kallsyms_lookup_name("user_path_at_empty");
    g_kern_path = (kern_path_fn)kallsyms_lookup_name("kern_path");
    g_d_path = (d_path_fn)kallsyms_lookup_name("d_path");
    g_path_put = (path_put_fn)kallsyms_lookup_name("path_put");
    g_dentry_path_raw = (dentry_path_raw_fn)
        kallsyms_lookup_name("dentry_path_raw");
    if (!g_raw_spin_lock_irqsave || !g_raw_spin_unlock_irqrestore ||
        !g_vmalloc || !g_vfree) {
        pr_err("HidePath: required core symbols missing\n");
        return -ENOSYS;
    }
    if (!g_user_path_at_empty || !g_d_path || !g_path_put)
        pr_warn("HidePath: syscall path resolver incomplete\n");
    if (!g_kern_path)
        pr_warn("HidePath: kern_path missing, relative symlink barriers limited\n");
    if (!g_dentry_path_raw)
        pr_warn("HidePath: dentry_path_raw missing, dentry VFS hooks limited\n");
    return 0;
}
static int hide_buf_append(struct hide_buf *b, const char *s, size_t n)
{
    size_t need;
    size_t cap;
    char *new_data;
    if (!b || !s)
        return -EINVAL;
    if (!n)
        return 0;
    if (b->len > (size_t)-1 - n - 1)
        return -ENOMEM;
    need = b->len + n + 1;
    if (!b->data || need > b->cap) {
        cap = b->cap ? b->cap : 256;
        while (cap < need) {
            if (cap > (size_t)-1 / 2) {
                cap = need;
                break;
            }
            cap *= 2;
        }
        new_data = (char *)g_vmalloc(cap);
        if (!new_data)
            return -ENOMEM;
        if (b->data && b->len)
            hide_memcpy(new_data, b->data, b->len);
        if (b->data)
            g_vfree(b->data);
        b->data = new_data;
        b->cap = cap;
    }
    if (!b->data)
        return -ENOMEM;
    hide_memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}
static int hide_buf_append_str(struct hide_buf *b, const char *s)
{
    return hide_buf_append(b, s, hide_strlen(s));
}
static int hide_buf_append_uint(struct hide_buf *b, unsigned int v)
{
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%u", v);
    if (n <= 0 || n >= (int)sizeof(tmp))
        return -EINVAL;
    return hide_buf_append(b, tmp, (size_t)n);
}
static int hide_buf_append_uid(struct hide_buf *b, uid_t uid)
{
    if (uid == HIDE_CALLER_ALL)
        return hide_buf_append_str(b, "*");
    return hide_buf_append_uint(b, (unsigned)uid);
}
static void hide_buf_free(struct hide_buf *b)
{
    if (!b)
        return;
    if (b->data)
        g_vfree(b->data);
    b->data = 0;
    b->len = 0;
    b->cap = 0;
}
static int hide_parse_caller(const char **pp, uid_t *out)
{
    const char *p = hide_skip_space(*pp);
    unsigned long v = 0;
    if (*p == '*') {
        *out = HIDE_CALLER_ALL;
        *pp = p + 1;
        return 1;
    }
    if (*p < '0' || *p > '9')
        return 0;
    while (*p >= '0' && *p <= '9') {
        unsigned long digit = (unsigned long)(*p - '0');
        if (v > (0xffffffffUL - digit) / 10)
            return 0;
        v = v * 10 + digit;
        p++;
    }
    if (v < 10000)
        return 0;
    *out = (uid_t)v;
    *pp = p;
    return 1;
}
static const char *hide_trim_end(const char *start, const char *end)
{
    while (end > start && hide_is_space(end[-1]))
        end--;
    return end;
}
static int hide_cmd_is(const char *args, const char *cmd)
{
    size_t n = hide_strlen(cmd);
    return hide_prefix_eq(args, cmd, n) &&
           (args[n] == '\0' || hide_is_space(args[n]));
}
static int hide_copy_span(const char *start, const char *end,
                          char *out, size_t size)
{
    size_t len = (size_t)(end - start);
    if (!len || len >= size)
        return -EINVAL;
    hide_memcpy(out, start, len);
    out[len] = '\0';
    return 0;
}
static int hide_parse_add(const char *args, uid_t *caller, char *path,
                          size_t size, const char **err)
{
    const char *p = hide_skip_space(args + 3);
    const char *end;
    const char *path_start;
    if (!hide_parse_caller(&p, caller)) {
        *err = "error: invalid caller\n";
        return -EINVAL;
    }
    path_start = hide_skip_space(p);
    end = path_start + hide_strlen(path_start);
    end = hide_trim_end(path_start, end);
    if (end <= path_start) {
        *err = "error: missing path\n";
        return -EINVAL;
    }
    if (hide_copy_span(path_start, end, path, size)) {
        *err = "error: invalid path\n";
        return -EINVAL;
    }
    return 0;
}
static long __attribute__((noinline))
hide_cmd_impl(const char *args, struct hide_buf *out)
{
    unsigned long flags;
    if (!args || !args[0])
        return hide_buf_append_str(out, "usage: add|del|rest|status|list\n");
#define APPEND_STR(s)                                                         \
    do {                                                                      \
        int _e = hide_buf_append_str(out, (s));                               \
        if (_e)                                                               \
            return _e;                                                        \
    } while (0)
#define APPEND_UINT(v)                                                        \
    do {                                                                      \
        int _e = hide_buf_append_uint(out, (unsigned int)(v));                \
        if (_e)                                                               \
            return _e;                                                        \
    } while (0)
#define APPEND_UID(v)                                                         \
    do {                                                                      \
        int _e = hide_buf_append_uid(out, (uid_t)(v));                        \
        if (_e)                                                               \
            return _e;                                                        \
    } while (0)

    if (hide_cmd_is(args, "add")) {
        uid_t caller;
        char *path;
        const char *err;
        int ret;
        int rc;
        path = (char *)g_vmalloc(PATH_BUF_LEN);
        if (!path)
            return hide_buf_append_str(out, "error: no memory\n");
        if (hide_parse_add(args, &caller, path, PATH_BUF_LEN, &err)) {
            rc = hide_buf_append_str(out, err);
            g_vfree(path);
            return rc;
        }
        ret = hide_rule_add(path, caller);
        g_vfree(path);
        if (ret == -ENOMEM)
            return hide_buf_append_str(out, "error: no memory\n");
        if (ret == -EPERM)
            return hide_buf_append_str(out, "error: root path not allowed\n");
        if (ret)
            return hide_buf_append_str(out, "error: invalid path\n");
        return hide_buf_append_str(out, "OK\n");
    }
    if (hide_cmd_is(args, "del")) {
        const char *p = hide_skip_space(args + 3);
        const char *path;
        const char *end;
        uid_t caller;
        char *path_buf;
        int rc;
        if (!*p) {
            hide_rule_clear(0, 1);
            return hide_buf_append_str(out, "OK\n");
        }
        if (!hide_parse_caller(&p, &caller))
            return hide_buf_append_str(out, "error: invalid caller\n");
        path = hide_skip_space(p);
        end = path + hide_strlen(path);
        end = hide_trim_end(path, end);
        if (end <= path) {
            hide_rule_clear(caller, 0);
            return hide_buf_append_str(out, "OK\n");
        }
        path_buf = (char *)g_vmalloc(PATH_BUF_LEN);
        if (!path_buf)
            return hide_buf_append_str(out, "error: no memory\n");
        if (hide_copy_span(path, end, path_buf, PATH_BUF_LEN)) {
            g_vfree(path_buf);
            return hide_buf_append_str(out, "error: invalid path\n");
        }
        rc = hide_rule_del(path_buf, caller);
        g_vfree(path_buf);
        if (rc == -ENOMEM)
            return hide_buf_append_str(out, "error: no memory\n");
        if (rc == -EINVAL)
            return hide_buf_append_str(out, "error: invalid path\n");
        return hide_buf_append_str(out, "OK\n");
    }
    if (hide_cmd_is(args, "rest")) {
        const char *p = hide_skip_space(args + 4);
        int ret;
        if (*p)
            return hide_buf_append_str(out, "error: trailing data\n");
        ret = hide_presets_install();
        if (ret == -ENOMEM)
            return hide_buf_append_str(out, "error: no memory\n");
        if (ret)
            return hide_buf_append_str(out, "error: invalid preset\n");
        return hide_buf_append_str(out, "OK\n");
    }
    if (hide_streq(args, "status")) {
        int rules;
        int i;
        int syscall_hook_count = g_syscall_hook_count;
        int vfs_hook_count = g_vfs_hook_count;
        int filldir_hook_count = g_filldir_count;
        int readdir_active;
        flags = kp_local_lock_irqsave(&g_rule_lock);
        rules = g_rule_count;
        kp_local_unlock_irqrestore(&g_rule_lock, flags);
        flags = kp_local_lock_irqsave(&g_dir_lock);
        readdir_active = g_dir_count;
        kp_local_unlock_irqrestore(&g_dir_lock, flags);
        APPEND_STR("rules: ");
        APPEND_UINT(rules);
        APPEND_STR("\nself_hide: ");
        APPEND_STR(HIDE_PROC_PATH);
        APPEND_STR("\npresets:");
        for (i = 0; i < (int)(sizeof(g_presets) / sizeof(g_presets[0])); i++) {
            APPEND_STR(" ");
            APPEND_STR(g_presets[i]);
        }
        APPEND_STR("\nsyscall_hooks: ");
        APPEND_UINT(syscall_hook_count);
        APPEND_STR("\nvfs_hooks: ");
        APPEND_UINT(vfs_hook_count);
        APPEND_STR("\nfilldir_hooks: ");
        APPEND_UINT(filldir_hook_count);
        APPEND_STR("\nreaddir_ctx: dynamic\nreaddir_active: ");
        APPEND_UINT(readdir_active);
        APPEND_STR("\nuid_policy: allow < 10000\n");
        return 0;
    }
    if (hide_cmd_is(args, "list")) {
        const char *p = hide_skip_space(args + 4);
        uid_t caller = HIDE_CALLER_ALL;
        int filter_all = 1;
        if (*p) {
            if (!hide_parse_caller(&p, &caller))
                return hide_buf_append_str(out, "error: invalid caller\n");
            p = hide_skip_space(p);
            if (*p)
                return hide_buf_append_str(out, "error: trailing data\n");
            filter_all = 0;
        }
        {
            char rpath[PATH_BUF_LEN];
            struct hide_rule *r;

            flags = kp_local_lock_irqsave(&g_rule_lock);
            r = g_used_head;
            kp_local_unlock_irqrestore(&g_rule_lock, flags);
            while (r) {
                uid_t rcaller;
                int used = 0;
                struct hide_rule *next;
                int match;

                flags = kp_local_lock_irqsave(&g_rule_lock);
                next = r->next_used;
                if (filter_all)
                    match = 1;
                else if (caller == HIDE_CALLER_ALL)
                    match = (r->caller == HIDE_CALLER_ALL);
                else
                    match = (r->caller == caller ||
                             r->caller == HIDE_CALLER_ALL);
                if (r->used && match) {
                    size_t rlen = hide_strlen(r->path);
                    if (rlen >= sizeof(rpath))
                        rlen = sizeof(rpath) - 1;
                    rcaller = r->caller;
                    hide_memcpy(rpath, r->path, rlen);
                    rpath[rlen] = '\0';
                    used = 1;
                }
                kp_local_unlock_irqrestore(&g_rule_lock, flags);
                r = next;
                if (!used)
                    continue;
                APPEND_UID(rcaller);
                APPEND_STR(" ");
                APPEND_STR(rpath);
                APPEND_STR("\n");
            }
        }
        return 0;
    }
#undef APPEND_STR
#undef APPEND_UINT
#undef APPEND_UID
    return hide_buf_append_str(out, "error: unknown command\n");
}
static long hide_cmd_exec(const char *args, struct hide_buf *out)
{
    long ret;
    if (!hide_hook_enter())
        return hide_buf_append_str(out, "error: unloading\n");
    if (!hide_cmd_try_begin()) {
        hide_hook_leave();
        return hide_buf_append_str(out, "error: busy\n");
    }
    ret = hide_cmd_impl(args, out);
    hide_cmd_end();
    hide_hook_leave();
    return ret;
}
static long hide_ctl0(const char *args, char __user *out_msg, int outlen)
{
    struct hide_buf out = {0};
    const char *data;
    size_t len;
    int n;
    long ret;
    if (!args || !out_msg || outlen <= 0)
        return -EINVAL;
    ret = hide_cmd_exec(args, &out);
    if (ret < 0) {
        hide_buf_free(&out);
        return ret;
    }
    data = out.data ? out.data : "";
    len = out.data ? out.len : 0;
    n = len < (size_t)outlen ? (int)len : outlen - 1;
    if (n > 0 && compat_copy_to_user(out_msg, data, n) != n)
        ret = -EFAULT;
    if (ret == 0 && compat_copy_to_user(out_msg + n, "", 1) != 1)
        ret = -EFAULT;
    hide_buf_free(&out);
    return ret;
}
static void hide_proc_store_out(struct hide_buf *out)
{
    unsigned long flags;
    char *old_out;
    if (!out)
        return;
    flags = kp_local_lock_irqsave(&g_proc_lock);
    old_out = g_proc_out;
    g_proc_out = out->data;
    g_proc_out_len = out->len;
    g_proc_out_pos = 0;
    out->data = 0;
    out->len = 0;
    out->cap = 0;
    kp_local_unlock_irqrestore(&g_proc_lock, flags);
    if (old_out)
        g_vfree(old_out);
}
static long hide_proc_read(void *file, char __user *buf, unsigned long count,
                           loff_t *ppos)
{
    char tmp[4096]; /* 单次 read 的临时块，不是输出总长度上限 */
    unsigned long flags;
    size_t n = 0;
    (void)file;
    (void)ppos;
    if (current_uid() != 0)
        return -EPERM;
    if (!hide_proc_enter())
        return -ENODEV;
    flags = kp_local_lock_irqsave(&g_proc_lock);
    if (g_proc_out && g_proc_out_pos < g_proc_out_len) {
        n = g_proc_out_len - g_proc_out_pos;
        if (n > count)
            n = (size_t)count;
        if (n > sizeof(tmp))
            n = sizeof(tmp);
        hide_memcpy(tmp, g_proc_out + g_proc_out_pos, n);
        g_proc_out_pos += n;
        if (g_proc_out_pos >= g_proc_out_len) {
            g_proc_out_len = 0;
            g_proc_out_pos = 0;
        }
    }
    kp_local_unlock_irqrestore(&g_proc_lock, flags);
    hide_proc_leave();
    if (n == 0)
        return 0;
    {
        int copied = compat_copy_to_user(buf, tmp, (int)n);
        return copied > 0 ? copied : -EFAULT;
    }
}
static long hide_proc_write(void *file, const char __user *buf,
                            unsigned long count, loff_t *ppos)
{
    char *cmd;
    struct hide_buf out;
    long n;
    size_t len;
    (void)file;
    (void)ppos;
    if (current_uid() != 0)
        return -EPERM;
    if (count == 0)
        return 0;
    if (count > HIDE_MAX_RW_COUNT)
        return -EINVAL;
    if (!hide_proc_enter())
        return -ENODEV;
    cmd = (char *)g_vmalloc(count + 1);
    if (!cmd) {
        hide_proc_leave();
        return -ENOMEM;
    }
    n = compat_strncpy_from_user(cmd, buf, (long)count);
    if (n <= 0) {
        g_vfree(cmd);
        hide_proc_leave();
        return -EFAULT;
    }
    cmd[count] = '\0';
    len = hide_strlen(cmd);
    while (len > 0 && hide_is_space(cmd[len - 1]))
        cmd[--len] = '\0';
    out.data = 0;
    out.len = 0;
    out.cap = 0;
    hide_cmd_exec(cmd, &out);
    hide_proc_store_out(&out);
    hide_buf_free(&out);
    g_vfree(cmd);
    hide_proc_leave();
    return (long)count;
}
static int hide_proc_init(void)
{
    g_proc_create = (proc_create_fn)kallsyms_lookup_name("proc_create");
    g_proc_remove = (remove_proc_entry_fn)
        kallsyms_lookup_name("remove_proc_entry");
    if (!g_proc_create || !g_proc_remove) {
        pr_err("HidePath: procfs symbols missing\n");
        return -ENOSYS;
    }
    hide_proc_fops.read = hide_proc_read;
    hide_proc_fops.write = hide_proc_write;
    g_proc_entry = g_proc_create(HIDE_PROC_NAME, 0600, 0, &hide_proc_fops);
    if (!g_proc_entry) {
        pr_err("HidePath: create %s failed\n", HIDE_PROC_PATH);
        return -ENOSYS;
    }
    pr_info("HidePath: %s ready\n", HIDE_PROC_PATH);
    return 0;
}
static void hide_proc_exit(void)
{
    unsigned long flags;
    flags = kp_local_lock_irqsave(&g_proc_lock);
    g_proc_stopping = 1;
    kp_local_unlock_irqrestore(&g_proc_lock, flags);
    if (g_proc_entry && g_proc_remove) {
        g_proc_remove(HIDE_PROC_NAME, 0);
        g_proc_entry = 0;
    }
    for (;;) {
        flags = kp_local_lock_irqsave(&g_proc_lock);
        int active = g_proc_active;
        kp_local_unlock_irqrestore(&g_proc_lock, flags);
        if (!active)
            break;
        if (g_msleep) {
            g_msleep(10);
        } else {
            int spin;
            for (spin = 0; spin < 100000; spin++)
                asm volatile("yield" ::: "memory");
        }
    }
    {
        char *old_out;
        flags = kp_local_lock_irqsave(&g_proc_lock);
        old_out = g_proc_out;
        g_proc_out = 0;
        g_proc_out_len = 0;
        g_proc_out_pos = 0;
        kp_local_unlock_irqrestore(&g_proc_lock, flags);
        if (old_out)
            g_vfree(old_out);
    }
}
static long hide_init(const char *args, const char *event, void *__user reserved)
{
    int i;
    (void)args;
    (void)event;
    (void)reserved;
    pr_info("HidePath: init, kpver=0x%x\n", kpver);
    g_rule_lock.lock = 0;
    g_dir_lock.lock = 0;
    memset(g_rule_hash, 0, sizeof(g_rule_hash));
    g_used_head = 0;
    g_used_tail = 0;
    g_rule_count = 0;
    g_core_ready = 0;
    g_active_hooks = 0;
    g_self_hide = 0;
    g_stopping = 0;
    g_cmd_busy = 0;
    g_syscall_hook_count = 0;
    g_vfs_hook_count = 0;
    g_filldir_count = 0;
    g_iterate_installed = 0;
    g_iterate_addr = 0;
    memset(g_vfs_installed, 0, sizeof(g_vfs_installed));
    g_proc_create = 0;
    g_proc_remove = 0;
    g_proc_entry = 0;
    g_proc_out = 0;
    g_proc_out_len = 0;
    g_proc_out_pos = 0;
    g_proc_active = 0;
    g_proc_stopping = 0;
    g_proc_lock.lock = 0;
    memset(g_dir_hash, 0, sizeof(g_dir_hash));
    g_dir_count = 0;
    if (init_symbols())
        return -ENOSYS;
    g_core_ready = 1;
    /* 默认隐藏自身入口；仅对 UID >= 10000 生效，且不受 del 命令影响。 */
    g_self_hide = 1;
    /* 预设规则等同启动时执行 add，可由 del 删除、rest 恢复。 */
    if (hide_presets_install()) {
        pr_err("HidePath: install presets failed\n");
        return -ENOMEM;
    }
    if (hide_proc_init())
        return -ENOSYS;
    install_path_hooks();
    install_filldir_hooks();
    for (i = 0; i < (int)VFS_HOOK_COUNT; i++)
        install_vfs_hook(&vfs_hooks[i]);
    install_iterate_hooks();
    if (g_filldir_count <= 0 || !g_iterate_installed ||
        (g_syscall_hook_count <= 0 && !hide_has_vfs_path_hook())) {
        pr_err("HidePath: essential hooks missing (syscall=%d vfs=%d filldir=%d iterate=%d)\n",
               g_syscall_hook_count, g_vfs_hook_count, g_filldir_count,
               g_iterate_installed);
        return -ENOSYS;
    }
    pr_info("HidePath: loaded, syscall=%d vfs=%d filldir=%d\n",
            g_syscall_hook_count, g_vfs_hook_count, g_filldir_count);
    return 0;
}
static long hide_exit(void *__user reserved)
{
    int i;
    (void)reserved;
    pr_info("HidePath: unloading\n");
    /* init 失败时 KernelPatch 也会调用 exit。 */
    if (!g_core_ready) {
        hide_proc_exit();
        g_self_hide = 0;
        pr_info("HidePath: unloaded (partial init)\n");
        return 0;
    }
    /* 先移除用户入口，等待在途 procfs 回调退出。 */
    hide_proc_exit();
    /* 再停止隐藏，等待在途回调退出，再释放规则表。 */
    {
        unsigned long flags = kp_local_lock_irqsave(&g_rule_lock);
        g_stopping = 1;
        g_self_hide = 0;
        kp_local_unlock_irqrestore(&g_rule_lock, flags);
    }
    hide_rule_clear(HIDE_CALLER_ALL, 1);
    for (;;) {
        unsigned long flags = kp_local_lock_irqsave(&g_rule_lock);
        int active = g_active_hooks;
        kp_local_unlock_irqrestore(&g_rule_lock, flags);
        if (!active)
            break;
        if (g_msleep) {
            g_msleep(10);
        } else {
            int spin;
            for (spin = 0; spin < 100000; spin++)
                asm volatile("yield" ::: "memory");
        }
    }
    for (i = 0; i < (int)(sizeof(path_hooks) / sizeof(path_hooks[0])); i++)
        unhook_syscalln(path_hooks[i].nr, path_hooks[i].before, 0);
    /* 保留 hook chain，只移除 callback（remove=0）。 */
    for (i = 0; i < g_filldir_count; i++)
        hook_unwrap_remove((void *)g_filldir_addrs[i], before_filldir, 0, 0);
    g_filldir_count = 0;
    for (i = 0; i < (int)VFS_HOOK_COUNT; i++) {
        if (g_vfs_installed[i]) {
            hook_unwrap_remove((void *)g_vfs_addrs[i], before_vfs, 0, 0);
            g_vfs_installed[i] = 0;
        }
    }
    if (g_iterate_installed) {
        hook_unwrap_remove((void *)g_iterate_addr,
                           before_iterate_dir, after_iterate_dir, 0);
        g_iterate_installed = 0;
        g_iterate_addr = 0;
    }
    hide_dir_ctx_clear();
    g_core_ready = 0;
    g_rule_count = 0;
    pr_info("HidePath: unloaded\n");
    return 0;
}
KPM_INIT(hide_init);
KPM_CTL0(hide_ctl0);
KPM_EXIT(hide_exit);
