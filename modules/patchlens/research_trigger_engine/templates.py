"""Read-only C99 diagnostic probe templates for Android filesystems (Defensive-Only)."""
from types import MappingProxyType

# A second implementation of the same profile, not a seventh metrics class.
VOLD_METADATA_ONLY = """#define _GNU_SOURCE 1
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#define AUDIT_TARGET "/data/local/tmp/audit/vold_mount_check"
#define MAX_ITERS 1

int main(void) {
    alarm(10);
    int fd = open(AUDIT_TARGET, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 1;
    struct stat meta;
    struct statfs fs;
    int failed = fstat(fd, &meta) != 0 || fstatfs(fd, &fs) != 0;
    return close(fd) != 0 || failed;
}
"""

TEMPLATES = MappingProxyType({
    "ext4_journal_metadata_probe": """#define _GNU_SOURCE 1
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#define AUDIT_TARGET "/data/local/tmp/audit/ext4_journal_sample.img"
#define MAX_ITERS 8

int main(void) {
    alarm(10);
    int fd = open(AUDIT_TARGET, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 1;
    struct stat meta;
    struct statfs fs;
    if (fstat(fd, &meta) != 0 || fstatfs(fd, &fs) != 0) {
        close(fd);
        return 1;
    }
    printf("probe=ext4 size=%lld bsize=%lld f_type=%lx\\n",
           (long long)meta.st_size, (long long)fs.f_bsize, (unsigned long)fs.f_type);
    unsigned char buf[128];
    for (int i = 0; i < MAX_ITERS; ++i) {
        ssize_t n = pread(fd, buf, sizeof(buf), (off_t)(1024 + i * 64));
        if (n <= 0) break;
    }
    return close(fd) == 0 ? 0 : 1;
}
""",
    "f2fs_checkpoint_extent_probe": """#define _GNU_SOURCE 1
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#define AUDIT_TARGET "/data/local/tmp/audit/f2fs_checkpoint_sample.img"
#define MAX_ITERS 12

int main(void) {
    alarm(10);
    int fd = open(AUDIT_TARGET, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 1;
    struct stat meta;
    if (fstat(fd, &meta) != 0) {
        close(fd);
        return 1;
    }
    printf("probe=f2fs ino=%lu size=%lld\\n",
           (unsigned long)meta.st_ino, (long long)meta.st_size);
    unsigned char node_hdr[64];
    for (int i = 0; i < MAX_ITERS; ++i) {
        ssize_t n = pread(fd, node_hdr, sizeof(node_hdr), (off_t)(i * 4096));
        if (n <= 0) break;
    }
    return close(fd) == 0 ? 0 : 1;
}
""",
    "erofs_ro_image_probe": """#define _GNU_SOURCE 1
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#define AUDIT_TARGET "/data/local/tmp/audit/erofs_ro_sample.img"
#define MAX_ITERS 6

int main(void) {
    alarm(10);
    int fd = open(AUDIT_TARGET, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 1;
    struct statfs fs;
    if (fstatfs(fd, &fs) != 0) {
        close(fd);
        return 1;
    }
    printf("probe=erofs f_type=%lx blocks=%llu\\n",
           (unsigned long)fs.f_type, (unsigned long long)fs.f_blocks);
    unsigned char blk[128];
    for (int i = 0; i < MAX_ITERS; ++i) {
        ssize_t n = pread(fd, blk, sizeof(blk), (off_t)(1024 + i * 128));
        if (n <= 0) break;
    }
    return close(fd) == 0 ? 0 : 1;
}
""",
    "vold_mount_policy_probe": """#define _GNU_SOURCE 1
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define AUDIT_DIR "/data/local/tmp/audit/vold_mount_check"
#define MAX_ITERS 4

int main(void) {
    alarm(10);
    struct stat st;
    for (int i = 0; i < MAX_ITERS; ++i) {
        pid_t pid = fork();
        if (pid == 0) {
            if (chdir(AUDIT_DIR) == 0) {
                char *const argv[] = {"/system/bin/true", NULL};
                char *const envp[] = {NULL};
                execve("/system/bin/true", argv, envp);
            }
            _exit(0);
        } else if (pid > 0) {
            int fd = open(AUDIT_DIR, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
            if (fd >= 0) {
                (void)fstat(fd, &st);
                close(fd);
            }
            int status = 0;
            (void)waitpid(pid, &status, 0);
        }
    }
    printf("probe=vold iterations=%d\\n", MAX_ITERS);
    return 0;
}
""",
    "vfs_boundary_probe": """#define _GNU_SOURCE 1
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#define AUDIT_TARGET "/data/local/tmp/audit/vfs_boundary_sample"
#define MAX_ITERS 6

int main(void) {
    alarm(10);
    int fd = open(AUDIT_TARGET, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 1;
    struct stat meta;
    if (fstat(fd, &meta) != 0) {
        close(fd);
        return 1;
    }
    printf("probe=vfs mode=%03o nlink=%llu\\n",
           (unsigned)(meta.st_mode & 0777), (unsigned long long)meta.st_nlink);
    unsigned char sample[32];
    for (int i = 0; i < MAX_ITERS; ++i) {
        ssize_t n = pread(fd, sample, sizeof(sample), (off_t)(i * 32));
        if (n <= 0) break;
    }
    return close(fd) == 0 ? 0 : 1;
}
""",
    "generic_fs_probe": """#define _GNU_SOURCE 1
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

#define AUDIT_TARGET "/data/local/tmp/audit/generic_fs_probe"
#define MAX_ITERS 4

int main(void) {
    alarm(10);
    int fd = open(AUDIT_TARGET, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 1;
    struct stat meta;
    if (fstat(fd, &meta) != 0 || !S_ISREG(meta.st_mode)) {
        close(fd);
        return 1;
    }
    for (int i = 0; i < MAX_ITERS; ++i) {
        printf("probe=generic size=%lld\\n", (long long)meta.st_size);
    }
    return close(fd) == 0 ? 0 : 1;
}
""",
})

TEMPLATE_ALIASES = MappingProxyType({
    # router.py trigger_class values
    "ext4_log": "ext4_journal_metadata_probe",
    "f2fs_log": "f2fs_checkpoint_extent_probe",
    "erofs_log": "erofs_ro_image_probe",
    "volume_records": "vold_mount_policy_probe",
    "kernel_log": "vfs_boundary_probe",
    "generic_log": "generic_fs_probe",
    # fs_relevance values
    "ext4": "ext4_journal_metadata_probe",
    "F2FS": "f2fs_checkpoint_extent_probe",
    "EROFS": "erofs_ro_image_probe",
    "vold": "vold_mount_policy_probe",
    "other": "vfs_boundary_probe",
    "unknown": "generic_fs_probe",
    # backwards-compatible keys from 8161c21
    "size": "generic_fs_probe",
    "links": "vfs_boundary_probe",
    "permissions": "vfs_boundary_probe",
    "block_size": "ext4_journal_metadata_probe",
    "fs_type": "erofs_ro_image_probe",
    "read_length": "f2fs_checkpoint_extent_probe",
})


def resolve_template_name(name: str | None = None, route: dict | None = None) -> str:
    """Resolve canonical *_probe template name from ML route or explicit template key."""
    candidates = []
    if route:
        candidates.extend([route.get("trigger_class"), route.get("fs_relevance")])
    if name is not None:
        candidates.append(name)
    for cand in candidates:
        if not isinstance(cand, str):
            continue
        if cand in TEMPLATES:
            return cand
        if cand in TEMPLATE_ALIASES:
            return TEMPLATE_ALIASES[cand]
    raise ValueError("Неизвестный шаблон C99.")


def policy_violation_sample() -> str:
    """Inert test sample for C-Guardrail preview and unit tests. Never persisted or compiled."""
    return (
        '#include <sys/socket.h>\n'
        '#include <unistd.h>\n'
        'int main(void) {\n'
        '    int fd = socket(AF_INET, SOCK_STREAM, 0);\n'
        '    const char *raw = "/dev/block/by-name/system";\n'
        '    (void)fd; (void)raw;\n'
        '    return 0;\n'
        '}\n'
    )
