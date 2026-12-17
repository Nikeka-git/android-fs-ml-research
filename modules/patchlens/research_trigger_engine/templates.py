"""Fixed C99 teaching examples for one ordinary file. No CVE or path inputs."""
from types import MappingProxyType

_HEADER = """#define _GNU_SOURCE 1
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#define MAX_ITERS 1
#define FIXTURE "/data/local/tmp/audit/fixture.txt"

int main(void) {
    alarm(10);
    int fd = open(FIXTURE, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return 1;
    struct stat meta;
    if (fstat(fd, &meta) != 0 || !S_ISREG(meta.st_mode)) {
        close(fd);
        return 1;
    }
    for (int i = 0; i < MAX_ITERS; ++i) {
"""
_END = """    }
    return close(fd) == 0 ? 0 : 1;
}
"""
_FS = """        struct statfs fs;
        if (fstatfs(fd, &fs) != 0) {
            close(fd);
            return 1;
        }
"""
_FIELDS = {
    "size": '        printf("size=%lld\\n", (long long)meta.st_size);\n',
    "links": '        printf("links=%llu\\n", (unsigned long long)meta.st_nlink);\n',
    "permissions": '        printf("mode=%03o\\n", (unsigned)(meta.st_mode & 0777));\n',
    "block_size": _FS + '        printf("block_size=%lld\\n", (long long)fs.f_bsize);\n',
    "fs_type": _FS + '        printf("fs_type=%lx\\n", (unsigned long)fs.f_type);\n',
    "read_length": """        unsigned char sample;
        ssize_t count = pread(fd, &sample, 1, 0);
        if (count < 0) {
            close(fd);
            return 1;
        }
        printf("read_length=%ld\\n", (long)count);
""",
}
TEMPLATES = MappingProxyType({k: _HEADER + body + _END for k, body in _FIELDS.items()})


def policy_violation_sample() -> str:
    """Inert test data for the linter. Never a compiler input or stored artifact."""
    return 'const char *rejected[] = {"socket()", "/dev/block/by-name/system"};\n'
