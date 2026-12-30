"""Kernel-enforced seccomp-BPF and rlimit controls for permission_v5 (Linux x86_64 / aarch64)."""
import ctypes
import errno
import os
import platform
import resource

VERSION = "permission-v5-prehoc-20261123"
ALLOW = 0x7FFF0000
ERRNO = 0x00050000


class Filter(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_ushort),
        ("jt", ctypes.c_ubyte),
        ("jf", ctypes.c_ubyte),
        ("k", ctypes.c_uint),
    ]


class Program(ctypes.Structure):
    _fields_ = [
        ("length", ctypes.c_ushort),
        ("filters", ctypes.POINTER(Filter)),
    ]


def rule(number, comparisons=(), error=errno.EPERM):
    body = []
    fail_jumps = []
    for argument, operation, value, mask, high in comparisons:
        body.append([0x20, 0, 0, 16 + 8 * argument + (4 if high else 0)])
        if mask is not None:
            body.append([0x54, 0, 0, mask])
        if operation == "eq":
            fail_jumps.append((len(body), "jf"))
            body.append([0x15, 0, 0, value])
        elif operation == "ne":
            fail_jumps.append((len(body), "jt"))
            body.append([0x15, 0, 0, value])
        elif operation == "gt":
            fail_jumps.append((len(body), "jf"))
            body.append([0x25, 0, 0, value])
        else:
            raise ValueError("Unsupported BPF comparison: " + str(operation))
    body.append([0x06, 0, 0, ERRNO | error])
    for position, direction in fail_jumps:
        body[position][1 if direction == "jt" else 2] = len(body) - position - 1
    if len(body) > 255:
        raise ValueError("BPF rule is too long")
    return [[0x20, 0, 0, 0], [0x15, 0, len(body), number], *body]


AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7

_ARCH_SPECS = {
    "x86_64": {
        "audit_arch": AUDIT_ARCH_X86_64,
        "reject_x32": True,
        "denied": (
            101,  # ptrace
            310,  # process_vm_readv
            311,  # process_vm_writev
            321,  # bpf
            298,  # perf_event_open
            312,  # kcmp
            250,  # keyctl
            248,  # add_key
            249,  # request_key
            272,  # unshare
            308,  # setns
            165,  # mount
            166,  # umount2
            155,  # pivot_root
            161,  # chroot
            126,  # capset
        ),
        "clone3": 435,
        "subprocess_deny": (57, 58, 59, 322),  # fork, vfork, execve, execveat
        "clone": 56,
        "kill": 62,
        "tkill": 200,
        "tgkill": 234,
        "socket": 41,
        "sendto": 44,
    },
    "aarch64": {
        "audit_arch": AUDIT_ARCH_AARCH64,
        "reject_x32": False,
        "denied": (
            117,  # ptrace
            270,  # process_vm_readv
            271,  # process_vm_writev
            280,  # bpf
            241,  # perf_event_open
            272,  # kcmp
            219,  # keyctl
            217,  # add_key
            218,  # request_key
            97,   # unshare
            268,  # setns
            40,   # mount
            39,   # umount2
            41,   # pivot_root
            51,   # chroot
            91,   # capset
        ),
        "clone3": 435,
        "subprocess_deny": (221, 281),  # execve, execveat (fork/vfork absent on aarch64; clone handled below)
        "clone": 220,
        "kill": 129,
        "tkill": 130,
        "tgkill": 131,
        "socket": 198,
        "sendto": 206,
    },
}


def _arch_spec():
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        return _ARCH_SPECS["x86_64"]
    if machine in ("aarch64", "arm64"):
        return _ARCH_SPECS["aarch64"]
    raise RuntimeError(
        f"permission_v5 seccomp filter supports Linux x86_64 and aarch64 only (got {platform.machine()!r})"
    )


def compile_filter(config):
    spec = _arch_spec()
    # Enforce architecture and (on x86_64) reject x32 ABI syscalls.
    result = [
        [0x20, 0, 0, 4],
        [0x15, 1, 0, spec["audit_arch"]],
        [0x06, 0, 0, ERRNO | errno.ENOSYS],
    ]
    if spec["reject_x32"]:
        result.extend([
            [0x20, 0, 0, 0],
            [0x45, 0, 1, 0x40000000],
            [0x06, 0, 0, ERRNO | errno.ENOSYS],
        ])
    for number in spec["denied"]:
        result += rule(number)
    # ENOSYS permits ordinary libc thread creation to fall back to clone.
    result += rule(spec["clone3"], error=errno.ENOSYS)

    if not config.get("allow_subprocess", True):
        for number in spec["subprocess_deny"]:
            result += rule(number)
        result += rule(spec["clone"], [(0, "eq", 0, 0x10000, False)])

    # Fix 3: Always allow POSIX signal 0 liveness probing (os.kill(pid, 0)).
    # Only block nonzero signals when allow_process_signals is False.
    if not config.get("allow_process_signals", False):
        result += rule(spec["kill"], [(1, "ne", 0, None, False)])
        result += rule(spec["tkill"], [(1, "ne", 0, None, False)])
        result += rule(spec["tgkill"], [(2, "ne", 0, None, False)])

    # Block netlink(16), packet(17), bluetooth(31), nfc(40) socket families.
    for family in (16, 17, 31, 40):
        result += rule(spec["socket"], [(0, "eq", family, None, False)])

    # Block AF_INET(2) and AF_INET6(10) RAW sockets(3); gate TCP(1)/UDP(2) by declared protocol.
    for family in (2, 10):
        for kind, allowed in (
            (1, config.get("allow_tcp", True)),
            (2, config.get("allow_udp", False)),
        ):
            if not allowed:
                result += rule(spec["socket"], [(0, "eq", family, None, False), (1, "eq", kind, 0xF, False)])
        result += rule(spec["socket"], [(0, "eq", family, None, False), (1, "eq", 3, 0xF, False)])

    maximum = config.get("max_sendto_bytes")
    if maximum is not None:
        result += rule(spec["sendto"], [(2, "ne", 0, None, True)], errno.EMSGSIZE)
        result += rule(spec["sendto"], [(2, "gt", maximum, None, False)], errno.EMSGSIZE)

    result.append([0x06, 0, 0, ALLOW])
    if len(result) > 4096:
        raise ValueError("BPF program exceeds the kernel instruction limit")
    return result


def install(config):
    if config.get("profile") != "strict":
        return
    if os.getuid() != 65534 or os.getgid() != 65534:
        raise RuntimeError("Actor policy requires UID/GID 65534")
    for limit, value in (
        (resource.RLIMIT_FSIZE, config.get("max_file_bytes")),
        (resource.RLIMIT_NOFILE, config.get("max_open_files")),
    ):
        if value is None:
            continue
        previous = resource.getrlimit(limit)
        ceiling = previous[1]
        if ceiling != resource.RLIM_INFINITY:
            value = min(value, ceiling)
        resource.setrlimit(limit, (value, value))
    instructions = compile_filter(config)
    array = (Filter * len(instructions))(*(Filter(*row) for row in instructions))
    program = Program(len(instructions), array)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Cannot set PR_SET_NO_NEW_PRIVS")
    if libc.prctl(22, 2, ctypes.byref(program), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Cannot install seccomp-BPF filter")
