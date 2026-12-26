"""Offline POSIX screening. Return indicator names only, never matched strings."""
import csv
import os
import re
import stat
import struct
from pathlib import Path

LIMIT = 2 ** 20
PATTERNS = {
    'embedded_credentials': rb'password[ :=]+[^ \r\n]|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY',
    'debug_services': rb'telnetd|gdbserver',
    'persistence': rb'rc[.]local|/etc/cron',
    'external_retrieval': rb'wget |curl ',
    'obfuscation': rb'base64 -d|base64 --decode',
    'network_destinations': rb'https?://|ftp://',
    'privilege_anomalies': rb'chmod 4777|chmod 4755|chmod 777',
}


def inspect_elf(data, expected_arch=8):
    if data[:4] != b'\x7fELF':
        return []
    if len(data) < 16 or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError('Invalid ELF identification')
    endian = '<' if data[5] == 1 else '>'
    wide = data[4] == 2
    header = struct.Struct(endian + ('HHIQQQIHHH' if wide else 'HHIIIIIHHH'))
    size = 64 if wide else 52
    if len(data) < size:
        raise ValueError('Truncated ELF header')
    _, arch, _, _, offset, _, _, _, stride, count = header.unpack_from(data, 16)
    if count and (offset < size or stride < (56 if wide else 32)
                  or count > 4096 or offset + stride * count > min(len(data), LIMIT)):
        raise ValueError('Invalid or out-of-budget program table')
    flags = set() if arch == expected_arch else {'ELF01'}
    stack = False
    for i in range(count):
        pos = offset + i * stride
        kind = struct.unpack_from(endian + 'I', data, pos)[0]
        perms = struct.unpack_from(endian + 'I', data, pos + (4 if wide else 24))[0]
        if kind == 1 and perms & 3 == 3:
            flags.add('ELF02')
        if kind == 0x6474e551:
            stack = True
            if perms & 1:
                flags.add('ELF03')
    if not stack:
        flags.add('ELF04')
    return sorted(flags)


def scan_patterns(data):
    sample = data[:LIMIT]
    return [name for name, pattern in PATTERNS.items() if re.search(pattern, sample, re.I)]


def scan_file(path, expected_arch=8):
    parts = Path(path).parts
    if not parts or '..' in parts:
        raise ValueError('Invalid path')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open('.', flags | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        name = parts[-1]
        if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
            raise ValueError('Regular files only')
        with os.fdopen(os.open(name, flags, dir_fd=fd), 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise ValueError('File changed')
            data = stream.read(LIMIT)
    finally:
        os.close(fd)
    return inspect_elf(data, expected_arch) + scan_patterns(data)


def export_csv(paths, stream, expected_arch=8):
    writer = csv.writer(stream)
    writer.writerow(['path', 'indicator'])
    for path in paths:
        for indicator in scan_file(path, expected_arch):
            writer.writerow([str(path), indicator])
