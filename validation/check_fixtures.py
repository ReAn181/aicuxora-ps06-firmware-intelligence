"""Run the committed YARA and ELF checks on inert synthetic data only."""
from pathlib import Path
import csv
import hashlib
import json
import platform
import struct
import sys
import time

import yara

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tracks.c_screening.elf_yara_scanner import inspect_elf, scan_patterns

OUT = ROOT / 'validation/results'
INERT = {
    'embedded_credentials': ('password=fixture', 'PASSWORD: fixture', 'password', 'passphrase'),
    'debug_services': ('telnetd', 'GDBSERVER', 'terminal', 'debug menu'),
    'persistence': ('rc.local', '/etc/cron', 'rcXlocal', 'calendar'),
    'external_retrieval': ('wget ', 'CURL ', 'curling', 'local cache'),
    'obfuscation': ('base64 -d', 'BASE64 --decode', 'base64', 'encoded'),
    'network_destinations': ('https://example.invalid', 'FTP://example.invalid', 'https', 'local'),
    'privilege_anomalies': ('chmod 4755', 'CHMOD 777', 'chmod 644', 'readonly'),
}


def table(name, rows):
    with (OUT / name).open('w', newline='') as stream:
        writer = csv.DictWriter(stream, list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)


def header(bits, arch, order, case):
    # Header and two synthetic metadata records only. No executable payload.
    wide = bits == 64
    size, stride = (64, 56) if wide else (52, 32)
    count = 1 if case == 'ELF04' else 2
    buf = bytearray(size + count * stride)
    buf[:7] = bytes([127, 69, 76, 70, 2 if wide else 1, 1 if order == '<' else 2, 1])
    fmt = 'HHIQQQIHHH' if wide else 'HHIIIIIHHH'
    struct.pack_into(order + fmt, buf, 16, 2, arch, 1, 0, size, 0, 0, size, stride, count)
    for i in range(count):
        pos = size + stride * i
        struct.pack_into(order + 'I', buf, pos, 1 if i == 0 else 0x6474e551)
        permissions = (7 if case == 'ELF02' else 5) if i == 0 else (7 if case == 'ELF03' else 6)
        struct.pack_into(order + 'I', buf, pos + (4 if wide else 24), permissions)
    return buf[:-1] if case == 'truncated' else buf


def main():
    OUT.mkdir(exist_ok=True)
    start = time.perf_counter()
    paths = sorted((ROOT / 'tracks/c_screening/yara_rules').glob('*.yar'))
    rules = yara.compile(filepaths={p.stem: str(p) for p in paths}, error_on_warning=True)
    names = sorted(rule.identifier for rule in rules)
    if len(paths) != 4 or names != sorted(INERT):
        raise ValueError('Rule catalogue changed. Update the fixture expectations.')
    patterns = []
    for category, samples in INERT.items():
        for index, sample in enumerate(samples):
            data = sample.encode()
            expected = category if index < 2 else ''
            native = ','.join(sorted(m.rule for m in rules.match(data=data, timeout=2)))
            fallback = ','.join(sorted(scan_patterns(data)))
            patterns.append(dict(category=category, case=index+1, expected=expected,
                                 native_yara=native, regex=fallback, passed=native == fallback == expected))
    table('yara_fixtures.csv', patterns)
    elapsed = time.perf_counter() - start
    elf = []
    for name, bits, arch, order in [('MIPS32',32,8,'>'), ('ARM32',32,40,'<'),
                                    ('AArch64',64,183,'<'), ('x86-64',64,62,'<')]:
        for case in ('clean', 'ELF01', 'ELF02', 'ELF03', 'ELF04', 'truncated'):
            expected = {'clean':'', 'truncated':'rejected'}.get(case, case)
            data = header(bits, arch, order, case)
            try:
                actual = ','.join(inspect_elf(data, 0 if case == 'ELF01' else arch))
            except ValueError:
                actual = 'rejected'
            elf.append(dict(architecture=name, case=case, expected=expected, observed=actual,
                            passed=actual == expected))
    table('elf_fixtures.csv', elf)
    summary = dict(scope='Synthetic controls only. No firmware execution or ground-truth malware labels.',
                   python=platform.python_version(), yara=yara.__version__,
                   rule_sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
                   rules=len(names), positive_controls=14, negative_controls=14,
                   native_pass=sum(x['native_yara']==x['expected'] for x in patterns),
                   fallback_pass=sum(x['regex']==x['expected'] for x in patterns),
                   elf_pass=sum(x['passed'] for x in elf), elf_total=len(elf),
                   compile_and_pattern_ms=round(1000*elapsed,3),
                   fixture_total_ms=round(1000*(time.perf_counter()-start),3))
    (OUT / 'fixture_summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary, indent=2))
    if any(not x['passed'] for x in patterns+elf):
        raise SystemExit('Check the CSVs for discrepancies')


if __name__ == '__main__':
    main()
