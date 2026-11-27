import csv
import re
import subprocess
import sys
import time
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit('Usage: capture_selected_exe.py <guest-exe-path> <run-id>')
target = Path(sys.argv[1])
run_id = re.sub(r'[^A-Za-z0-9_-]', '_', sys.argv[2])
if target.suffix.lower() != '.exe' or not target.is_file():
    raise SystemExit('Selected guest target must be an existing .exe file.')

out_dir = Path.home() / 'Documents' / 'frida-selected-capture'
out_dir.mkdir(parents=True, exist_ok=True)
stem = target.stem
transfer_prefix = run_id + '__'
if stem.startswith(transfer_prefix):
    stem = stem[len(transfer_prefix):]
stem = re.sub(r'[^A-Za-z0-9_.-]', '_', stem)[:80]
sequence = out_dir / f'{stem}__{run_id}_api_sequence.txt'
events = out_dir / f'{stem}__{run_id}_api_events.csv'
raw_log = out_dir / f'{stem}__{run_id}_frida_trace.log'

# Trace APIs imported by the target from these DLLs. This covers the executable's
# actual import surface without generating handlers for every export in each DLL.
import_modules = [
    'kernel32.dll', 'kernelbase.dll', 'advapi32.dll', 'ntdll.dll',
    'user32.dll', 'shell32.dll', 'ole32.dll', 'ws2_32.dll',
    'wininet.dll', 'winhttp.dll', 'crypt32.dll', 'bcrypt.dll',
    'iphlpapi.dll', 'psapi.dll',
]
native_apis = [
    'NtCreateUserProcess', 'NtAllocateVirtualMemory', 'NtProtectVirtualMemory',
    'NtWriteVirtualMemory', 'NtCreateThreadEx', 'NtCreateFile', 'NtSetValueKey',
]
cmd = ['frida-trace', '-f', str(target)]
for module in import_modules:
    cmd.extend(['-t', module])
for api in native_apis:
    cmd.extend(['-i', f'ntdll.dll!{api}'])

print('Tracing:', target, flush=True)
exit_code = None
try:
    with raw_log.open('w', encoding='utf-8', errors='replace') as log:
        proc = subprocess.Popen(cmd, cwd=str(out_dir), stdout=log, stderr=subprocess.STDOUT)
        try:
            exit_code = proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            raw_log.write_text(raw_log.read_text(encoding='utf-8', errors='replace') + '\n[Capture stopped after 60 seconds.]\n', encoding='utf-8')
            exit_code = proc.returncode
except FileNotFoundError:
    raise SystemExit('frida-trace was not found in PATH. Verify frida-trace --version inside the guest.')

call_re = re.compile(r'^\s*\d+(?:\.\d+)?\s*ms\s*\|?\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(', re.I)
api_names = []
for line in raw_log.read_text(encoding='utf-8', errors='replace').splitlines():
    match = call_re.match(line)
    if match:
        api_names.append(match.group(1))
api_names = api_names[:130]
sequence.write_text(''.join(name + '\n' for name in api_names), encoding='utf-8')
with events.open('w', newline='', encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(['index', 'api'])
    writer.writerows((i, name) for i, name in enumerate(api_names, 1))
print('Trace exit code:', exit_code)
print('API events:', len(api_names), '| unique APIs:', len(set(api_names)))
print('Sequence:', sequence)
print('Raw log:', raw_log)

