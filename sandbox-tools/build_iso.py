from pathlib import Path
import hashlib, io, sys
base=Path(r'C:\Users\sunny\Desktop\Yashwanth\Pschool\malware\MalAware(1)\MalAware\sandbox-tools')
sys.path.insert(0,r'C:\Users\sunny\vm\Frida-Staging\isotool')
import pycdlib
exe=base/'harmless_test.exe'; script=base/'capture_selected_exe.py'
manifest=('Harmless Frida smoke test ISO\n'+hashlib.sha256(exe.read_bytes()).hexdigest()+'  harmless_test.exe\n').encode('ascii')
iso=pycdlib.PyCdlib(); iso.new(interchange_level=3,joliet=3,rock_ridge='1.09',vol_ident='FRIDA_TEST')
iso.add_file(str(exe),iso_path='/HARMLESS.EXE;1',joliet_path='/harmless_test.exe',rr_name='harmless_test.exe')
iso.add_file(str(script),iso_path='/CAPTURE.PY;1',joliet_path='/capture_selected_exe.py',rr_name='capture_selected_exe.py')
iso.add_fp(io.BytesIO(manifest),len(manifest),iso_path='/SHA256.TXT;1',joliet_path='/SHA256.txt',rr_name='SHA256.txt')
out=base/'Frida-Benign-Test.iso'; iso.write(str(out)); iso.close(); print(out, out.stat().st_size)
