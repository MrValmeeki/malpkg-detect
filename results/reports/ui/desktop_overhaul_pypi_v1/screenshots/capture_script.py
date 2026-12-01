"""Drive the desktop UI on the real display with an injected archive and capture screenshots."""
import json, subprocess, sys, tempfile, zipfile, tkinter as tk
from pathlib import Path
from unittest.mock import patch
ROOT = Path('/home/atharv/malpkg-detect'); sys.path.insert(0, str(ROOT / 'cli'))
from detect import desktop
OUT = Path(sys.argv[1]); mode = sys.argv[2]
RealTk = tk.Tk
folder = tempfile.mkdtemp()
archive = Path(folder) / 'demo-package-1.4.2.zip'
with zipfile.ZipFile(archive, 'w') as z:
    z.writestr('demo-1.4.2/PKG-INFO', 'Name: demo-package\nVersion: 1.4.2\n')
    z.writestr('demo-1.4.2/setup.py', 'import os, base64, subprocess\nfrom setuptools import setup\n'
        "payload = base64.b64decode('aGVsbG8=')\nsubprocess.Popen(['echo', 'alpha beta gamma delta epsilon zeta eta theta'])\n"
        "os.system('echo iota kappa lambda')\nsetup(name='demo-package', version='1.4.2')\n")
def shot(root, name):
    root.update_idletasks(); root.update()
    subprocess.run(['import', '-window', str(root.winfo_id()), str(OUT / name)], timeout=10)
def factory():
    root = RealTk(); st = {'n': 0}
    def tick():
        st['n'] += 1
        kids = []
        def walk(w):
            for c in w.winfo_children(): kids.append(c); walk(c)
        walk(root)
        from tkinter import ttk
        buttons = {w.cget('text'): w for w in kids if isinstance(w, ttk.Button)}
        raw = next(w for w in kids if isinstance(w, tk.Text) and w.winfo_name() == 'raw_json')
        if st['n'] == 3:
            root.geometry('1000x760+0+0'); shot(root, 'idle.png')
            if mode == 'idle': root.destroy(); return
            buttons['Choose archive'].invoke(); buttons['Inspect archive'].invoke()
        elif st['n'] > 3 and raw.get('1.0', 'end').strip().startswith('{'):
            shot(root, 'result.png')
            nb = next(w for w in kids if isinstance(w, ttk.Notebook)); nb.select(1); shot(root, 'clues.png')
            root.destroy(); return
        elif st['n'] > 100: root.destroy(); return
        root.after(150, tick)
    root.after(300, tick); return root
with patch('tkinter.Tk', side_effect=factory), patch('tkinter.filedialog.askopenfilename', return_value=str(archive)):
    desktop(None, 'pypi')
print('done')
