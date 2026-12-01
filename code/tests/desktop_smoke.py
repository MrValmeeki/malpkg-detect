"""Explicit real-Tk event-loop smoke test; run on a graphical display."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import tkinter as tk
from tkinter import ttk
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'cli'))
from detect import desktop, DEFAULT_MODEL


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--ecosystem', choices=['pypi', 'npm'], default='pypi')
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists() or not output.is_relative_to(ROOT / 'reports'):
        parser.error('Choose a new report directory')
    output.mkdir(parents=True, exist_ok=False)
    factory = tk.Tk
    events, errors = [], []
    with tempfile.TemporaryDirectory() as folder:
        base = Path(folder)
        archive = base / 'inert.zip'
        sentinel = base / 'MUST_NOT_EXIST'
        with zipfile.ZipFile(archive, 'w') as stream:
            if args.ecosystem == 'pypi':
                stream.writestr('setup.py', f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('never run')\n")
            else:
                stream.writestr('package/index.js', f"require('fs').writeFileSync({str(sentinel)!r}, 'never');")
                stream.writestr('package/package.json', json.dumps(dict(name='inert-fixture', version='1.0.0')))
        empty = base / 'empty.zip'
        with zipfile.ZipFile(empty, 'w') as stream:
            stream.writestr('README.md', 'No code.')
        selected = [str(archive)]

        def create_root():
            root = factory()
            def widgets(parent):
                found = []
                for child in parent.winfo_children():
                    found.append(child)
                    found.extend(widgets(child))
                return found
            state = {'phase': 0, 'ticks': 0}
            def tick():
                try:
                    state['ticks'] += 1
                    if state['ticks'] > 300:
                        raise TimeoutError('GUI test timed out')
                    all_widgets = widgets(root)
                    buttons = {w.cget('text'): w for w in all_widgets if isinstance(w, ttk.Button)}
                    text = next(w for w in all_widgets if isinstance(w, tk.Text) and w.winfo_name() == 'raw_json')
                    summary = next(w for w in all_widgets if isinstance(w, tk.Text) and w.winfo_name() == 'summary')
                    if state['phase'] == 0:
                        root.geometry('900x560+0+0')
                        root.update_idletasks()
                        assert buttons['Inspect archive'].winfo_ismapped(), 'Inspect action not visible'
                        buttons['Choose archive'].invoke()
                        buttons['Inspect archive'].invoke()
                        state['phase'] = 1
                    elif state['phase'] in (1, 2):
                        content = text.get('1.0', 'end').strip()
                        if content.startswith('{'):
                            data = json.loads(content)
                            if state['phase'] == 1:
                                readable = summary.get('1.0', 'end')
                                assert 'Package:' in readable and 'Uncalibrated' in readable
                                assert data['summary']['package_name'] in readable
                                assert data['decision'] in ('flag_for_review', 'no_flag_in_observed_python', 'no_flag_in_observed_npm')
                                assert not sentinel.exists()
                                buttons['Save JSON report'].invoke()
                                assert json.loads((output / 'export.json').read_text()) == data
                                events.append('file_picker_scan_and_json_export')
                                events.append('plain_language_summary_and_raw_json')
                                try:
                                    from PIL import ImageGrab
                                    root.update_idletasks()
                                    bbox = (root.winfo_rootx(), root.winfo_rooty(),
                                            root.winfo_rootx() + root.winfo_width(), root.winfo_rooty() + root.winfo_height())
                                    ImageGrab.grab(bbox=bbox).save(output / 'desktop.png')
                                    events.append('window_screenshot')
                                except (ImportError, OSError) as error:
                                    events.append('screenshot_unavailable_' + type(error).__name__)
                                selected[0] = str(empty)
                                buttons['Choose archive'].invoke()
                                buttons['Inspect archive'].invoke()
                                state['phase'] = 2
                            else:
                                assert data['decision'] == 'abstain'
                                assert data['summary']['maliciousness_score_percent'] is None
                                assert 'Unavailable' in summary.get('1.0', 'end')
                                events.append('empty_python_abstention')
                                root.destroy()
                                return
                    root.after(100, tick)
                except BaseException as error:
                    errors.append(type(error).__name__ + ': ' + str(error))
                    root.destroy()
            root.after(250, tick)
            return root

        with patch('tkinter.Tk', side_effect=create_root), patch('tkinter.filedialog.askopenfilename', side_effect=lambda **_: selected[0]), patch('tkinter.filedialog.asksaveasfilename', return_value=str(output / 'export.json')):
            desktop(None, args.ecosystem)
    manifest = dict(status='failed' if errors else 'complete', utc=datetime.now(timezone.utc).isoformat(),
                    events=events, errors=errors, ecosystem=args.ecosystem, real_display=True, real_worker=True,
                    dialogs='deterministic file paths injected; real buttons and event loop invoked',
                    app_sha256=hashlib.sha256((ROOT / 'cli/detect.py').read_bytes()).hexdigest())
    manifest['presentation_helper_sha256'] = hashlib.sha256((ROOT / 'cli/report_summary.py').read_bytes()).hexdigest()
    manifest['npm_inference_sha256'] = hashlib.sha256((ROOT / 'cli/detect_npm.py').read_bytes()).hexdigest()
    (output / 'run.json').write_text(json.dumps(manifest, indent=2) + '\n')
    if errors:
        raise AssertionError(errors)
    print(json.dumps(manifest))


if __name__ == '__main__':
    main()
