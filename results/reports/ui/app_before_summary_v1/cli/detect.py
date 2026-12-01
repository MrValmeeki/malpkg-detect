"""Local static archive review: CLI or desktop UI; never install/execute samples."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import threading
import queue

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
sys.path.insert(0, str(ROOT / 'extract'))
from pilot import load_model, sha256, feature_matrix, numeric_probability
from inspect_source import isolated_inspect

DEFAULT_MODEL = ROOT / 'results/extension_app_v1/pypi_model.npz'


def scan(path, model_path=None, ecosystem='pypi'):
    if ecosystem == 'npm':
        from detect_npm import scan_npm
        return scan_npm(path, model_path)
    if ecosystem != 'pypi':
        raise ValueError('Unsupported ecosystem')
    model_path = model_path or DEFAULT_MODEL
    path = Path(path).resolve(strict=True)
    model_path = Path(model_path).resolve(strict=True)
    if not path.is_file():
        raise ValueError('Choose a regular ZIP or TAR archive')
    model, metadata = load_model(model_path)
    if metadata.get('predictor_helper_sha256') and sha256(ROOT / 'models/pilot.py') != metadata['predictor_helper_sha256']:
        raise ValueError('Runtime predictor differs from exported model policy')
    if sha256(ROOT / 'extract/bounded_reader.py') != metadata['reader_sha256'] or sha256(ROOT / 'extract/inspect_source.py') != metadata['inspection_sha256']:
        raise ValueError('Runtime reader/representation differs from the model policy')
    before = sha256(path)
    result = isolated_inspect(path)
    if sha256(path) != before:
        raise ValueError('Archive changed during inspection')
    view = result.get('views', {}).get('python', {})
    output = dict(archive_sha256=before, utc=datetime.now(timezone.utc).isoformat(),
                  archive_status=result['status'], selected_text_complete=result['selected_text_complete'],
                  decision='abstain', model_score=None, threshold=float(model['threshold'][0]),
                  reason='', scope='Research pilot; presumed-negative labels; score is uncalibrated',
                  view_coverage={k: v for k, v in view.items() if k != 'shingles'},
                  static_cues=dict(sorted(Counter(s['tag'] for f in result.get('files', []) for s in f['signals']).items())),
                  no_execution=True, no_extraction=True, model_sha256=metadata['model_sha256'])
    if result['status'] != 'ok' or not result['selected_text_complete']:
        output['reason'] = 'Incomplete or unsupported archive observation under bounded reader policy'
    elif not view.get('shingle_count'):
        output['reason'] = 'No usable Python five-token shingles; other content is outside this model'
    elif view['chars_truncated'] or view['tokens_truncated']:
        output['reason'] = 'Python view exceeds the model observation limits'
    else:
        score = float(numeric_probability(feature_matrix([view['shingles']]), model)[0])
        output.update(model_score=score,
                      decision='flag_for_review' if score >= output['threshold'] else 'no_flag_in_observed_python',
                      reason='Static model output only; neither result verifies package safety or behavior')
    return output


def desktop(model_path, initial_ecosystem='pypi'):
    import tkinter as tk
    from tkinter import filedialog, ttk

    app = tk.Tk()
    app.title('MalPkg · Static package review')
    app.geometry('920x700')
    app.minsize(700, 520)
    app.configure(bg='#111827')
    style = ttk.Style(app)
    style.theme_use('clam')
    style.configure('TFrame', background='#111827')
    style.configure('TLabel', background='#111827', foreground='#e5e7eb', font=('Sans', 11))
    style.configure('Title.TLabel', font=('Sans', 24, 'bold'), foreground='#f9fafb')
    style.configure('TButton', padding=10, font=('Sans', 11))
    outer = ttk.Frame(app, padding=28)
    outer.pack(fill='both', expand=True)
    ttk.Label(outer, text='MalPkg', style='Title.TLabel').pack(anchor='w')
    ttk.Label(outer, text='Local static package review · Research prototype').pack(anchor='w', pady=(5, 18))
    ttk.Label(outer, text='Inspect ZIP or TAR archives without installing or running package code.').pack(anchor='w')
    ttk.Label(outer, text='The pilot score is uncalibrated. A low score does not establish safety.').pack(anchor='w', pady=(5, 20))
    path = tk.StringVar()
    ecosystem = tk.StringVar(value=initial_ecosystem)
    controls = ttk.Frame(outer)
    controls.pack(fill='x')
    ttk.Combobox(controls, textvariable=ecosystem, values=['pypi', 'npm'], state='readonly', width=7).pack(side='left', padx=(0, 10))
    entry = ttk.Entry(controls, textvariable=path, font=('Sans', 11))
    entry.pack(side='left', fill='x', expand=True, padx=(0, 10))
    def browse():
        selected = filedialog.askopenfilename(title='Select package archive', filetypes=[('Package archives', '*.zip *.tar *.tar.gz *.tgz'), ('All files', '*')])
        if selected:
            path.set(selected)
    browse_button = ttk.Button(controls, text='Choose archive', command=browse)
    browse_button.pack(side='left')
    state = tk.StringVar(value='Choose an archive to begin.')
    ttk.Label(outer, textvariable=state, wraplength=820).pack(anchor='w', pady=(20, 10))
    text = tk.Text(outer, bg='#1f2937', fg='#d1d5db', insertbackground='white', relief='flat',
                   font=('Monospace', 10), padx=14, pady=14, wrap='word', state='disabled')
    text.pack(fill='both', expand=True, pady=(10, 0))
    messages = queue.Queue()
    last_result = [None]

    def render(body):
        text.configure(state='normal')
        text.delete('1.0', 'end')
        text.insert('1.0', body)
        text.configure(state='disabled')

    def worker(selected, selected_ecosystem):
        try:
            messages.put(('ok', scan(selected, model_path, selected_ecosystem)))
        except Exception as error:
            messages.put(('error', str(error)))

    def start():
        if not path.get().strip():
            state.set('Choose an archive first.')
            return
        last_result[0] = None
        run_button.configure(state='disabled')
        state.set('Inspecting archive under bounded resource limits…')
        render('Reading inert source text locally. Package code is never executed.')
        threading.Thread(target=worker, args=(path.get(), ecosystem.get()), daemon=True).start()

    def poll():
        try:
            kind, value = messages.get_nowait()
        except queue.Empty:
            app.after(100, poll)
            return
        run_button.configure(state='normal')
        if kind == 'error':
            state.set('Inspection failed. No verdict was produced.')
            render(value)
        else:
            last_result[0] = value
            titles = {'abstain': 'Abstained · insufficient observation',
                      'flag_for_review': 'Flagged for review',
                      'no_flag_in_observed_python': 'No flag in observed Python · safety remains unverified'}
            titles['no_flag_in_observed_npm'] = 'No flag in observed npm code · safety remains unverified'
            state.set(titles[value['decision']])
            render(json.dumps(value, indent=2))
        app.after(100, poll)

    buttons = ttk.Frame(outer)
    buttons.pack(fill='x', pady=(16, 0))
    run_button = ttk.Button(buttons, text='Inspect archive', command=start)
    run_button.pack(side='left')
    def save():
        if last_result[0] is None:
            state.set('Complete an inspection before saving a report.')
            return
        destination = filedialog.asksaveasfilename(defaultextension='.json', filetypes=[('JSON report', '*.json')])
        if destination:
            try:
                with Path(destination).open('x') as stream:
                    stream.write(json.dumps(last_result[0], indent=2) + '\n')
            except FileExistsError:
                state.set('Report already exists; choose a new filename.')
            except OSError as error:
                state.set('Could not save report: ' + str(error))
    ttk.Button(buttons, text='Save JSON report', command=save).pack(side='right')
    app.after(100, poll)
    app.mainloop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', nargs='?', type=Path)
    parser.add_argument('--model', type=Path, help='Optional model override; defaults to the selected ecosystem model')
    parser.add_argument('--ecosystem', choices=['pypi', 'npm'], default='pypi')
    parser.add_argument('--output', type=Path, help='New JSON report file; existing files protected')
    parser.add_argument('--gui', action='store_true', help='Launch local desktop file-picker interface')
    args = parser.parse_args()
    if args.gui:
        try:
            import tkinter as tk
            desktop(args.model, args.ecosystem)
        except ImportError:
            print('Desktop UI requires python3-tk. Use the archive CLI in this environment.', file=sys.stderr)
            return 3
        except tk.TclError as error:
            print('Cannot connect to a graphical desktop: ' + str(error) + '. Use the archive CLI here.', file=sys.stderr)
            return 3
        return 0
    if args.archive is None:
        parser.error('Choose an archive or use --gui')
    if args.output and args.output.exists():
        parser.error('Output already exists; choose a new JSON path')
    try:
        result = scan(args.archive, args.model, args.ecosystem)
        body = json.dumps(result, indent=2) + '\n'
        if args.output:
            with args.output.open('x') as stream:
                stream.write(body)
        print(body, end='')
    except (OSError, ValueError, KeyError) as error:
        print(json.dumps(dict(decision='error', error=str(error))), file=sys.stderr)
        return 3
    return {'no_flag_in_observed_python': 0, 'no_flag_in_observed_npm': 0, 'flag_for_review': 1, 'abstain': 2}[result['decision']]


if __name__ == '__main__':
    raise SystemExit(main())
