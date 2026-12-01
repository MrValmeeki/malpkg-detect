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
from report_summary import add_summary, format_summary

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
    output = add_summary(output, path, ecosystem, inspection=result)
    if sha256(path) != before:
        raise ValueError('Archive changed during metadata inspection')
    return output


PALETTE = dict(bg='#0b1220', surface='#141c2e', raised='#1c2740', border='#2a3652', text='#e6ecf5',
               muted='#8d9bb5', accent='#4cc2ff', accent_text='#06111f', success='#3ddc84', warn='#ffb547',
               danger='#ff5c6c', neutral='#6b7a95')
VERDICTS = {'flag_for_review': ('Flagged for review', 'The score is at or above the review threshold. Inspect before use.', 'danger'),
            'no_flag_in_observed_python': ('No flag in observed Python', 'Safety remains unverified; a low score is not a clearance.', 'success'),
            'no_flag_in_observed_npm': ('No flag in observed npm code', 'Safety remains unverified; a low score is not a clearance.', 'success'),
            'abstain': ('Unable to assess reliably', 'The archive could not be observed within the detector limits.', 'warn')}


def desktop(model_path, initial_ecosystem='pypi'):
    import tkinter as tk
    from tkinter import filedialog, ttk
    import tkinter.font as tkfont

    C = PALETTE
    app = tk.Tk()
    app.title('MalPkg · Static package review')
    app.geometry('1000x760')
    app.minsize(820, 600)
    app.configure(bg=C['bg'])
    families = set(tkfont.families(app))
    family = next((f for f in ['Inter', 'Segoe UI', 'Ubuntu', 'Cantarell', 'Noto Sans', 'DejaVu Sans'] if f in families), 'Helvetica')
    mono = next((f for f in ['JetBrains Mono', 'Fira Code', 'DejaVu Sans Mono', 'Liberation Mono'] if f in families), 'Courier')
    F = dict(body=(family, 11), small=(family, 10), bold=(family, 11, 'bold'), title=(family, 22, 'bold'),
             verdict=(family, 17, 'bold'), score=(family, 26, 'bold'), mono=(mono, 10))

    style = ttk.Style(app)
    style.theme_use('clam')
    style.configure('.', background=C['bg'], foreground=C['text'], font=F['body'], borderwidth=0, focuscolor=C['bg'],
                    bordercolor=C['border'], lightcolor=C['border'], darkcolor=C['border'], troughcolor=C['surface'])
    style.configure('Card.TFrame', background=C['surface'])
    style.configure('Raised.TFrame', background=C['raised'])
    style.configure('TLabel', background=C['bg'], foreground=C['text'])
    style.configure('Card.TLabel', background=C['surface'], foreground=C['text'])
    style.configure('Muted.TLabel', background=C['surface'], foreground=C['muted'], font=F['small'])
    style.configure('Title.TLabel', font=F['title'], foreground=C['text'])
    style.configure('Subtitle.TLabel', foreground=C['muted'], font=F['small'])
    style.configure('Section.TLabel', background=C['surface'], foreground=C['muted'], font=(family, 9, 'bold'))
    style.configure('TButton', background=C['raised'], foreground=C['text'], padding=(14, 9), relief='flat', font=F['bold'])
    style.map('TButton', background=[('active', C['border']), ('disabled', C['surface'])], foreground=[('disabled', C['muted'])])
    style.configure('Accent.TButton', background=C['accent'], foreground=C['accent_text'])
    style.map('Accent.TButton', background=[('active', '#7fd4ff'), ('disabled', C['border'])], foreground=[('disabled', C['muted'])])
    style.configure('Seg.TRadiobutton', background=C['raised'], foreground=C['muted'], padding=(16, 7), font=F['bold'], indicatorsize=0)
    style.layout('Seg.TRadiobutton', [('Radiobutton.padding', {'children': [('Radiobutton.label', {'sticky': 'nswe'})], 'sticky': 'nswe'})])
    style.map('Seg.TRadiobutton', background=[('selected', C['accent']), ('active', C['border'])],
              foreground=[('selected', C['accent_text'])])
    style.configure('TEntry', fieldbackground=C['raised'], foreground=C['text'], insertcolor=C['text'], padding=8, bordercolor=C['border'], lightcolor=C['border'], darkcolor=C['border'])
    style.map('TEntry', fieldbackground=[('disabled', C['surface'])], foreground=[('disabled', C['muted'])])
    style.configure('TNotebook', background=C['bg'], tabmargins=0, bordercolor=C['surface'], lightcolor=C['surface'], darkcolor=C['surface'])
    style.configure('TNotebook.Tab', background=C['bg'], foreground=C['muted'], padding=(18, 9), font=F['bold'], borderwidth=0,
                    bordercolor=C['bg'], lightcolor=C['bg'], darkcolor=C['bg'])
    style.map('TNotebook.Tab', background=[('selected', C['surface'])], foreground=[('selected', C['text'])], expand=[('selected', (0, 0, 0, 0))])
    style.configure('Treeview', background=C['surface'], fieldbackground=C['surface'], foreground=C['text'], rowheight=30, font=F['body'], borderwidth=0,
                    bordercolor=C['surface'], lightcolor=C['surface'], darkcolor=C['surface'])
    style.configure('Treeview.Heading', background=C['raised'], foreground=C['muted'], font=(family, 9, 'bold'), padding=8, relief='flat')
    style.map('Treeview', background=[('selected', C['border'])], foreground=[('selected', C['text'])])
    style.configure('Vertical.TScrollbar', background=C['raised'], troughcolor=C['surface'], arrowcolor=C['muted'],
                    bordercolor=C['surface'], lightcolor=C['raised'], darkcolor=C['raised'], arrowsize=14)
    style.map('Vertical.TScrollbar', background=[('active', C['border'])])

    path = tk.StringVar()
    ecosystem = tk.StringVar(value=initial_ecosystem)
    state = tk.StringVar(value='Choose an archive to begin.')
    messages = queue.Queue()
    last_result = [None]
    busy = [False]

    outer = ttk.Frame(app, padding=(24, 18, 24, 14))
    outer.pack(fill='both', expand=True)

    # Header
    header = ttk.Frame(outer)
    header.pack(fill='x')
    titles = ttk.Frame(header)
    titles.pack(side='left')
    ttk.Label(titles, text='MalPkg', style='Title.TLabel').pack(anchor='w')
    ttk.Label(titles, text='Local static package review · research prototype · nothing is installed or executed',
              style='Subtitle.TLabel').pack(anchor='w', pady=(2, 0))
    segment = ttk.Frame(header, style='Raised.TFrame', padding=3)
    segment.pack(side='right', anchor='n', pady=(6, 0))
    for value, label in [('pypi', 'PyPI'), ('npm', 'npm')]:
        ttk.Radiobutton(segment, text=label, value=value, variable=ecosystem, style='Seg.TRadiobutton').pack(side='left')

    def card(parent, **kw):
        frame = ttk.Frame(parent, style='Card.TFrame', padding=(18, 14), **kw)
        return frame

    # Archive card
    archive = card(outer)
    archive.pack(fill='x', pady=(18, 10))
    ttk.Label(archive, text='PACKAGE ARCHIVE', style='Section.TLabel').pack(anchor='w')
    row = ttk.Frame(archive, style='Card.TFrame')
    row.pack(fill='x', pady=(8, 0))
    entry = ttk.Entry(row, textvariable=path, font=F['body'])
    entry.pack(side='left', fill='x', expand=True, padx=(0, 10), ipady=2)
    def browse():
        selected = filedialog.askopenfilename(title='Select package archive',
            filetypes=[('Package archives', '*.zip *.tar *.tar.gz *.tgz *.whl'), ('All files', '*')])
        if selected:
            path.set(selected)
    browse_button = ttk.Button(row, text='Choose archive', command=browse)
    browse_button.pack(side='left', padx=(0, 8))
    run_button = ttk.Button(row, text='Inspect archive', style='Accent.TButton', command=lambda: start())
    run_button.pack(side='left')
    ttk.Label(archive, text='ZIP, TAR, tar.gz, tgz or wheel. Read as inert text under bounded limits; setup.py and lifecycle scripts never run.',
              style='Muted.TLabel').pack(anchor='w', pady=(8, 0))

    # Verdict banner + score gauge
    banner = tk.Frame(outer, bg=C['surface'])
    banner.pack(fill='x', pady=(0, 10))
    stripe = tk.Frame(banner, bg=C['neutral'], width=6)
    stripe.pack(side='left', fill='y')
    banner_body = tk.Frame(banner, bg=C['surface'], padx=18, pady=14)
    banner_body.pack(side='left', fill='both', expand=True)
    verdict_label = tk.Label(banner_body, text='No archive inspected yet', font=F['verdict'], bg=C['surface'], fg=C['text'], anchor='w')
    verdict_label.pack(anchor='w')
    package_label = tk.Label(banner_body, text='Select an archive and click Inspect archive.', font=F['body'], bg=C['surface'], fg=C['muted'], anchor='w', justify='left', wraplength=560)
    package_label.pack(anchor='w', pady=(4, 0))
    gauge = tk.Canvas(banner, bg=C['surface'], highlightthickness=0, width=300, height=96)
    gauge.pack(side='right', padx=(0, 18), pady=12)
    gauge_state = {'score': None, 'threshold': None, 'tone': 'neutral'}

    def draw_gauge(*_):
        gauge.delete('all')
        w, h = gauge.winfo_width(), gauge.winfo_height()
        score, threshold, tone = gauge_state['score'], gauge_state['threshold'], gauge_state['tone']
        colour = C[tone]
        gauge.create_text(0, 4, anchor='nw', text='MODEL SCORE', fill=C['muted'], font=(family, 9, 'bold'))
        gauge.create_text(0, 20, anchor='nw', text=(f'{score * 100:.2f}%' if score is not None else '—'), fill=colour, font=F['score'])
        if threshold is not None:
            gauge.create_text(w, 30, anchor='ne', text=f'threshold {threshold * 100:.2f}%', fill=C['muted'], font=F['small'])
        y0, y1 = h - 26, h - 14
        gauge.create_rectangle(0, y0, w, y1, fill=C['raised'], outline='')
        if score is not None:
            gauge.create_rectangle(0, y0, max(2, w * min(1, score)), y1, fill=colour, outline='')
        if threshold is not None:
            x = w * min(1, threshold)
            gauge.create_line(x, y0 - 5, x, y1 + 5, fill=C['text'], width=2)
        gauge.create_text(0, h, anchor='sw', text='0%', fill=C['muted'], font=(family, 8))
        gauge.create_text(w, h, anchor='se', text='uncalibrated · not a probability', fill=C['muted'], font=(family, 8))
    gauge.bind('<Configure>', draw_gauge)

    # Tabs
    tabs = ttk.Notebook(outer)
    summary_frame = ttk.Frame(tabs, style='Card.TFrame', padding=2)
    clues_frame = ttk.Frame(tabs, style='Card.TFrame', padding=2)
    raw_frame = ttk.Frame(tabs, style='Card.TFrame', padding=2)
    tabs.add(summary_frame, text='Summary')
    tabs.add(clues_frame, text='Review clues')
    tabs.add(raw_frame, text='Raw JSON')

    def report_area(frame, name, font):
        widget = tk.Text(frame, name=name, bg=C['surface'], fg=C['text'], insertbackground=C['text'], relief='flat',
                         highlightthickness=0, font=font, padx=16, pady=14, wrap='word', height=8, state='disabled',
                         selectbackground=C['border'])
        scrollbar = ttk.Scrollbar(frame, orient='vertical', command=widget.yview)
        widget.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        widget.pack(side='left', fill='both', expand=True)
        return widget

    summary_text = report_area(summary_frame, 'summary', F['body'])
    text = report_area(raw_frame, 'raw_json', F['mono'])
    clues = ttk.Treeview(clues_frame, columns=('count', 'where'), show='tree headings', selectmode='browse')
    clues.heading('#0', text='Clue', anchor='w')
    clues.heading('count', text='Count', anchor='center')
    clues.heading('where', text='Where', anchor='w')
    clues.column('#0', width=300, anchor='w')
    clues.column('count', width=80, anchor='center', stretch=False)
    clues.column('where', width=420, anchor='w')
    clue_scroll = ttk.Scrollbar(clues_frame, orient='vertical', command=clues.yview)
    clues.configure(yscrollcommand=clue_scroll.set)
    clue_scroll.pack(side='right', fill='y')
    clues.pack(side='left', fill='both', expand=True)

    # Bottom bar (reserved before the expanding tabs so actions stay visible on small windows)
    bottom = ttk.Frame(outer)
    bottom.pack(side='bottom', fill='x', pady=(12, 0))
    ttk.Label(bottom, textvariable=state, style='Subtitle.TLabel', wraplength=700).pack(side='left')
    def save():
        if last_result[0] is None:
            state.set('Complete an inspection before saving a report.')
            return
        destination = filedialog.asksaveasfilename(defaultextension='.json', filetypes=[('JSON report', '*.json')])
        if destination:
            try:
                with Path(destination).open('x') as stream:
                    stream.write(json.dumps(last_result[0], indent=2) + '\n')
                state.set('Report saved to ' + destination)
            except FileExistsError:
                state.set('Report already exists; choose a new filename.')
            except OSError as error:
                state.set('Could not save report: ' + str(error))
    save_button = ttk.Button(bottom, text='Save JSON report', command=save, state='disabled')
    save_button.pack(side='right')
    tabs.pack(fill='both', expand=True)

    def set_text(widget, content):
        widget.configure(state='normal')
        widget.delete('1.0', 'end')
        widget.insert('1.0', content)
        widget.configure(state='disabled')

    def set_banner(title, detail, tone, score=None, threshold=None):
        stripe.configure(bg=C[tone])
        verdict_label.configure(text=title, fg=C[tone] if tone != 'neutral' else C['text'])
        package_label.configure(text=detail)
        gauge_state.update(score=score, threshold=threshold, tone=tone)
        draw_gauge()

    def fill_clues(result):
        clues.delete(*clues.get_children())
        for cue in (result or {}).get('summary', {}).get('observed_indicators', []):
            where = ', '.join(f"{json.loads(l['file_json'])}:{l['line']}" for l in cue['locations']) or (
                'package manifest' if cue['tag'].startswith('lifecycle_') else 'see raw report')
            node = clues.insert('', 'end', text=cue['label'], values=(cue['count'], where), open=False)
            clues.insert(node, 'end', text=cue['description'], values=('', ''))
        if not clues.get_children():
            clues.insert('', 'end', text='No review clues recognized', values=('', 'Absence of clues does not establish safety.'))

    def show_idle(message):
        set_banner('No archive inspected yet', message, 'neutral')
        set_text(summary_text, 'Choose an archive, then click Inspect archive. The summary will show its name, model score and observed review clues.')
        set_text(text, '')
        fill_clues(None)

    def worker(selected, selected_ecosystem):
        try:
            messages.put(('ok', scan(selected, model_path, selected_ecosystem)))
        except Exception as error:
            messages.put(('error', str(error)))

    def set_busy(flag):
        busy[0] = flag
        for widget in (run_button, save_button, browse_button, entry):
            widget.configure(state='disabled' if flag else 'normal')
        if flag:
            save_button.configure(state='disabled')
        for child in segment.winfo_children():
            child.configure(state='disabled' if flag else 'normal')

    def start():
        if not path.get().strip():
            state.set('Choose an archive first.')
            return
        last_result[0] = None
        set_busy(True)
        tabs.select(summary_frame)
        state.set('Inspecting archive under bounded resource limits…')
        set_banner('Inspecting…', 'Reading inert source text locally. Package code is never executed.', 'neutral')
        set_text(summary_text, 'Reading inert source text locally. Package code is never executed.')
        set_text(text, '')
        threading.Thread(target=worker, args=(path.get(), ecosystem.get()), daemon=True).start()

    def poll():
        try:
            kind, value = messages.get_nowait()
        except queue.Empty:
            app.after(100, poll)
            return
        set_busy(False)
        if kind == 'error':
            state.set('Inspection failed. No verdict was produced.')
            set_banner('Inspection failed', value, 'neutral')
            set_text(summary_text, value)
            set_text(text, value)
            fill_clues(None)
        else:
            last_result[0] = value
            title, detail, tone = VERDICTS[value['decision']]
            advice = value['summary'].get('guidance')
            if advice:
                title, detail, tone = advice['level'], advice['headline'] + ' ' + advice['actions'][0], advice['tone']
            name = value['summary']['package_name'] + (f" · version {value['summary']['package_version']}" if value['summary'].get('package_version') else '')
            set_banner(title, f"{name}  ·  {value['ecosystem']}\n{detail}", tone, value['model_score'], value['threshold'])
            state.set(title + '. ' + value['package_identity']['identity_note'])
            set_text(summary_text, format_summary(value))
            set_text(text, json.dumps(value, indent=2))
            fill_clues(value)
            save_button.configure(state='normal')
        app.after(100, poll)

    def selection_changed(*_):
        if not busy[0]:
            last_result[0] = None
            save_button.configure(state='disabled')
            state.set('Archive selected. Click Inspect archive.' if path.get().strip() else 'Choose an archive to begin.')
            show_idle('Click Inspect archive to generate the summary and full JSON report.')

    path.trace_add('write', selection_changed)
    ecosystem.trace_add('write', selection_changed)
    show_idle('Select an archive and click Inspect archive.')
    app.after(100, poll)
    app.mainloop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', nargs='?', type=Path)
    parser.add_argument('--model', type=Path, help='Optional model override; defaults to the selected ecosystem model')
    parser.add_argument('--ecosystem', choices=['pypi', 'npm'], default='pypi')
    parser.add_argument('--output', type=Path, help='New JSON report file; existing files protected')
    parser.add_argument('--gui', action='store_true', help='Launch local desktop file-picker interface')
    parser.add_argument('--summary', action='store_true', help='Print a plain-language summary before the JSON report')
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
        if args.summary:
            print(format_summary(result) + '\n\nFull JSON report:')
        print(body, end='')
    except (OSError, ValueError, KeyError) as error:
        print(json.dumps(dict(decision='error', error=str(error))), file=sys.stderr)
        return 3
    return {'no_flag_in_observed_python': 0, 'no_flag_in_observed_npm': 0, 'flag_for_review': 1, 'abstain': 2}[result['decision']]


if __name__ == '__main__':
    raise SystemExit(main())
