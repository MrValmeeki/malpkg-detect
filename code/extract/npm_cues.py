"""Isolated lexical review cues for npm archives. Presentation only; never executed.

A resource-limited worker re-reads the bounded inert JavaScript/TypeScript text and
matches fixed regular expressions to report cue tags with file/line evidence. Tags
reuse the PyPI vocabulary so summaries explain them identically. Cues are not model
features: the hash-pinned npm inspector, representation and model are unchanged.
No source bodies, payloads or script commands are written into the output.
"""
import bisect
import json
from pathlib import Path, PurePosixPath
import re
import resource
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bounded_reader
from inspect_npm import CODE_EXT

VERSION = 'npm-cues-v1'
MAX_SIGNALS = 100
MIN_ENCODED_CHARS = 200
QUOTES = '\'"`'
# Fixed-width constructs only: every pattern scans the bounded text in linear time.
PATTERNS = [
    ('process_api', re.compile(r"""\bchild_process\b|\b(?:execSync|spawnSync|execFileSync)\s*\(""")),
    ('network_api', re.compile(r"""\bhttps?\.(?:request|get)\s*\(|\bfetch\s*\(|\bXMLHttpRequest\b|\baxios\b"""
                               r"""|require\s*\(\s*['"](?:node:)?(?:https?|node-fetch|got|undici)['"]\s*\)"""
                               r"""|from\s+['"](?:node:)?(?:https?|node-fetch|got|undici)['"]""")),
    ('socket_api', re.compile(r"""\b(?:net|tls)\.(?:connect|createConnection|createServer)\s*\(|\bnew\s+WebSocket\s*\("""
                              r"""|require\s*\(\s*['"](?:node:)?(?:net|tls|dgram|ws)['"]\s*\)""")),
    ('decode_api', re.compile(r"""['"]base64['"]|\batob\s*\(|\bunescape\s*\(""")),
    ('dynamic_code_api', re.compile(r"""\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(\s*['"]"""
                                    r"""|\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction|Script)\b""")),
    ('dynamic_import_api', re.compile(r"""\bimport\s*\(|\brequire\s*\((?!\s*['"])""")),
    ('environment_api', re.compile(r"""\bprocess\.env\b""")),
    ('file_write_mode_literal', re.compile(r"""\b(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)\s*\(""")),
    ('url_literal', re.compile(r"""\bhttps?://""")),
]
ENCODED_RUN = re.compile(r'[A-Za-z0-9+/=\s]{%d,}' % MIN_ENCODED_CHARS)


def inspect_text(text):
    """Return bounded cue signals for one inert text; positions only, never content."""
    line_starts = [0] + [m.end() for m in re.finditer(r'\n', text)]
    signals, truncated = [], False

    def add(tag, offset):
        nonlocal truncated
        if len(signals) >= MAX_SIGNALS:
            truncated = True
            return
        line = bisect.bisect_right(line_starts, offset)
        signals.append(dict(tag=tag, line=line, column=offset - line_starts[line - 1]))

    for tag, pattern in PATTERNS:
        for match in pattern.finditer(text):
            add(tag, match.start())
    for match in ENCODED_RUN.finditer(text):
        start, end = match.span()
        if start and text[start - 1] in QUOTES and end < len(text) and text[end] in QUOTES:
            add('long_base64_alphabet_literal', start)
    signals.sort(key=lambda s: (s['line'], s['column'], s['tag']))
    return signals, truncated


def inspect_archive(path):
    bounded_reader.TEXT_EXT = bounded_reader.TEXT_EXT | CODE_EXT
    result = bounded_reader.read_archive(path, include_text=True)
    texts = result.pop('texts')
    accepted = [m for m in result.pop('members') if m['outcome'] == 'accepted']
    files, counts = [], {}
    for member in sorted(accepted, key=lambda m: json.loads(m['name_json'])):
        name = json.loads(member['name_json'])
        if PurePosixPath(name).suffix.lower() not in CODE_EXT:
            continue
        signals, truncated = inspect_text(texts[name])
        for signal in signals:
            counts[signal['tag']] = counts.get(signal['tag'], 0) + 1
        files.append(dict(name_json=member['name_json'], raw_sha256=member['raw_sha256'],
                          n_chars=member['n_chars'], signals=signals, signals_truncated=truncated))
    return dict(status=result['status'], selected_text_complete=result['selected_text_complete'],
                inspection_version=VERSION, files=files, cue_counts=dict(sorted(counts.items())),
                files_scanned=len(files), signals_truncated_files=sum(f['signals_truncated'] for f in files))


def isolated_cues(path, wall_seconds=None):
    limits = bounded_reader.LIMITS
    try:
        process = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--worker',
                                  str(Path(path).resolve())], capture_output=True, text=True,
                                 timeout=wall_seconds or limits['wall_seconds'])
    except subprocess.TimeoutExpired:
        return dict(status='timeout', inspection_version=VERSION, files=[], cue_counts={})
    if process.returncode:
        return dict(status='worker_error', inspection_version=VERSION, files=[], cue_counts={},
                    worker_exit=process.returncode)
    return json.loads(process.stdout)


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] != '--worker':
        raise SystemExit('Isolated worker only')
    limits = bounded_reader.LIMITS
    resource.setrlimit(resource.RLIMIT_AS, (limits['memory_bytes'], limits['memory_bytes']))
    resource.setrlimit(resource.RLIMIT_CPU, (limits['cpu_seconds'], limits['cpu_seconds']))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    print(json.dumps(inspect_archive(sys.argv[2]), ensure_ascii=True))
