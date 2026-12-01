"""Isolated static source inspection. Never execute, import, or evaluate sample code.

AST parsing only; encoded strings are counted, never decoded or evaluated.
Archive/text limits are inherited unchanged from bounded_reader.py.
"""
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import resource
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bounded_reader import LIMITS, POLICY_VERSION, read_archive

VERSION = 'source-inspection-v1'
MAX_CHARS = 100_000
MAX_TOKENS = 10_000
SHINGLE_WIDTH = 5
MAX_NODES = 100_000
MAX_SIGNALS = 100
TOKEN = re.compile(r'[A-Za-z_][A-Za-z0-9_]+')


def dotted(node, aliases, depth=0):
    if depth > 32:
        return ''
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        root = dotted(node.value, aliases, depth + 1)
        return root + '.' + node.attr if root else ''
    return ''


def call_tag(name):
    if name in {'exec', 'eval', 'compile'}:
        return 'dynamic_code_api'
    if name == '__import__' or name.startswith('importlib.'):
        return 'dynamic_import_api'
    if name == 'os.system' or name in {'os.popen', 'os.execv', 'os.execve', 'os.spawnv'} or name.startswith('subprocess.'):
        return 'process_api'
    if name in {'requests.get', 'requests.post', 'requests.put', 'requests.delete',
                'requests.head', 'requests.request', 'urllib.request.urlopen',
                'urllib.request.urlretrieve', 'urllib2.urlopen', 'urllib.urlopen'}:
        return 'network_api'
    if name.startswith('socket.'):
        return 'socket_api'
    if name.startswith('base64.') or name in {'binascii.a2b_base64', 'bytes.fromhex', 'codecs.decode', 'marshal.loads'}:
        return 'decode_api'
    if name in {'os.getenv', 'os.environ.get'}:
        return 'environment_api'
    if name in {'setuptools.setup', 'distutils.core.setup'}:
        return 'packaging_setup_api'
    return None


def inspect_python(text):
    result = dict(parse_status='ok', node_count=0, signals=[], signals_truncated=False,
                  alias_policy='syntactic_import_aliases_only_no_scope_or_rebinding_analysis')
    try:
        tree = ast.parse(text, mode='exec')
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        result.update(parse_status=type(error).__name__)
        return result
    aliases = {}
    nodes = []
    for node in ast.walk(tree):
        if len(nodes) >= MAX_NODES:
            result.update(parse_status='node_limit', node_count=len(nodes))
            return result
        nodes.append(node)
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split('.')[0]] = alias.name if alias.asname else alias.name.split('.')[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name != '*':
                    aliases[alias.asname or alias.name] = node.module + '.' + alias.name
    result['node_count'] = len(nodes)

    def signal(tag, node):
        if len(result['signals']) < MAX_SIGNALS:
            result['signals'].append(dict(tag=tag, line=node.lineno, column=node.col_offset))
        else:
            result['signals_truncated'] = True

    for node in nodes:
        if isinstance(node, ast.Call):
            tag = call_tag(dotted(node.func, aliases))
            if tag:
                signal(tag, node)
            if isinstance(node.func, ast.Name) and node.func.id == 'open':
                mode = node.args[1] if len(node.args) > 1 else next(
                    (k.value for k in node.keywords if k.arg == 'mode'), None)
                if isinstance(mode, ast.Constant) and isinstance(mode.value, str) and any(c in mode.value for c in 'wax+'):
                    signal('file_write_mode_literal', node)
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            value = node.value
            if isinstance(value, bytes):
                value = value.decode('ascii', errors='replace')
            if value.startswith(('http://', 'https://')):
                signal('url_literal', node)
            if len(value) >= 200 and re.fullmatch(r'[A-Za-z0-9+/=\s]+', value):
                signal('long_base64_alphabet_literal', node)
    result['signals'].sort(key=lambda s: (s['line'], s['column'], s['tag']))
    return result


def signature(text):
    """Exact set of hashed five-token shingles from a recorded bounded prefix."""
    chars_truncated = len(text) > MAX_CHARS
    prefix = text[:MAX_CHARS]
    found = []
    for match in TOKEN.finditer(prefix):
        found.append(match.group(0).lower())
        if len(found) > MAX_TOKENS:
            break
    tokens_truncated = len(found) > MAX_TOKENS
    tokens = found[:MAX_TOKENS]
    shingles = sorted({hashlib.sha256(json.dumps(tokens[i:i + SHINGLE_WIDTH],
                        separators=(',', ':')).encode()).hexdigest()
                       for i in range(max(0, len(tokens) - SHINGLE_WIDTH + 1))})
    return dict(chars=len(text), chars_used=len(prefix), tokens_used=len(tokens),
                chars_truncated=chars_truncated, tokens_truncated=tokens_truncated,
                shingle_count=len(shingles), shingles=shingles)


def jaccard(left, right):
    a, b = set(left), set(right)
    # Two empty source views are missing evidence, not perfect similarity.
    return len(a & b) / len(a | b) if a and b else None


def inspect_archive(path):
    result = read_archive(path, include_text=True)
    texts = result.pop('texts')
    accepted = [m for m in result.pop('members') if m['outcome'] == 'accepted' and not m['is_metadata']]
    files, views = [], {'mixed': [], 'python': [], 'python_without_setup': []}
    for member in sorted(accepted, key=lambda m: str(PurePosixPath(json.loads(m['name_json'])))):
        name = str(PurePosixPath(json.loads(member['name_json'])))
        text = texts[name]
        base = PurePosixPath(name).name
        row = dict(name_json=member['name_json'], raw_sha256=member['raw_sha256'],
                   text_sha256=member['text_sha256'], n_chars=len(text), is_python=member['is_python'],
                   is_setup_filename=base == 'setup.py', parse_status='not_python',
                   signals=[], signals_truncated=False, node_count=0)
        views['mixed'].append(text)
        if member['is_python']:
            row.update(inspect_python(text))
            views['python'].append(text)
            if base != 'setup.py':
                views['python_without_setup'].append(text)
        files.append(row)
    result.update(inspection_version=VERSION, files=files,
                  views={key: signature('\n'.join(parts)) for key, parts in views.items()})
    return result


def isolated_inspect(path, wall_seconds=None):
    try:
        process = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                                  '--worker', str(Path(path).resolve())], capture_output=True,
                                 text=True, timeout=wall_seconds if wall_seconds is not None else LIMITS['wall_seconds'])
    except subprocess.TimeoutExpired:
        return dict(status='timeout', files=[], views={}, selected_text_complete=False)
    if process.returncode:
        return dict(status='worker_error', worker_exit=process.returncode, files=[], views={}, selected_text_complete=False)
    return json.loads(process.stdout)


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] != '--worker':
        raise SystemExit('Use review_sources.py; this entry point is an isolated worker')
    resource.setrlimit(resource.RLIMIT_AS, (LIMITS['memory_bytes'], LIMITS['memory_bytes']))
    resource.setrlimit(resource.RLIMIT_CPU, (LIMITS['cpu_seconds'], LIMITS['cpu_seconds']))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    print(json.dumps(inspect_archive(sys.argv[2]), ensure_ascii=True))
