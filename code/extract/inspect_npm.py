"""Bounded lexical npm inspection; no JavaScript, scripts, or hooks are executed."""
from collections import Counter
import json
from pathlib import Path, PurePosixPath
import resource
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bounded_reader
from inspect_source import signature

VERSION = 'npm-static-v1'
CODE_EXT = {'.js', '.cjs', '.mjs', '.jsx', '.ts', '.tsx'}


def inspect_archive(path):
    # Separate worker/policy: preserve the original PyPI reader and model hashes.
    bounded_reader.TEXT_EXT = bounded_reader.TEXT_EXT | CODE_EXT
    result = bounded_reader.read_archive(path, include_text=True)
    texts = result.pop('texts')
    accepted = [r for r in result['members'] if r['outcome'] == 'accepted']
    manifest_depths = [len(PurePosixPath(json.loads(r['name_json'])).parts) for r in accepted
                       if PurePosixPath(json.loads(r['name_json'])).name == 'package.json'
                       and 'node_modules' not in PurePosixPath(json.loads(r['name_json'])).parts]
    root_depth = min(manifest_depths, default=None)
    parts, hashes, cues, manifest_count, invalid_manifest = [], [], Counter(), 0, 0
    for row in sorted(accepted, key=lambda r: json.loads(r['name_json'])):
        name = json.loads(row['name_json'])
        member = PurePosixPath(name)
        text = texts[name]
        if member.suffix.lower() in CODE_EXT:
            parts.append(text)
            hashes.append(row['raw_sha256'])
        # Minimum non-node_modules depth supports arbitrary inert ZIP wrappers
        # while avoiding provider package_info metadata and nested dependencies.
        if member.name == 'package.json' and 'node_modules' not in member.parts and len(member.parts) == root_depth:
            manifest_count += 1
            try:
                data = json.loads(text)
                scripts = data.get('scripts', {})
                if not isinstance(scripts, dict):
                    raise ValueError('Invalid scripts mapping')
                commands = {str(k): v for k, v in scripts.items() if isinstance(v, str)}
                if commands:
                    parts.append(json.dumps(commands, sort_keys=True))
                    # Fingerprint only actual model-observed manifest scope.
                    import hashlib
                    hashes.append(hashlib.sha256(json.dumps(commands, sort_keys=True).encode()).hexdigest())
                for key in ['preinstall', 'install', 'postinstall', 'prepare']:
                    if key in commands:
                        cues['lifecycle_' + key] += 1
            except (ValueError, TypeError, AttributeError):
                invalid_manifest += 1
    result.update(inspection_version=VERSION, view=signature('\n'.join(parts)),
                  code_content_sha256=bounded_reader.multiset_hash(hashes),
                  root_manifests=manifest_count, invalid_root_manifests=invalid_manifest,
                  cues=dict(cues))
    result.pop('members')
    return result


def isolated_inspect(path, wall_seconds=None):
    limits = bounded_reader.LIMITS
    try:
        process = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()), '--worker', str(Path(path).resolve())],
            capture_output=True, text=True, timeout=wall_seconds or limits['wall_seconds'])
    except subprocess.TimeoutExpired:
        return dict(status='timeout', selected_text_complete=False, view={})
    if process.returncode:
        return dict(status='worker_error', selected_text_complete=False, view={}, worker_exit=process.returncode)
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
