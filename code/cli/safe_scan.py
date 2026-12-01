"""safe-scan: score a package release before letting your package manager install it.

Usage:  safe-scan [options] pip install <requirements...>
        safe-scan [options] npm install <packages...>

Each named package is resolved against its registry, its archive is downloaded into a
temporary directory, hash-verified against the registry record, scanned with the
local static detector (never installed, imported or executed), and deleted. Only
after the summary is shown, and you answer yes, is the original command executed
verbatim by your own package manager. That install step is yours: pip and npm run
setup.py and lifecycle scripts. Dependencies are resolved from registry metadata only
(PyPI requires_dist with environment markers, npm "dependencies" with semver ranges)
and scanned too, up to a cap; your package manager may still select other versions,
and extras, optional and peer dependencies are not followed. The score is uncalibrated
and a no-flag result does not establish safety.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import quote, urlparse

from packaging.markers import Marker, UndefinedEnvironmentName
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'cli'))
sys.path.insert(0, str(ROOT / 'extract'))
from detect import scan
from report_summary import format_summary, format_guidance, guidance
from collect_extension import bounded_get, verify_npm_bytes
from bounded_reader import LIMITS

REGISTRY = dict(pypi='https://pypi.org/pypi/', npm='https://registry.npmjs.org/')
ARTIFACT_HOSTS = dict(pypi='files.pythonhosted.org', npm='registry.npmjs.org')
METADATA_BYTES = 12_000_000
EXIT = {'no_flag': 0, 'flag_for_review': 1, 'abstain': 2, 'error': 3}


def fetch_json(url):
    return json.loads(bounded_get(url, METADATA_BYTES))


def fetch_bytes(url, limit):
    return bounded_get(url, limit)


def split_command(argv):
    """Return (ecosystem, install command tokens, package specifiers)."""
    if not argv or 'install' not in argv:
        raise ValueError('Expected a command such as: pip install <package> or npm install <package>')
    head = argv[:argv.index('install')]
    if head in (['pip'], ['pip3']) or (len(head) == 3 and head[1:] == ['-m', 'pip']):
        ecosystem = 'pypi'
    elif head in (['npm'], ['pnpm'], ['yarn']):
        ecosystem = 'npm'
    else:
        raise ValueError('Unsupported package manager: ' + ' '.join(head or ['<none>']))
    specifiers = [t for t in argv[argv.index('install') + 1:] if not t.startswith('-')]
    return ecosystem, argv, specifiers


def parse_requirement(spec, ecosystem):
    """Return (name, exact_version_or_None, note). Paths/URLs/-r files are unsupported."""
    if ecosystem == 'pypi':
        if '/' in spec or spec.endswith(('.txt', '.whl', '.zip', '.tar.gz')):
            return None, None, 'Local paths, URLs and requirement files are not scanned'
        match = re.fullmatch(r'([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(.*)', spec.strip())
        if not match:
            return None, None, 'Could not parse requirement'
        name, _, version_spec = match.groups()
        exact = re.fullmatch(r'==\s*([A-Za-z0-9.!+-]+)', version_spec.strip())
        if exact:
            return name, exact.group(1), None
        return name, None, ('Scanning the latest release; pip may select another version for ' + repr(version_spec)
                            if version_spec.strip() else None)
    match = re.fullmatch(r'(@[^/@\s]+/[^/@\s]+|[^/@\s]+)(?:@(.+))?', spec.strip())
    if not match or '/' in spec.lstrip('@').split('/', 1)[-1] or spec.startswith(('.', '/', 'file:', 'http', 'git')):
        return None, None, 'Local paths, URLs, git sources and aliases are not scanned'
    name, version = match.groups()
    if version and re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?', version):
        return name, version, None
    return name, None, (f'Scanning dist-tag/latest; npm may select another version for {version!r}' if version else None)


_METADATA = {}


def metadata_for(name, ecosystem):
    key = (ecosystem, canonicalize_name(name) if ecosystem == 'pypi' else name)
    if key not in _METADATA:
        url = REGISTRY['pypi'] + quote(name, safe='') + '/json' if ecosystem == 'pypi' else REGISTRY['npm'] + quote(name, safe='@')
        _METADATA[key] = fetch_json(url)
    return _METADATA[key]


def pick_pypi_version(metadata, specifier):
    """Newest non-yanked final release satisfying the specifier; prereleases only if nothing else."""
    spec = SpecifierSet(specifier or '')
    candidates = {}
    for text, files in metadata.get('releases', {}).items():
        try:
            version = Version(text)
        except InvalidVersion:  # legacy keys such as pytz '2004d' are ignored, never parsed twice
            continue
        if files and any(not f.get('yanked') for f in files) and spec.contains(version, prereleases=True):
            candidates[version] = text
    finals = [v for v in candidates if not v.is_prerelease]
    chosen = max(finals or candidates, default=None)
    if chosen is None:
        raise ValueError(f'No release satisfies {specifier or "any version"} on PyPI')
    return candidates[chosen]


SEMVER = re.compile(r'v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?')


def semver_tuple(text):
    match = SEMVER.fullmatch(text.strip())
    if not match:
        return None
    major, minor, patch, pre = match.groups()
    return (int(major), int(minor), int(patch), pre is None, pre or '')


def _bounds(comparator):
    """Translate one npm comparator into [(op, (major, minor, patch))] bounds."""
    comparator = comparator.strip()
    if comparator in ('', '*', 'x', 'X', 'latest'):
        return []
    operator = re.match(r'(>=|<=|>|<|=|\^|~)?\s*(.*)', comparator)
    op, rest = operator.group(1) or '', operator.group(2)
    parts = re.split(r'\.', re.sub(r'[-+].*$', '', rest.lstrip('v')))
    numbers = [int(x) if x.isdigit() else None for x in parts[:3]]
    while len(numbers) < 3:
        numbers.append(None)
    specified = sum(n is not None for n in numbers)
    low = tuple(n or 0 for n in numbers)
    if op in ('>=', '>', '<=', '<'):
        return [(op, low)]
    if op == '~' or (op in ('', '=') and specified == 2):
        high = (low[0], low[1] + 1, 0)
    elif op == '^':
        if low[0] > 0 or specified == 1:
            high = (low[0] + 1, 0, 0)
        elif low[1] > 0 or specified == 2:
            high = (0, low[1] + 1, 0)
        else:
            high = (0, 0, low[2] + 1)
    elif specified == 1:
        high = (low[0] + 1, 0, 0)
    elif specified == 0:
        return []
    else:
        return [('>=', low), ('<=', low)]
    return [('>=', low), ('<', high)]


def npm_range_match(version, range_text):
    """Minimal node-semver subset: ||, hyphen ranges, ^ ~ >= <= > < = and x-ranges."""
    parsed = semver_tuple(version)
    if parsed is None:
        return False
    core, is_final = parsed[:3], parsed[3]
    for alternative in (range_text or '*').split('||'):
        alternative = alternative.strip()
        hyphen = re.fullmatch(r'(\S+)\s+-\s+(\S+)', alternative)
        if hyphen:
            bounds = _bounds('>=' + hyphen.group(1)) + [(op, b) for op, b in _bounds(hyphen.group(2)) if op != '>=']
            bounds = bounds or [('>=', (0, 0, 0))]
        else:
            bounds = [b for comparator in alternative.split() for b in _bounds(comparator)]
        if not is_final and '-' not in alternative:
            continue
        checks = {'>=': lambda a, b: a >= b, '>': lambda a, b: a > b, '<=': lambda a, b: a <= b, '<': lambda a, b: a < b}
        if all(checks[op](core, bound) for op, bound in bounds):
            return True
    return False


def pick_npm_version(metadata, range_text):
    if range_text in metadata.get('dist-tags', {}):
        return metadata['dist-tags'][range_text]
    exact = semver_tuple(range_text or '')
    if exact and (range_text in metadata.get('versions', {})):
        return range_text
    matching = [v for v in metadata.get('versions', {}) if semver_tuple(v) and npm_range_match(v, range_text)]
    if not matching:
        raise ValueError(f'No npm version satisfies {range_text!r}')
    return max(matching, key=semver_tuple)


def resolve(name, version, ecosystem, specifier=None):
    """Pick the registry artifact to scan without running anything. Returns a dict."""
    metadata = metadata_for(name, ecosystem)
    if ecosystem == 'pypi':
        version = version or (metadata['info']['version'] if not specifier else pick_pypi_version(metadata, specifier))
        files = metadata.get('releases', {}).get(version)
        if files is None:
            raise ValueError(f'Version {version} not found on PyPI')
        if version == metadata['info']['version']:
            requires = metadata['info'].get('requires_dist') or []
        else:
            requires = fetch_json(REGISTRY['pypi'] + quote(name, safe='') + '/' + quote(version, safe='') + '/json')['info'].get('requires_dist') or []
        sdists = [f for f in files if f.get('packagetype') == 'sdist' and not f.get('yanked')]
        wheels = [f for f in files if f.get('packagetype') == 'bdist_wheel' and not f.get('yanked')
                  and f['filename'].endswith('py3-none-any.whl')]
        chosen = (sdists or wheels or [None])[0]
        if chosen is None:
            raise ValueError('No source distribution or pure-Python wheel to scan (platform wheels only)')
        return dict(name=metadata['info']['name'], version=version, url=chosen['url'], size=chosen.get('size'),
                    filename=chosen['filename'], sha256=chosen['digests']['sha256'], artifact_type=chosen['packagetype'],
                    dependencies=requires,
                    note=None if sdists else 'No sdist available; scanned the pure-Python wheel instead')
    version = version or pick_npm_version(metadata, specifier or 'latest')
    artifact = metadata.get('versions', {}).get(version)
    if artifact is None:
        raise ValueError(f'Version {version} not found on npm')
    dist = artifact['dist']
    return dict(name=metadata['name'], version=version, url=dist['tarball'], size=dist.get('unpackedSize'),
                filename=dist['tarball'].rsplit('/', 1)[-1], integrity=dist.get('integrity', ''),
                artifact_type='tarball', dependencies=artifact.get('dependencies') or {},
                note='Deprecated on the registry: ' + str(artifact['deprecated'])
                if artifact.get('deprecated') else None)


def dependency_requests(artifact, ecosystem):
    """Yield (name, specifier, note) for runtime dependencies named by registry metadata."""
    if ecosystem == 'pypi':
        for text in artifact['dependencies']:
            try:
                requirement = Requirement(text)
            except InvalidRequirement:
                yield None, None, 'Unparseable requirement skipped: ' + text[:80]
                continue
            if requirement.marker is not None:
                try:
                    if not requirement.marker.evaluate({'extra': ''}):
                        continue
                except UndefinedEnvironmentName:
                    continue
            if requirement.url:
                yield None, None, 'Direct-URL requirement not scanned: ' + requirement.name
                continue
            yield requirement.name, str(requirement.specifier), None
    else:
        for name, range_text in artifact['dependencies'].items():
            if not isinstance(range_text, str) or range_text.startswith(('npm:', 'file:', 'git', 'http', 'github:', 'link:')) or '/' in range_text:
                yield None, None, f'Non-registry npm dependency not scanned: {name}@{range_text}'
                continue
            yield name, range_text, None


def download(artifact, ecosystem, folder, max_bytes):
    url = artifact['url']
    if urlparse(url).scheme != 'https' or urlparse(url).hostname != ARTIFACT_HOSTS[ecosystem]:
        raise ValueError('Artifact URL outside the registry allowlist')
    data = fetch_bytes(url, max_bytes)
    if ecosystem == 'pypi':
        verified = hashlib.sha256(data).hexdigest() == artifact['sha256']
    else:
        verified, _ = verify_npm_bytes(data, dict(integrity=artifact.get('integrity', '')))
    if not verified:
        raise ValueError('Downloaded bytes do not match the registry hash; not scanned')
    path = Path(folder) / re.sub(r'[^A-Za-z0-9._@-]', '_', artifact['filename'])
    with path.open('xb') as stream:
        stream.write(data)
    return path, hashlib.sha256(data).hexdigest()


def resolve_specifier(spec, ecosystem, via=None, specifier=None):
    row = dict(specifier=spec, ecosystem=ecosystem, status='error', decision=None, score_percent=None,
               notes=[], via=via)
    try:
        if via is None:
            name, version, note = parse_requirement(spec, ecosystem)
            if note:
                row['notes'].append(note)
            if name is None:
                row.update(status='skipped')
                return row
        else:
            name, version = spec, None
        artifact = resolve(name, version, ecosystem, specifier)
        row.update(name=artifact['name'], version=artifact['version'], artifact=artifact['filename'],
                   _artifact=artifact, status='resolved')
        if artifact.get('note'):
            row['notes'].append(artifact['note'])
    except Exception as error:  # report every failure; never install on an unknown state
        row.update(status='error', error=f'{type(error).__name__}: {str(error)[:200]}')
    return row


def expand_dependencies(rows, ecosystem, max_deps):
    """Breadth-first closure over registry-declared runtime dependencies; first version wins."""
    key = (lambda n: canonicalize_name(n)) if ecosystem == 'pypi' else (lambda n: n)
    seen = {key(r['name']) for r in rows if r.get('name')}
    queue = [r for r in rows if r['status'] == 'resolved']
    added, truncated = 0, False
    while queue:
        parent = queue.pop(0)
        for name, specifier, note in dependency_requests(parent['_artifact'], ecosystem):
            if note:
                parent['notes'].append(note)
                continue
            if key(name) in seen:
                continue
            if added >= max_deps:
                truncated = True
                break
            seen.add(key(name))
            added += 1
            child = resolve_specifier(name, ecosystem, via=parent['name'], specifier=specifier)
            rows.append(child)
            if child['status'] == 'resolved':
                queue.append(child)
    return truncated


def scan_row(row, folder, max_bytes):
    if row['status'] != 'resolved':
        return row
    ecosystem, artifact = row['ecosystem'], row.pop('_artifact')
    try:
        if ecosystem == 'pypi' and artifact.get('size') and artifact['size'] > LIMITS['archive_bytes']:
            row.update(status='abstain', decision='abstain',
                       reason=f"Archive is {artifact['size']:,} bytes; the detector only observes archives up to "
                              f"{LIMITS['archive_bytes']:,} bytes. Not downloaded.")
            return row
        path, digest = download(artifact, ecosystem, folder, max_bytes)
        report = scan(path, ecosystem=ecosystem)
        path.unlink()
        row.update(status='scanned', decision=report['decision'], archive_sha256=digest, report=report,
                   score_percent=report['summary']['maliciousness_score_percent'],
                   threshold_percent=report['summary']['review_threshold_percent'])
    except Exception as error:
        row.update(status='error', error=f'{type(error).__name__}: {str(error)[:200]}')
    return row


def scan_specifier(spec, ecosystem, folder, max_bytes):
    return scan_row(resolve_specifier(spec, ecosystem), folder, max_bytes)


def verdict(rows):
    decisions = [r.get('decision') for r in rows]
    if any(r['status'] == 'error' for r in rows):
        return 'error'
    if 'flag_for_review' in decisions:
        return 'flag_for_review'
    if 'abstain' in decisions or any(r['status'] == 'skipped' for r in rows):
        return 'abstain'
    return 'no_flag'


def print_report(rows, verbose):
    print('=' * 72)
    for row in rows:
        print(f"[{row['specifier']}]" + (f"  (dependency of {row['via']})" if row.get('via') else ''))
        if row['status'] == 'scanned':
            print(format_summary(row['report']) if verbose else
                  '\n'.join(format_summary(row['report']).split('\n\nObserved reasons')[0].splitlines()))
            if not verbose:
                cues = row['report']['summary']['observed_indicators']
                print('Review clues: ' + (', '.join(f"{c['label']} ({c['count']})" for c in cues) if cues else 'none recognized'))
        elif row['status'] == 'abstain':
            print(f"Package: {row['name']} (version {row['version']})\nResult: Unable to assess reliably\n{row['reason']}")
            print('\n'.join(format_guidance(guidance('abstain', None, None, row['ecosystem']))))
        elif row['status'] == 'skipped':
            print('Not scanned.')
        else:
            print('Scan failed: ' + row['error'])
        for note in row['notes']:
            print('Note: ' + note)
        print('-' * 72)
    labels = {'no_flag': 'No flag in the observed code (safety NOT verified)',
              'flag_for_review': 'FLAGGED FOR REVIEW: at least one package scored at or above its threshold',
              'abstain': 'Incomplete: at least one package could not be scored',
              'error': 'Error: at least one scan failed'}
    print('Overall: ' + labels[verdict(rows)])
    near = [r['specifier'] for r in rows if r.get('report') and
            r['report']['summary'].get('guidance', {}).get('level') == 'Close to the threshold']
    if near and verdict(rows) != 'flag_for_review':
        print('Look first: ' + ', '.join(near) + ' scored close to the review threshold. Check those before installing.')
    direct = sum(1 for r in rows if not r.get('via'))
    print(f'Scope: {direct} named package(s) and {len(rows) - direct} registry-declared dependencies'
          ' (extras, optional and peer dependencies excluded). Scores are uncalibrated.')
    print('=' * 72)


def run_install(command):
    """Execute the user's own package-manager command verbatim; it will run install scripts."""
    return subprocess.run(command).returncode


def main(argv=None):
    parser = argparse.ArgumentParser(prog='safe-scan', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--yes', action='store_true', help='Install without prompting unless a package is flagged or a scan failed')
    parser.add_argument('--scan-only', action='store_true', help='Scan and report; never run the install command')
    parser.add_argument('--verbose', action='store_true', help='Print full per-package summaries with file/line evidence')
    parser.add_argument('--max-bytes', type=int, default=LIMITS['archive_bytes'], help='Download ceiling per archive')
    parser.add_argument('--report', type=Path, help='Write the JSON scan reports to this new file')
    parser.add_argument('--no-deps', action='store_true', help='Scan only the named packages')
    parser.add_argument('--max-deps', type=int, default=100, help='Cap on dependencies resolved and scanned')
    parser.add_argument('command', nargs=argparse.REMAINDER, help='pip install ... | npm install ...')
    args = parser.parse_args(argv)
    try:
        ecosystem, command, specifiers = split_command(args.command)
    except ValueError as error:
        parser.error(str(error))
    if not specifiers:
        parser.error('No package names to scan in: ' + ' '.join(command))
    if args.report and args.report.exists():
        parser.error('Report file already exists; choose a new path')
    print(f'safe-scan: resolving {len(specifiers)} package(s) on {ecosystem}; nothing is installed or executed during the scan.')
    rows = [resolve_specifier(spec, ecosystem) for spec in specifiers]
    truncated = False if args.no_deps else expand_dependencies(rows, ecosystem, args.max_deps)
    print(f'safe-scan: {len(rows)} package(s) to scan.' + (f' Dependency cap of {args.max_deps} reached; the rest were NOT scanned.' if truncated else ''))
    with tempfile.TemporaryDirectory(prefix='safe-scan-') as folder:
        rows = [scan_row(row, folder, args.max_bytes) for row in rows]
    print_report(rows, args.verbose)
    if truncated:
        rows.append(dict(specifier='(dependency cap)', status='skipped', decision=None, notes=['Not all dependencies were scanned'], via=None))
    if args.report:
        args.report.write_text(json.dumps(rows, indent=2) + '\n')
        print('Scan reports written to ' + str(args.report))
    outcome = verdict(rows)
    if args.scan_only:
        return EXIT[outcome]
    shown = ' '.join(command)
    if outcome == 'no_flag' and args.yes:
        answer = 'y'
    else:
        if not sys.stdin.isatty():
            print('Not installing: no interactive confirmation available (use --yes for an unflagged scan).', file=sys.stderr)
            return EXIT[outcome]
        warning = ' A package was FLAGGED.' if outcome == 'flag_for_review' else (' Some packages were not scored.' if outcome != 'no_flag' else '')
        answer = input(f'Run "{shown}" now?{warning} The package manager will execute install scripts. [y/N] ')
    if answer.strip().lower() not in ('y', 'yes'):
        print('Install cancelled; nothing was installed.')
        return EXIT[outcome]
    print('Running: ' + shown, flush=True)
    return run_install(command)


if __name__ == '__main__':
    raise SystemExit(main())
