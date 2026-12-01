"""Presentation-only identity and static-cue summaries; never modify model scores.

Metadata is an untrusted package claim. A bounded isolated worker reads it as data;
neither filenames nor metadata enter the classifier. No setup.py is executed.
"""
from email.parser import Parser
import json
from pathlib import Path, PurePosixPath
import re
import resource
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'extract'))
from bounded_reader import LIMITS, read_archive

SCORE_NOTE = 'Uncalibrated model score, not a verified probability of maliciousness.'
CUE_NOTE = ('Static observations are review clues, not proof of malicious behavior or '
            'a causal explanation of the model score. They also occur in legitimate packages.')
CUES = {
    'process_api': ('Process-launch APIs', 'Code contains references to APIs that can start external commands or processes.'),
    'network_api': ('Network-request APIs', 'Code contains references to APIs that can retrieve or send network data.'),
    'socket_api': ('Socket APIs', 'Socket-related APIs are referenced; actual connections were not observed.'),
    'decode_api': ('Data-decoding APIs', 'Decoding APIs are referenced; they can be legitimate or used to conceal code or data.'),
    'dynamic_code_api': ('Dynamic-code APIs', 'Code references exec, eval, or compile-style APIs; execution was not observed.'),
    'dynamic_import_api': ('Dynamic-import APIs', 'Import-helper APIs are referenced; their purpose and runtime behavior remain unverified.'),
    'environment_api': ('Environment-variable access', 'Code references environment-variable access, which may include configuration or secrets.'),
    'file_write_mode_literal': ('Write-mode file access', 'File-opening calls contain write, append, or update mode literals.'),
    'long_base64_alphabet_literal': ('Long encoded-looking strings', 'Long strings use the base64 alphabet; their contents were not decoded.'),
    'url_literal': ('URL string literals', 'Code contains http:// or https:// string literals; no address was contacted or resolved.'),
    'packaging_setup_api': ('Packaging setup call', 'A setup() call from setuptools or distutils is present. Installers run setup.py, '
                            'so other code in that file executes at install time. This is standard for source distributions.'),
}
for _hook in ['preinstall', 'install', 'postinstall', 'prepare']:
    CUES['lifecycle_' + _hook] = (f'{_hook} lifecycle script',
        f'The manifest declares a {_hook} script that a package manager may run. The detector did not run it.')


# Plain-language "what should I do" guidance. Presentation only: it never changes the
# score, threshold or decision. The half-threshold band and the npm caveat come from the
# frozen models' evaluation rows (reports/ui/guidance_bands_v1/below_threshold_bands.csv):
# PyPI malicious packages the model missed mostly scored in the upper half below the
# threshold, while missed npm packages appeared at every score level.
NEAR_THRESHOLD_RATIO = 0.5
INSTALL_TIME_HOOKS = ['preinstall', 'install', 'postinstall']


def guidance(decision, score, threshold, ecosystem, cue_tags=()):
    """Return a level, a tone, a one-line headline, explanation lines and suggested actions."""
    hooks = [h for h in INSTALL_TIME_HOOKS if 'lifecycle_' + h in set(cue_tags)]
    hook_action = (f'It declares {", ".join(hooks)} script(s) that npm runs automatically during install. '
                   'Read them in package.json first, or install with --ignore-scripts.') if hooks else None
    if decision == 'abstain' or score is None:
        actions = ['Treat this package as unscanned: no score was produced.',
                   'Install it only if you already trust it, for example a large, well-known, actively maintained project.',
                   'Download it from the official registry and check that the name is spelled exactly as intended.']
        return dict(level='Not scanned', tone='warn', headline='The detector could not score this package.',
                    details=['Large packages often exceed the detector limits. This says nothing either way about safety.'],
                    actions=actions + ([hook_action] if hook_action else []))
    meaning = f'{score * 100:.2f}% is a model score, not a {score * 100:.2f}% chance of malware.'
    if decision == 'flag_for_review':
        actions = ['Do not install it until you or someone you trust has reviewed it.',
                   'Look at the review clues and the package page: author, release history, download counts.',
                   'Clean packages are sometimes flagged too, so a flag is a reason to look, not proof of malware.']
        return dict(level='Review before installing', tone='danger',
                    headline='Flagged: the score is at or above the review threshold.', details=[meaning],
                    actions=actions + ([hook_action] if hook_action else []))
    meaning += ' The model never outputs exactly 0%, so a small non-zero score is normal for clean packages.'
    basics = ['Check that the name is spelled exactly as intended. Look-alike names are a common attack.',
              'Prefer packages that are well known, widely used and actively maintained.']
    if ecosystem == 'npm':
        return dict(level='Not flagged, limited confidence', tone='neutral',
                    headline='Below the review threshold, but the npm model is weaker than the PyPI one.',
                    details=[meaning, 'In testing, the npm model missed roughly 3 to 4 in 10 malicious npm packages, '
                             'and the missed ones appeared at every score level, so a low npm score is only weak reassurance.'],
                    actions=(([hook_action] if hook_action else []) + basics +
                             ['If the package is new or barely used, read its main files before installing.']))
    if score < NEAR_THRESHOLD_RATIO * threshold:
        return dict(level='Low concern', tone='success',
                    headline='Well below the review threshold. Nothing in the code stood out to the model.',
                    details=[meaning, 'In testing, most packages scoring this far below the threshold were clean, '
                             'though a few malicious ones also scored this low. This is not a safety guarantee.'],
                    actions=['It is reasonable to install it with normal care.'] + basics)
    return dict(level='Close to the threshold', tone='warn',
                headline='Not flagged, but the score is close to the review threshold.',
                details=[meaning, 'In testing, most malicious PyPI packages that the model missed scored in this range.'],
                actions=['Look at the review clues before installing.',
                         'Install it only if you trust the source, for example a well-known, actively maintained package.',
                         'If unsure, check the package page: author, release history and download counts.'] + basics[:1])


def format_guidance(advice):
    lines = [f'What this means: {advice["level"]}', advice['headline'], *advice['details'], 'What to do:']
    return lines + ['- ' + action for action in advice['actions']]


def display_value(value, maximum=256):
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > maximum or any(ord(c) < 32 or ord(c) == 127 for c in value):
        return None
    return value


def filename_identity(path):
    name = Path(path).name
    for suffix in ['.tar.gz', '.tar.bz2', '.tar.xz', '.tgz', '.whl', '.zip', '.tar']:
        if name.lower().endswith(suffix):
            name = name[:-len(suffix)]
            break
    name = re.sub(r'^\d{4}-\d{2}-\d{2}-', '', name)
    version = None
    if '__' in name:
        name, version = name.rsplit('__', 1)
    else:
        match = re.fullmatch(r'(.+)-v?(\d[^/]*)', name)
        if match:
            name, version = match.groups()
    return dict(package_name=display_value(name) or 'Unknown package',
                package_version=display_value(version), identity_source='archive_filename_estimate',
                identity_note='Estimated from the filename; package identity is not independently verified.')


def read_identity(path, ecosystem):
    result = read_archive(path, include_text=True)
    if result['status'] != 'ok':
        return dict(metadata_status=result['status'])
    candidates = []
    for name, text in result['texts'].items():
        member = PurePosixPath(name)
        if ecosystem == 'npm':
            if member.name != 'package.json' or 'node_modules' in member.parts:
                continue
            try:
                data = json.loads(text)
                if not isinstance(data, dict):
                    continue
                package, version = display_value(data.get('name')), display_value(data.get('version'))
            except (ValueError, TypeError):
                continue
        else:
            if member.name not in {'PKG-INFO', 'METADATA'}:
                continue
            # Parse headers only as inert text. Never import setup.py for metadata.
            data = Parser().parsestr(text, headersonly=True)
            package, version = display_value(data.get('Name')), display_value(data.get('Version'))
        if package:
            candidates.append((len(member.parts), package, version))
    if not candidates:
        return dict(metadata_status='not_found_or_invalid')
    depth = min(row[0] for row in candidates)
    identities = {(p, v) for d, p, v in candidates if d == depth}
    if len(identities) != 1:
        return dict(metadata_status='conflicting_metadata')
    package, version = identities.pop()
    return dict(package_name=package, package_version=version,
                identity_source='package_manifest' if ecosystem == 'npm' else 'package_metadata',
                metadata_status='read', identity_note='Identity claimed by archive metadata; not independently verified.')


def package_identity(path, ecosystem):
    fallback = filename_identity(path)
    try:
        process = subprocess.run([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
            '--identity', str(Path(path).resolve()), ecosystem], capture_output=True,
            text=True, timeout=LIMITS['wall_seconds'])
        if process.returncode:
            fallback['metadata_status'] = 'worker_error'
            return fallback
        result = json.loads(process.stdout)
        return result if result.get('package_name') else {**fallback, **result}
    except (subprocess.TimeoutExpired, ValueError):
        fallback['metadata_status'] = 'unavailable'
        return fallback


def add_summary(output, path, ecosystem, identity=None, inspection=None):
    identity = identity if identity is not None else package_identity(path, ecosystem)
    score, threshold = output['model_score'], output['threshold']
    decision = output['decision']
    if decision == 'abstain':
        explanation = 'No maliciousness score was issued: ' + output['reason']
    elif decision == 'flag_for_review':
        explanation = (f'The model score ({score * 100:.2f}%) is at or above the '
                       f'validation-selected review threshold ({threshold * 100:.2f}%).')
    else:
        explanation = (f'The model score ({score * 100:.2f}%) is below the '
                       f'validation-selected review threshold ({threshold * 100:.2f}%). '
                       'This does not establish that the package is safe.')
    locations, capped_files = {}, 0
    for file in (inspection or {}).get('files', []):
        capped_files += bool(file.get('signals_truncated'))
        for signal in file.get('signals', []):
            group = locations.setdefault(signal['tag'], [])
            if len(group) < 3:
                group.append(dict(file_json=file['name_json'], line=signal['line'],
                                  column=signal['column'], raw_sha256=file['raw_sha256']))
    indicators = []
    for tag, count in output.get('static_cues', {}).items():
        if tag in CUES and count > 0:
            label, description = CUES[tag]
            indicators.append(dict(tag=tag, label=label, description=description,
                                   count=count, locations=locations.get(tag, [])))
    output.update(ecosystem=ecosystem, package_name=identity['package_name'],
                  package_version=identity.get('package_version'), package_identity=identity)
    output['summary'] = dict(package_name=identity['package_name'], package_version=identity.get('package_version'),
        decision={'flag_for_review': 'Flagged for review', 'abstain': 'Unable to assess reliably'}.get(decision, 'No flag in observed code'),
        maliciousness_score_percent=round(score * 100, 2) if score is not None else None,
        review_threshold_percent=round(threshold * 100, 2), score_note=SCORE_NOTE,
        decision_explanation=explanation, observed_indicators=indicators, evidence_note=CUE_NOTE,
        observation_note=('No additional review cues were recognized. A score-based flag is still possible; '
                          'absence of these cues does not establish safety.') if not indicators else None,
        count_note=(f'Cue counts are lower bounds: {capped_files} file(s) reached the per-file signal cap.'
                    if capped_files else None),
        guidance=guidance(decision, score, threshold, ecosystem, [c['tag'] for c in indicators]))
    return output


def format_summary(report):
    summary = report['summary']
    name = summary['package_name']
    if summary.get('package_version'):
        name += ' (version ' + summary['package_version'] + ')'
    score = summary['maliciousness_score_percent']
    lines = [f'Package: {name}', f'Ecosystem: {report["ecosystem"]}',
             f'Identity: {report["package_identity"]["identity_note"]}', '',
             f'Result: {summary["decision"]}',
             'Maliciousness model score: ' + (f'{score:.2f}%' if score is not None else 'Unavailable — detector abstained'),
             f'Review threshold: {summary["review_threshold_percent"]:.2f}%',
             summary['score_note'], '', 'Why this result:', summary['decision_explanation'], '']
    if summary.get('guidance'):
        lines.extend(format_guidance(summary['guidance']) + [''])
    lines.append('Observed reasons to inspect the code:')
    for cue in summary['observed_indicators']:
        lines.append(f'- {cue["label"]} ({cue["count"]}): {cue["description"]}')
        for location in cue['locations']:
            lines.append(f'    {location["file_json"]}, line {location["line"]}')
    if summary.get('observation_note'):
        lines.append(summary['observation_note'])
    if summary.get('count_note'):
        lines.append(summary['count_note'])
    lines.extend(['', summary['evidence_note'], 'Package code was not executed or extracted.'])
    return '\n'.join(lines)


if __name__ == '__main__':
    if len(sys.argv) != 4 or sys.argv[1] != '--identity' or sys.argv[3] not in {'pypi', 'npm'}:
        raise SystemExit('Isolated metadata worker only')
    resource.setrlimit(resource.RLIMIT_AS, (LIMITS['memory_bytes'], LIMITS['memory_bytes']))
    resource.setrlimit(resource.RLIMIT_CPU, (LIMITS['cpu_seconds'], LIMITS['cpu_seconds']))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    print(json.dumps(read_identity(sys.argv[2], sys.argv[3]), ensure_ascii=True))
