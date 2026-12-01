"""Export immutable experiment baselines with explicit inference dependency checks."""
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
from pilot import sha256


def main():
    source = ROOT / 'results/extension_v1'
    output = ROOT / 'results/extension_app_v1'
    if output.exists():
        raise FileExistsError(output)
    run = json.loads((source / 'run.json').read_text())
    if run['status'] != 'complete':
        raise ValueError('Experiment incomplete')
    for name, digest in run['output_sha256'].items():
        if sha256(source / name) != digest:
            raise ValueError('Experiment artifacts changed')
    output.mkdir(exist_ok=False)
    for ecosystem in ['pypi', 'npm']:
        filename = f'{ecosystem}_model.npz'
        (output / filename).write_bytes((source / filename).read_bytes())
        metadata = json.loads((source / f'{ecosystem}_model.json').read_text())
        metadata['predictor_helper_sha256'] = sha256(ROOT / 'models/pilot.py')
        metadata['signature_helper_sha256'] = sha256(ROOT / 'extract/inspect_source.py')
        metadata['source_experiment_manifest_sha256'] = sha256(source / 'run.json')
        (output / f'{ecosystem}_model.json').write_text(json.dumps(metadata, indent=2) + '\n')
    (output / 'run.json').write_text(json.dumps(dict(status='complete', utc=datetime.now(timezone.utc).isoformat(),
        source_run_sha256=sha256(source / 'run.json'), code_sha256=sha256(Path(__file__)),
        output_sha256={p.name: sha256(p) for p in output.iterdir()}), indent=2) + '\n')
    print('Exported predefined PyPI and npm baseline models without refitting or performance selection')


if __name__ == '__main__':
    main()
