"""npm model inference over bounded inert source and lifecycle-script text."""
from datetime import datetime, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'models'))
sys.path.insert(0, str(ROOT / 'extract'))
from pilot import load_model, sha256, feature_matrix, numeric_probability
from inspect_npm import isolated_inspect
from npm_cues import isolated_cues
from report_summary import add_summary

DEFAULT_MODEL = ROOT / 'results/extension_app_v1/npm_model.npz'


def scan_npm(path, model_path=None):
    path = Path(path).resolve(strict=True)
    if not path.is_file():
        raise ValueError('Choose a regular package archive')
    model, metadata = load_model(Path(model_path or DEFAULT_MODEL))
    if metadata.get('ecosystem') != 'npm':
        raise ValueError('Select an npm-trained model for npm archives')
    if metadata.get('predictor_helper_sha256') and sha256(ROOT / 'models/pilot.py') != metadata['predictor_helper_sha256']:
        raise ValueError('Runtime predictor differs from exported model policy')
    if metadata.get('signature_helper_sha256') and sha256(ROOT / 'extract/inspect_source.py') != metadata['signature_helper_sha256']:
        raise ValueError('Runtime signature helper differs from exported model policy')
    for filename, key in [('bounded_reader.py', 'reader_sha256'), ('inspect_npm.py', 'inspection_sha256')]:
        if sha256(ROOT / 'extract' / filename) != metadata[key]:
            raise ValueError('Runtime npm reader/representation differs from model policy')
    digest = sha256(path)
    result = isolated_inspect(path)
    if sha256(path) != digest:
        raise ValueError('Archive changed during inspection')
    view = result.get('view', {})
    output = dict(ecosystem='npm', archive_sha256=digest, utc=datetime.now(timezone.utc).isoformat(),
        decision='abstain', model_score=None, threshold=float(model['threshold'][0]),
        archive_status=result['status'], selected_text_complete=result['selected_text_complete'],
        view_coverage={k: v for k, v in view.items() if k != 'shingles'},
        static_cues=result.get('cues', {}), no_execution=True, no_extraction=True,
        scope='Research model; presumed controls; uncalibrated score; no safety verification',
        model_sha256=metadata['model_sha256'])
    if result['status'] != 'ok' or not result['selected_text_complete']:
        output['reason'] = 'Incomplete or unsupported archive observation'
    elif result.get('invalid_root_manifests'):
        output['reason'] = 'Root package manifest could not be interpreted as inert JSON'
    elif not view.get('shingle_count') or view.get('chars_truncated') or view.get('tokens_truncated'):
        output['reason'] = 'Empty, short or truncated npm observation'
    else:
        score = float(numeric_probability(feature_matrix([view['shingles']]), model)[0])
        output.update(model_score=score, decision='flag_for_review' if score >= output['threshold'] else 'no_flag_in_observed_npm',
                      reason='Static lexical model output; lifecycle scripts were never run')
    # Presentation-only review cues from a separate isolated lexical worker. They never
    # enter the model; a cue-worker failure leaves the verdict and score unchanged.
    cues = isolated_cues(path)
    output['review_cue_scan'] = dict(status=cues['status'], version=cues['inspection_version'],
                                     files_scanned=cues.get('files_scanned', 0),
                                     signals_truncated_files=cues.get('signals_truncated_files', 0))
    if cues['status'] == 'ok':
        merged = dict(output['static_cues'])
        for tag, count in cues['cue_counts'].items():
            merged[tag] = merged.get(tag, 0) + count
        output['static_cues'] = dict(sorted(merged.items()))
    output = add_summary(output, path, 'npm', inspection=cues if cues['status'] == 'ok' else None)
    if sha256(path) != digest:
        raise ValueError('Archive changed during metadata inspection')
    return output
