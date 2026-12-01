#!/usr/bin/env python3
"""Offline PERC research prototype. No network I/O or scan orchestration."""
import argparse
import collections
import hashlib
import json
import math
import re
import sys
from pathlib import Path

SCHEMA = 'perc-0.1'
MAX_ROWS = 100_000
MAX_BYTES = 64 * 1024 * 1024
TOKEN = re.compile(r'^[a-zA-Z0-9_.:+-]{1,128}$')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()


def load(path):
    p = Path(path)
    require(p.stat().st_size <= MAX_BYTES, 'input too large')
    return json.loads(p.read_text(encoding='utf-8'))


def write(obj, path):
    text = json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + '\n'
    if path:
        Path(path).write_text(text, encoding='utf-8')
    else:
        print(text, end='')


def token(value):
    require(isinstance(value, str) and TOKEN.fullmatch(value), 'invalid identifier')
    return value


def feature(row):
    # A single joint categorical feature: no independence assumption between
    # port convention and protocol observation. Ignore self-reported products.
    a = token(row.get('port_hint') or 'unknown')
    b = token(row.get('observed_protocol') or 'unknown')
    return json.dumps([a, b], separators=(',', ':'))


def validate_rows(rows):
    require(isinstance(rows, list) and 0 < len(rows) <= MAX_ROWS, 'expected nonempty row array')
    seen = set()
    for row in rows:
        require(isinstance(row, dict), 'row must be object')
        uid = token(row.get('unit_id'))
        require(uid not in seen, 'duplicate independent unit in split')
        seen.add(uid)
        token(row.get('label'))
        feature(row)
    return seen


def distinct(*sets):
    combined = set()
    for s in sets:
        require(not (combined & s), 'unit leakage across splits')
        combined.update(s)


def train(rows, threshold=0.9, alpha=0.5):
    ids = validate_rows(rows)
    require(0 < threshold <= 1 and math.isfinite(alpha) and alpha > 0, 'invalid hyperparameters')
    labels = sorted({r['label'] for r in rows})
    require(len(labels) >= 2, 'need at least two ground-truth classes')
    counts = collections.defaultdict(collections.Counter)
    for row in rows:
        counts[feature(row)][row['label']] += 1
    return {'schema': SCHEMA, 'method': 'joint-categorical-dirichlet', 'labels': labels,
            'counts': {k: dict(v) for k, v in counts.items()}, 'alpha': alpha,
            'threshold': threshold, 'train_units': sorted(ids), 'training_sha256': digest(rows)}


def predict(model, row):
    key = feature(row)
    counts = model['counts'].get(key)
    if not counts:
        return {'decision': 'abstain', 'reason': 'unseen_feature', 'scores': None, 'label': None}
    labels = model['labels']
    alpha = model['alpha']
    total = sum(counts.values()) + alpha * len(labels)
    scores = {label: (counts.get(label, 0) + alpha) / total for label in labels}
    best = max(labels, key=lambda k: scores[k])
    p = scores[best]
    entropy = -sum(x * math.log2(x) for x in scores.values())
    # These are model estimates, not individually guaranteed probabilities.
    ties = sum(math.isclose(x, p, rel_tol=0, abs_tol=1e-12) for x in scores.values()) > 1
    accepted = p >= model['threshold'] and not ties
    return {'decision': 'report' if accepted else 'abstain',
            'reason': 'threshold_met' if accepted else 'tie_or_low_score',
            'label': best if accepted else None, 'scores': scores, 'entropy_bits': entropy}


def metrics(model, rows):
    validate_rows(rows)
    n = len(rows)
    accepted = errors = hint_correct = hint_reported = 0
    brier = 0.0
    scored = 0
    unknown = 0
    for row in rows:
        result = predict(model, row)
        if result['decision'] == 'report':
            accepted += 1
            errors += result['label'] != row['label']
        hint = row.get('port_hint')
        if hint and hint != 'unknown':
            hint_reported += 1
            hint_correct += hint == row['label']
        if result['scores'] is not None:
            scored += 1
            brier += sum((v - float(k == row['label'])) ** 2 for k, v in result['scores'].items())
            # True class outside fitted label universe: one additional squared error.
            if row['label'] not in result['scores']:
                brier += 1
        else:
            unknown += 1
    return {'n': n, 'accepted': accepted, 'errors': errors, 'coverage': accepted/n,
            'selective_error': errors/accepted if accepted else None,
            'multiclass_brier_on_scored': brier/scored if scored else None,
            'scored': scored, 'unseen_features': unknown,
            'port_hint_baseline': {'accepted': hint_reported, 'errors': hint_reported-hint_correct,
                                   'coverage': hint_reported/n,
                                   'selective_error': (hint_reported-hint_correct)/hint_reported if hint_reported else None}}


def certify(model, rows, epsilon=0.05, delta=0.05):
    ids = validate_rows(rows)
    distinct(set(model['train_units']), ids)
    require(0 < epsilon < 1 and 0 < delta < 1, 'epsilon/delta must be in (0,1)')
    m = metrics(model, rows)
    n = m['accepted']
    upper = min(1.0, m['selective_error'] + math.sqrt(math.log(1/delta)/(2*n))) if n else None
    return {'schema': SCHEMA, 'model_sha256': digest(model), 'validation_sha256': digest(rows),
            'validation_units': sorted(ids), 'epsilon': epsilon, 'delta': delta,
            'metrics': m, 'risk_upper_bound': upper,
            'certified': upper is not None and upper <= epsilon,
            'assumptions': 'Fixed rule selected without validation data; independent identically distributed units; same deployment distribution; one validation use. Unit IDs alone cannot establish independence.'}


def evaluate(model, certificate, rows):
    ids = validate_rows(rows)
    require(certificate['model_sha256'] == digest(model), 'certificate model mismatch')
    distinct(set(model['train_units']), set(certificate['validation_units']), ids)
    return {'schema': SCHEMA, 'model_sha256': digest(model), 'certificate_sha256': digest(certificate),
            'test_sha256': digest(rows), 'validation_certified': certificate['certified'],
            'metrics': metrics(model, rows), 'warning': 'Test results are descriptive; certificate is conditional on stated assumptions.'}


def assess_scan(model, scan):
    require(scan.get('schema_version') == '1.0' and isinstance(scan.get('hosts'), list), 'expected Nmor JSON scan schema 1.0')
    output = []
    for host in scan['hosts']:
        for port in host['ports']:
            if port['state'] != 'open':
                continue
            identity = port['service_identity']
            row = {'port_hint': identity.get('port_hint'), 'observed_protocol': identity.get('observed_protocol') if identity.get('evidence') == 'protocol_observed' else None}
            result = predict(model, row)
            output.append({'target': host['ip'], 'port': port['port'], 'observation_sha256': digest(port),
                           'features': row, 'model_estimate': result})
    return {'schema': SCHEMA, 'scan_sha256': digest(scan), 'model_sha256': digest(model),
            'results': output, 'warning': 'Offline estimates; not certified for this scan, and not product/version or vulnerability claims.'}


def correlate(inventory, catalog):
    """Exact, operator-provided software inventory only; no inferred CVE hits."""
    require(isinstance(inventory, list) and isinstance(catalog, list), 'expected arrays')
    require(len(inventory) <= MAX_ROWS and len(catalog) <= MAX_ROWS, 'too many records')
    index = collections.defaultdict(list)
    for record in catalog:
        key = tuple(token(record.get(k)) for k in ('vendor', 'product', 'version'))
        cve = record.get('cve')
        require(isinstance(cve, str) and re.fullmatch(r'CVE-\d{4}-\d{4,}', cve), 'invalid CVE ID')
        require(isinstance(record.get('source'), str) and record['source'].strip(), 'catalog source required')
        index[key].append(record)
    output = []
    for item in inventory:
        require(item.get('evidence') == 'operator_verified_inventory', 'trusted inventory declaration required; banners not accepted')
        key = tuple(token(item.get(k)) for k in ('vendor', 'product', 'version'))
        require(isinstance(item.get('source'), str) and item['source'].strip(), 'inventory source required')
        matches = index.get(key, [])
        output.append({'inventory_sha256': digest(item), 'component': dict(zip(('vendor','product','version'),key)),
                       'status': 'candidate_for_review' if matches else 'no_catalog_match',
                       'candidates': [{'cve': r['cve'], 'catalog_source': r['source'], 'record_sha256': digest(r)} for r in matches]})
    return {'schema': SCHEMA, 'inventory_sha256': digest(inventory), 'catalog_sha256': digest(catalog), 'results': output,
            'warning': 'Local exact-match catalog only. Operator declaration is not verified by this program. Patch backports/configuration may change applicability; absence of a match is not safety.'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='cmd', required=True)
    for cmd, fields in [('train', ['training']), ('certify', ['model','validation']), ('evaluate', ['model','certificate','test']), ('assess', ['model','scan']), ('correlate', ['inventory','catalog'])]:
        p = sub.add_parser(cmd)
        for field in fields:
            p.add_argument(field)
        p.add_argument('-o', '--output')
        if cmd == 'train':
            p.add_argument('--threshold', type=float, default=0.9)
            p.add_argument('--alpha', type=float, default=0.5)
        if cmd == 'certify':
            p.add_argument('--epsilon', type=float, default=0.05)
            p.add_argument('--delta', type=float, default=0.05)
    args = parser.parse_args(argv)
    try:
        if args.cmd == 'train': out = train(load(args.training), args.threshold, args.alpha)
        elif args.cmd == 'certify': out = certify(load(args.model), load(args.validation), args.epsilon, args.delta)
        elif args.cmd == 'evaluate': out = evaluate(load(args.model), load(args.certificate), load(args.test))
        elif args.cmd == 'assess': out = assess_scan(load(args.model), load(args.scan))
        else: out = correlate(load(args.inventory), load(args.catalog))
        write(out, args.output)
        return 0
    except (ValueError, OSError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        print(f'perc: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
