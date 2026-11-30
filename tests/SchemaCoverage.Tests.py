"""Offline JSON Schema regression; requires the jsonschema Python package."""
import copy
import json
from pathlib import Path

from jsonschema import Draft7Validator

root = Path(__file__).resolve().parent.parent
schema = json.loads((root / 'schemas/diagnostic.schema.json').read_text(encoding='utf-8'))
validator = Draft7Validator(schema)
document = {
    'schemaVersion': '1.0.0',
    'run': {'id': 'synthetic', 'toolVersion': '0.2.2-preview', 'mode': 'simple',
            'language': 'en', 'synthetic': True, 'startedAt': '2026-01-01T00:00:00Z',
            'finishedAt': '2026-01-01T00:00:01Z'},
    'storage': {'physicalDisks': [{'diskRef': 'device-0', 'diskType': 'nvme',
        'reliability': {'coverage': 'partial', 'confidence': 'medium', 'predictFailure': None,
                        'predictionSource': None, 'sources': {}, 'metrics': {}, 'metricSources': {}},
        'smartNative': {'state': 'ok', 'identity': 'verified', 'attention': '',
                        'sources': {'nvmeHealthLog': 'ok'}, 'sourceWin32': {},
                        'metrics': {'temperatureC': 38}, 'metricSources': {'temperatureC': 'native-nvme'},
                        'divergences': [], 'limitations': {}}}]}}
Draft7Validator.check_schema(schema)
for value, expected in [(None, True), ('wmi', True), ('native', True), ('other', False), (42, False)]:
    instance = copy.deepcopy(document)
    instance['storage']['physicalDisks'][0]['reliability']['predictionSource'] = value
    errors = list(validator.iter_errors(instance))
    assert (not errors) == expected, (value, [e.message for e in errors])
    print(f'PASS predictionSource={value!r} valid={expected}')
