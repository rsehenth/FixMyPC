"""Offline instruction-contract and simulated host scenarios; not agent integration tests."""
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / 'SKILL.md', ROOT / 'adapters/codex/AGENTS.md', ROOT / 'adapters/claude/README.md']


def simulated_run(*, local=True, allowed=True, consent=True, host='none', host_approved=False, token='valid', changed=False):
    """Test-only model. Records actions; never runs commands or collectors."""
    events = []
    if not local or not allowed:
        return ['explain_unavailable']
    events += ['plan', 'show_plan']
    if not consent:
        return events
    if token != 'valid' or changed:
        return events + ['replan', 'require_fresh_consent']
    if host == 'approval':
        events += ['request_host_approval']
        if not host_approved:
            return events + ['await_host_approval']
    if host == 'blocked':
        return events + ['stop_blocked']
    events += ['execute_exact', 'read_console', 'read_sanitized', 'present_report']
    return events


class InstructionContract(unittest.TestCase):
    def test_all_agent_documents_state_the_gates(self):
        for path in DOCS:
            with self.subTest(path=path.name):
                text = path.read_text(encoding='utf-8')
                for phrase in ('Before `-Plan`', 'effective policy', 'tool', 'approval', 'expired', 'sanitized', 'report.html'):
                    # Root skill uses an equivalent, longer preflight sentence.
                    if path.name == 'SKILL.md' and phrase == 'Before `-Plan`':
                        phrase = 'Before generating a `-Plan` token'
                    self.assertIn(phrase, text)
                self.assertNotIn('Prefer letting the person run the command', text)
                self.assertIn('Manual', text)

    def test_simulated_host_scenarios(self):
        self.assertEqual(simulated_run()[-4:], ['execute_exact', 'read_console', 'read_sanitized', 'present_report'])
        self.assertEqual(simulated_run(host='approval')[-1], 'await_host_approval')
        approved = simulated_run(host='approval', host_approved=True)
        self.assertLess(approved.index('request_host_approval'), approved.index('execute_exact'))
        self.assertEqual(simulated_run(local=False), ['explain_unavailable'])
        self.assertEqual(simulated_run(allowed=False), ['explain_unavailable'])
        self.assertEqual(simulated_run(host='blocked')[-1], 'stop_blocked')
        self.assertNotIn('execute_exact', simulated_run(host='blocked'))
        self.assertNotIn('execute_exact', simulated_run(consent=False))
        for kwargs in ({'token': 'expired'}, {'changed': True}):
            self.assertEqual(simulated_run(**kwargs)[-2:], ['replan', 'require_fresh_consent'])
            self.assertNotIn('execute_exact', simulated_run(**kwargs))

    def test_fixture_is_synthetic(self):
        fixture = json.loads((ROOT / 'tests/fixtures/diag-slow-use.json').read_text(encoding='utf-8-sig'))
        self.assertIsInstance(fixture, dict)


if __name__ == '__main__':
    unittest.main()
