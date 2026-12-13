"""Build a human reading copy from the modular source of truth, without duplicating specs in Git."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECTIONS = (
    'product/domain', 'product/access-matrix', 'architecture/topology',
    'architecture/workflow', 'contracts/database', 'contracts/api',
    'security/invariants', 'security/identity', 'security/delegation', 'security/policy',
    'architecture/agent', 'contracts/tools', 'security/mcp', 'security/retrieval',
    'security/guardrails', 'architecture/runtime', 'security/audit', 'security/threat-model',
    'frontend/ui', 'testing/strategy', 'testing/evaluations', 'operations/deployment',
    'operations/agentsecops', 'engineering/workflow', 'engineering/learning',
    'engineering/defaults', 'engineering/references',
)
if __name__ == '__main__':
    target = ROOT / '.local/design.md'
    target.parent.mkdir(parents=True, exist_ok=True)
    text = ['# Enterprise Access Agent — technical specification\n\nGenerated reading copy. Edit the modular source files, not this export.\n']
    for section in SECTIONS:
        source = ROOT / f'docs/{section}.md'
        text.append(f'\n---\n\n<!-- Source: docs/{section}.md -->\n\n' + source.read_text())
    target.write_text('\n'.join(text), encoding='utf-8')
    print(target.relative_to(ROOT))
