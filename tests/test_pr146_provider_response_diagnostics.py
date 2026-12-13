"""Offline check of privacy-safe metadata in the real Anthropic call wrapper."""
import ast
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.mark.parametrize(('reason', 'usage', 'expected'), [
    ('max_tokens', SimpleNamespace(output_tokens=8192), 'stop_reason=max_tokens, output_tokens=8192'),
    ('end_turn', SimpleNamespace(output_tokens=4231), 'stop_reason=end_turn, output_tokens=4231'),
    ('do not log this string', SimpleNamespace(output_tokens='unexpected'), 'stop_reason=unknown, output_tokens=unknown'),
    (None, None, 'stop_reason=unknown, output_tokens=unknown'),
])
def test_anthropic_response_log_only_emits_safe_metadata(monkeypatch, capsys, reason, usage, expected):
    source = Path(__file__).resolve().parents[1] / 'app.py'
    tree = ast.parse(source.read_text(encoding='utf-8'))
    wrapper = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                   and node.name == '_generate_anthropic')
    body = 'mock content that must not appear in the diagnostic'
    def reply(**kwargs):
        assert kwargs['max_tokens'] == 8192
        return SimpleNamespace(content=[SimpleNamespace(text=body)], stop_reason=reason, usage=usage)
    monkeypatch.setitem(sys.modules, 'anthropic', SimpleNamespace(
        Anthropic=lambda **kwargs: SimpleNamespace(messages=SimpleNamespace(create=reply))))
    scope = {'config': SimpleNamespace(AI_CALL_TIMEOUT_SECONDS=120, AI_MODEL=None, ANTHROPIC_API_KEY='offline'),
             '_resolve_provider_timeout_excs': lambda provider: (TimeoutError,)}
    exec(compile(ast.Module(body=[wrapper], type_ignores=[]), str(source), 'exec'), scope)
    assert scope['_generate_anthropic']('private system context', 'private input payload') == body
    logged = capsys.readouterr().out
    assert expected in logged and body not in logged and 'private input' not in logged
    assert 'do not log this string' not in logged
