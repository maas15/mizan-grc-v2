import json
import re
from types import SimpleNamespace as NS

import pytest

from release_engine_v3.pr146_structured_pillars import (
    decode_pillar_native_reply, pillar_native_schema, render_structured_pillars,
    structured_pillar_prompt,
)
from release_engine_v3.rel32_table_schema_binding import schema_keys


def fixture_json(source):
    keys = schema_keys('pillar_initiatives')
    ids = ('governance', 'protection', 'identity_data', 'resilience')
    made = []
    for key, block in zip(ids, re.split(r'^### .*$', source, flags=re.M)[1:], strict=True):
        text = block.strip().splitlines()
        para = ' '.join(line.strip() for line in text if line.strip() and not line.lstrip().startswith('|'))
        rows = [[cell.strip() for cell in line.strip().strip('|').split('|')]
                for line in text if line.lstrip().startswith('|')][2:]
        made.append({'id': key, 'rationale': para, 'initiatives': [dict(zip(keys, row, strict=True)) for row in rows]})
    return json.dumps({'pillars': made}, ensure_ascii=False)


def sample():
    from tests.test_pr146_arabic_source_preservation import _structural_sections
    return fixture_json(_structural_sections()['pillars'])


def test_structured_renders_original_cells_and_only_declared_pillars():
    raw = sample()
    markdown = render_structured_pillars(raw)
    assert render_structured_pillars('```json\n' + raw + '\n```') == markdown
    assert len(re.findall('^### ', markdown, re.M)) == 4
    for item in json.loads(raw)['pillars']:
        for row in item['initiatives']:
            assert '| ' + ' | '.join(row.values()) + ' |' in markdown
    assert 'المسؤول' not in structured_pillar_prompt() or 'owner' in structured_pillar_prompt()


@pytest.mark.parametrize('bad,code',[
    ('short','count'), ('repeat','identity'), ('extra','fields'),
    ('empty','initiative_count'), ('column','row_fields'), ('split','cell'),
    ('placeholder','cell'), ('weak','content_contract'),
    ('preamble','invalid'), ('duplicate_key','duplicate_key'),
])
def test_bad_pillar_output_is_refused(bad,code):
    raw = sample()
    f = json.loads(raw)
    items = f['pillars']
    row = items[0]['initiatives'][0]
    if bad == 'short': items.pop()
    if bad == 'repeat': items[1]['id']=items[0]['id']
    if bad == 'extra': items[0]['outside']='غير مخصص'
    if bad == 'empty': items[0]['initiatives']=[]
    if bad == 'column': row.pop('owner')
    if bad == 'split': row['owner'] += '\n## خارطة الطريق'
    if bad == 'placeholder': row['owner']='غير محدد'
    if bad == 'weak': row['description']='فعل قصير'
    if bad == 'preamble': raw='مقدمة\n'+raw
    elif bad == 'duplicate_key': raw=raw.replace('"pillars":','"pillars": [], "pillars":',1)
    else: raw=json.dumps(f, ensure_ascii=False)
    with pytest.raises(ValueError, match='^pillar_json_'+code+'$'):
        render_structured_pillars(raw)


def test_native_transport_requires_complete_response():
    schema = pillar_native_schema()
    assert schema['required'] == ['pillars']
    reply = NS(stop_reason='end_turn',content=[NS(type='text',text=sample())])
    assert render_structured_pillars(decode_pillar_native_reply(reply))
    reply.stop_reason='max_tokens'
    with pytest.raises(ValueError,match='pillar_json_root'):
        render_structured_pillars(decode_pillar_native_reply(reply))
    reply.stop_reason='end_turn'
    reply.content.append(reply.content[-1])
    with pytest.raises(ValueError,match='pillar_json_root'):
        render_structured_pillars(decode_pillar_native_reply(reply))


def test_staging_model_requests_native_schema_and_preserves_fields(
        structural_application, monkeypatch):
    import inspect
    import anthropic
    app = structural_application
    raw = sample()
    seen = []
    assert 'output_config' in inspect.signature(
        anthropic.resources.messages.Messages.create).parameters

    def call(**kw):
        seen.append(kw)
        return NS(stop_reason='end_turn', content=[NS(type='text', text=raw)])

    monkeypatch.setattr(anthropic, 'Anthropic', lambda **kw: NS(messages=NS(create=call)))
    monkeypatch.setattr(app.config, 'AI_MODEL', 'claude-sonnet-4-6')
    result = app._generate_anthropic('return structured data', 'synthetic', 'ar',
                                    structured_pillars=True)
    assert result == raw
    sent, = seen
    assert sent['output_config'] == {'format': {
        'type':'json_schema', 'schema':pillar_native_schema()}}
    assert 'tools' not in sent


from tests.test_pr146_arabic_source_preservation import structural_application


def test_dependent_request_is_blocked_before_provider_on_bad_vision(
        structural_application, monkeypatch):
    from tests.test_pr146_arabic_source_preservation import _contract_context
    app = structural_application
    monkeypatch.setattr(app,'generate_ai_content',
                        lambda *a, **kw: pytest.fail('a rejected predecessor reached the provider'))
    context = _contract_context(generation_mode='consulting')
    domain = app.get_strategy_domain_context('Cyber Security', 'ar',
                                             selected_frameworks=context['frameworks'])
    with pytest.raises(app.RepairError, match='pillar_json_vision_unaccepted'):
        app.ai_repair_strategy_section(
            'pillars', {'vision':'## 1. الرؤية والأهداف\nغير محدد'}, 'ar',
            domain, request_context=context, fresh_pillars_json=True)



def test_preflight_rejects_incompatible_compiler_floor(monkeypatch):
    from release_engine_v3.rel32_compiler import PROVIDER_SECTION_MIN_ROWS
    monkeypatch.setitem(PROVIDER_SECTION_MIN_ROWS, 'pillars', 99)
    with pytest.raises(ValueError, match='pillar_schema_configuration_invalid'):
        structured_pillar_prompt()
