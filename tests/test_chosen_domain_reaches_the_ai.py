"""The expert who writes is that of the domain chosen on the page."""
import pytest

import app

QUALITY = 'اكتب استراتيجية جودة لمصنع. ممنوع الأمن السيبراني وعمليات SOC و siem.'


@pytest.fixture
def heard(monkeypatch):
    said = []
    monkeypatch.setattr(app, 'get_ai_provider', lambda *_a, **_k: 'anthropic')
    monkeypatch.setattr(app, '_generate_anthropic',
                        lambda system, prompt, language='en': said.append(system) or 'نص')
    return said


@pytest.mark.parametrize('domain', ['المعايير العالمية', 'Global Standards'])
def test_a_request_uses_its_own_domain(heard, domain):
    with app.app.test_request_context('/', method='POST', json={'domain': domain}):
        app.generate_ai_content(QUALITY, 'ar', content_type='strategy')
    assert 'خبير في استراتيجيات الأمن السيبراني' not in heard[0]
    assert 'المعايير' in heard[0][:120]


def test_a_background_task_uses_its_own_domain(heard, monkeypatch):
    monkeypatch.setattr(app, 'check_token_quota', lambda _u: (True, 0, 10))

    @app._finish_what_was_started
    def task(task_id, user_id, data):
        return app._generate_ai_content_for_user(None, QUALITY, 'ar', content_type='policy')

    task('t', 1, {'domain': 'إدارة البيانات'})
    assert 'خبير في حوكمة البيانات' in heard[0][:80]
    assert app._ASKED_DOMAIN.get() == ''


def test_every_domain_has_its_expert(heard):
    for name in ('Cyber Security', 'Data Management', 'Artificial Intelligence',
                 'Digital Transformation', 'Enterprise Risk Management', 'Global Standards'):
        with app.app.test_request_context('/', method='POST', json={'domain': name}):
            assert app._chosen_domain() == (True, name)


def test_no_domain_and_several_domains(heard):
    with app.app.test_request_context('/', method='POST', json={}):
        assert app._chosen_domain() == (False, None)
    with app.app.test_request_context('/', method='POST', json={'domain': 'خطة متكاملة'}):
        assert app._chosen_domain() == (True, None)


def test_the_timeline_names_every_logged_action():
    import re
    import pathlib
    source = pathlib.Path(app.__file__).read_text(encoding='utf-8')
    logged = set(re.findall(r"log_action\([^,()]*(?:\[[^\]]*\])?, *'([a-z_]+)'", source))
    logged |= set(re.findall(r"'(pipe_[a-z]+_to_tasks)'", source))
    missing = {a for a in logged if a not in app._ACTIVITY_WORDS and a != 'export_'}
    assert not missing
