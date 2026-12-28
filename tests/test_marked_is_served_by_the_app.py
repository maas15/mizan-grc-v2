"""The strategy form must not depend on an outside server.

The page script stopped at its first line when cdn.jsdelivr.net was blocked,
so the generate button submitted the form as a plain link and did nothing."""
import glob
import os
import re
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = 'js/vendor/marked-15.0.12.min.js'


def _read(path):
    with open(path, encoding='utf-8') as fh:
        return fh.read()


def test_no_template_loads_marked_from_outside():
    users = []
    for path in glob.glob(os.path.join(ROOT, 'templates', '*.html')):
        text = _read(path)
        assert not re.search(r'https?://[^"\']*/marked', text), path
        if LIB in text:
            users.append(os.path.basename(path))
    assert sorted(users) == ['domain.html', 'history.html', 'profile.html',
                             'shared.html']
    assert os.path.isfile(os.path.join(ROOT, 'static', LIB))


@pytest.mark.skipif(not shutil.which('node'), reason='node is not installed')
@pytest.mark.parametrize('with_library', [True, False])
def test_page_script_survives_its_first_lines(with_library):
    page = _read(os.path.join(ROOT, 'templates', 'domain.html'))
    start = page.index('/* ═══ MARKED CONFIGURATION')
    config = page[start:page.index('/* ═══ CSRF PROTECTION', start)]
    lib = _read(os.path.join(ROOT, 'static', LIB)) if with_library else ''
    check = ("if(!/<table>/.test(marked.parse('|a|b|\\n|-|-|\\n|1|2|')))"
             "throw new Error('no table');" if with_library else '')
    js = ("const vm=require('vm');const c={console:{error(){}}};c.window=c;"
          "c.self=c;vm.createContext(c);"
          "vm.runInContext(require('fs').readFileSync(0,'utf8'),c);")
    subprocess.run(['node', '-e', js], input=lib + '\n' + config + check,
                   text=True, check=True, capture_output=True)
