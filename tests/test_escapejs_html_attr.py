"""escapeJs подставляется в double-quoted HTML-атрибуты (onclick=...) страниц.

Backslash не защищает кавычку от HTML-парсера: `\\"` закрывает атрибут так же,
как `"`. Значит `"` и `&` обязаны уходить HTML-сущностями (`&quot;`, `&amp;`),
иначе имя ключа или пира с кавычкой создаёт обработчик вроде onmouseover.
"""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEMPLATES = os.path.join(ROOT, 'templates')
FILES = ('server.html', 'my_connections.html', 'users.html')


def _escapejs_body(source):
    """Текст функции escapeJs до следующего объявления."""
    start = source.index('function escapeJs(')
    ends = [position for position in (
        source.find('\n    function ', start + 1),
        source.find('\n    async function ', start + 1),
        source.find('\n    // ', start + 1),
    ) if position > 0]
    return source[start:min(ends) if ends else start + 600]


class EscapeJsHtmlAttributeTests(unittest.TestCase):
    def _source(self, name):
        with open(os.path.join(TEMPLATES, name), encoding='utf-8') as handle:
            return handle.read()

    def test_quote_and_ampersand_are_html_entities(self):
        for name in FILES:
            body = _escapejs_body(self._source(name))
            with self.subTest(template=name):
                self.assertIn('&quot;', body,
                              'кавычка должна быть HTML-сущностью, а не \\"')
                self.assertIn('&amp;', body,
                              '& обязана экранироваться, иначе &#39; станет кавычкой')

    def test_every_call_site_stays_in_an_html_attribute(self):
        for name in FILES:
            for number, line in enumerate(self._source(name).splitlines(), 1):
                if 'escapeJs(' not in line or 'function escapeJs' in line:
                    continue
                with self.subTest(template=name, line=number):
                    self.assertRegex(
                        line, r'(onclick|onchange|oninput|title)=',
                        'escapeJs вне HTML-атрибута: там нужен другой экранировщик')


if __name__ == '__main__':
    unittest.main()
