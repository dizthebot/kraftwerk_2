#!/usr/bin/env python3
"""Parses a corpus of our own templates with jinja2 and with kraftwerk-model
--jinja --emit=ast and prints one line per template where the two disagree
on whether it parses, then "agree N/M"."""

import os
import subprocess
import sys
import tempfile

import jinja2
import jinja2.ext
import jinja2.nodes

tool = sys.argv[1]
CORPUS = [
    "plain text only",
    "{{ x }}",
    "{{ a.b.c[0]['d'] }}",
    "{{ x | upper | replace('a', 'b') }}",
    "{{ x if y else z }}",
    "{{ x if y }}",
    "{{ -x ** 2 }}",
    "{{ not a and b or c }}",
    "{{ a in b and c not in d }}",
    "{{ 'a' ~ 'b' ~ 1 }}",
    "{{ [1, 2, 3] | join(', ') }}",
    "{{ {'a': 1, 'b': [2]} }}",
    "{{ (1, 2) }}",
    "{{ () }}",
    "{{ f(a, b=1, *c, **d) }}",
    "{{ x is defined }}",
    "{{ x is not none }}",
    "{{ x is divisibleby 3 }}",
    "{{ x is sameas(y) }}",
    "{{ x[1:2] }} {{ x[::-1] }} {{ x[:] }}",
    "{{ 1_000 + 1.5e3 }}",
    "{{ 'it\\'s' \"q\" }}",
    "{% if a %}1{% elif b %}2{% else %}3{% endif %}",
    "{% for k, v in d.items() if v recursive %}{{ loop(v) }}{% else %}e{% endfor %}",
    "{% for m in messages %}{% if loop.first %}{% continue %}{% endif %}{% endfor %}",
    "{% set x = 1 %}{% set a, b = 1, 2 %}{% set ns.y = 2 %}",
    "{% set x %}block{% endset %}",
    "{% set x | upper %}block{% endset %}",
    "{% macro m(a, b=2) %}{{ a }}{% endmacro %}{{ m(1) }}",
    "{% call m(1) %}inner{% endcall %}",
    "{% call(x) m(1) %}{{ x }}{% endcall %}",
    "{% filter upper %}text{% endfilter %}",
    "{% raw %}{{ not parsed }}{% endraw %}",
    "{#- comment -#} {{- x -}} {%- if y -%} z {%- endif -%}",
    "{% with a = 1, b = 2 %}{{ a }}{% endwith %}",
    "{% generation %}x{% endgeneration %}",
    # Broken.
    "{{ x ",
    "{% if a %}no end",
    "{% endif %}",
    "{{ x + }}",
    "{{ (1, 2 }}",
    "{% for in x %}{% endfor %}",
    "{% for x y %}{% endfor %}",
    "{{ x | }}",
    "{{ 'unclosed }}",
    "{% frobnicate %}",
    "{{ }}",
    "{% if a %}{% else %}{% else %}{% endif %}",
    "{{ a.1 }}",
    "{{ x is }}",
]


class Gen(jinja2.ext.Extension):
    tags = {"generation"}

    def parse(self, parser):
        lineno = next(parser.stream).lineno
        body = parser.parse_statements(("name:endgeneration",), drop_needle=True)
        return jinja2.nodes.Scope(body).set_lineno(lineno)


env = jinja2.Environment(extensions=[Gen, "jinja2.ext.loopcontrols",
                                     "jinja2.ext.do"])
agree = 0
with tempfile.TemporaryDirectory() as d:
    for i, src in enumerate(CORPUS):
        try:
            env.parse(src)
            ref = True
        except jinja2.TemplateSyntaxError:
            ref = False
        p = os.path.join(d, f"{i}.jinja")
        with open(p, "w") as f:
            f.write(src)
        out = subprocess.run([tool, p, "--jinja", "--emit=ast"],
                             capture_output=True, text=True).stdout
        ours = not any(l.startswith("error ") for l in out.splitlines())
        if ours == ref:
            agree += 1
        else:
            print(f"disagree: {src!r} jinja2={ref} ours={ours}")
print(f"agree {agree}/{len(CORPUS)}")
