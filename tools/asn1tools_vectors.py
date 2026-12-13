#!/usr/bin/env python3

# -*- coding: UTF-8 -*-
#/**
# * Software Name : pycrate
# * Version : 0.4
# *
# * Copyright 2026. Gabriel Ferreira
# *
# * This program is free software: you can redistribute it and/or modify
# * it under the terms of the GNU General Public License version 2 as published
# * by the Free Software Foundation.
# *
# *--------------------------------------------------------
# * File Name : tools/asn1tools_vectors.py
# * Created : 2026-12-08
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Extracts test vectors from the test suite of asn1tools

    https://github.com/eerimoq/asn1tools (MIT license)

and writes them as JSON, as used by test/test_xchk_asn1tools.py:

    asn1tools_vectors.py /path/to/asn1tools test/res/asn1tools

This creates asn1tools_vectors.json, and asn1tools_vectors_large.json.xz for
the vectors with an encoding longer than 1024 octets (fragmentation tests).

The test files (tests/test_uper.py, test_per.py, test_oer.py, test_jer.py,
test_ber.py and test_der.py) are parsed with the ast module, nothing of
asn1tools is imported nor executed. A vector is extracted when:

- it goes through assert_encode_decode() or assert_encode_decode_string(),
  which check the encoding of the value and the decoding of the bytes,
- with a specification compiled from an inline string by compile_string()
  without any option (the ones compiled from files are not extracted),
- and with a type name, a value and an encoding which are literals (no
  datetime object, no value built by a function).

The ASN.1 specifications are written on a single line in asn1tools: they are
laid out here with one assignment per line, as required by pycrate_asn1c.
Values are kept as in asn1tools, with a JSON mapping for bytes ({"$b": hex}),
tuple ({"$t": [...]}) and non-finite or negative zero float ({"$f": repr}).
"""

import ast
import json
import lzma
import os
import re
import subprocess
import sys


TEST_FILES = ('test_uper.py', 'test_per.py', 'test_oer.py', 'test_jer.py',
              'test_ber.py', 'test_der.py')

CHECKERS = ('assert_encode_decode', 'assert_encode_decode_string')


class NotLiteral(Exception):
    pass


def literal(node, env):
    """evaluates a literal expression, without executing anything"""
    if isinstance(node, ast.Constant):
        return node.value
    elif isinstance(node, ast.Tuple):
        return tuple(literal(e, env) for e in node.elts)
    elif isinstance(node, ast.List):
        return [literal(e, env) for e in node.elts]
    elif isinstance(node, ast.Dict):
        return {literal(k, env): literal(v, env) for k, v in zip(node.keys, node.values)}
    elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        return -literal(node.operand, env)
    elif isinstance(node, ast.BinOp):
        l, r = literal(node.left, env), literal(node.right, env)
        if isinstance(node.op, ast.Add):
            return l + r
        elif isinstance(node.op, ast.Sub):
            return l - r
        elif isinstance(node.op, ast.Mult):
            for a, b in ((l, r), (r, l)):
                if isinstance(a, (bytes, str, list)) and (not isinstance(b, int) or b > 100000):
                    raise NotLiteral('repetition')
            return l * r
        raise NotLiteral('operator')
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
    and node.func.id == 'float' and len(node.args) == 1 \
    and isinstance(node.args[0], ast.Constant) and not node.keywords:
        return float(node.args[0].value)
    elif isinstance(node, ast.Name) and node.id in env \
    and not isinstance(env[node.id], ast.AST):
        return env[node.id]
    raise NotLiteral(type(node).__name__)


_RE_ASSIGN = re.compile(
    r'(?<![\w-])(?:[a-z][\w-]*\s+[A-Z][\w-]*(?:\s+[A-Z][\w-]*)?|[A-Z][\w-]*)'
    r'\s*(?:\{[^{}]*\}\s*)?::=')

def layout(spec):
    """sets one assignment per line"""
    head, body = spec.split('BEGIN', 1)
    body = re.sub(r'\s*END\s*$', '', body)
    body = _RE_ASSIGN.sub(lambda m: '\n' + m.group(0), body)
    body = '\n'.join(' '.join(l.split()) for l in body.split('\n') if l.strip())
    return ' '.join(head.split()) + ' BEGIN\n' + body + '\nEND'


def checker(node):
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
        call = node.value
        if isinstance(call.func, ast.Attribute) and call.func.attr in CHECKERS \
        and isinstance(call.func.value, ast.Name) and call.func.value.id == 'self' \
        and len(call.args) == 4 and not call.keywords \
        and isinstance(call.args[0], ast.Name):
            return call.args
    return None


def extract(path):
    with open(path, 'r', encoding='utf-8') as fd:
        tree = ast.parse(fd.read())
    groups = []
    for cls in tree.body:
        if not isinstance(cls, ast.ClassDef):
            continue
        for fn in cls.body:
            if not isinstance(fn, ast.FunctionDef) or not fn.name.startswith('test'):
                continue
            specs, env, cur = {}, {}, {}

            def add(var, tname, value, enc):
                if var not in specs or not isinstance(tname, str) \
                or not isinstance(enc, bytes):
                    return
                spec = specs[var]
                if id(spec) not in cur:
                    cur[id(spec)] = {'file': os.path.basename(path),
                                     'test': fn.name,
                                     'line': spec[2],
                                     'codec': spec[1],
                                     'spec': layout(spec[0]),
                                     'vectors': []}
                    groups.append(cur[id(spec)])
                cur[id(spec)]['vectors'].append((tname, value, enc))

            for st in fn.body:
                if isinstance(st, ast.Assign) and len(st.targets) == 1 \
                and isinstance(st.targets[0], ast.Name):
                    name, val = st.targets[0].id, st.value
                    if isinstance(val, ast.Call) and isinstance(val.func, ast.Attribute) \
                    and val.func.attr.startswith('compile_'):
                        specs.pop(name, None)
                        if val.func.attr == 'compile_string' and len(val.args) == 2 \
                        and not val.keywords:
                            try:
                                specs[name] = (literal(val.args[0], env),
                                               literal(val.args[1], env),
                                               st.lineno)
                            except NotLiteral:
                                pass
                    else:
                        try:
                            env[name] = literal(val, env)
                        except NotLiteral:
                            # elements are evaluated one by one
                            env[name] = val
                elif isinstance(st, ast.For) and isinstance(st.iter, ast.Name) \
                and isinstance(st.target, ast.Tuple) \
                and all(isinstance(e, ast.Name) for e in st.target.elts):
                    seq = env.get(st.iter.id)
                    if isinstance(seq, ast.List):
                        items = seq.elts
                    elif isinstance(seq, list):
                        items = seq
                    else:
                        continue
                    names = [e.id for e in st.target.elts]
                    for body in st.body:
                        args = checker(body)
                        if not args or not all(isinstance(a, ast.Name) for a in args):
                            continue
                        try:
                            ind = [names.index(a.id) for a in args[1:]]
                        except ValueError:
                            continue
                        for item in items:
                            try:
                                if isinstance(item, ast.AST):
                                    item = literal(item, env)
                                add(args[0].id, item[ind[0]], item[ind[1]], item[ind[2]])
                            except NotLiteral:
                                pass
                else:
                    args = checker(st)
                    if args:
                        try:
                            add(args[0].id, literal(args[1], env),
                                literal(args[2], env), literal(args[3], env))
                        except NotLiteral:
                            pass
    return groups


def to_json(val):
    if isinstance(val, bytes):
        return {'$b': val.hex()}
    elif isinstance(val, tuple):
        return {'$t': [to_json(v) for v in val]}
    elif isinstance(val, list):
        return [to_json(v) for v in val]
    elif isinstance(val, dict):
        if not all(isinstance(k, str) and k[:1] != '$' for k in val):
            raise NotLiteral('dict key')
        return {k: to_json(v) for k, v in val.items()}
    elif isinstance(val, float):
        if val != val or val in (float('inf'), float('-inf')) or repr(val) == '-0.0':
            return {'$f': repr(val)}
        return val
    elif val is None or isinstance(val, (bool, int, str)):
        return val
    raise NotLiteral(type(val).__name__)


LARGE = 1024


def dump(groups, commit, large):
    out = ['{',
           ' "source": "https://github.com/eerimoq/asn1tools",',
           ' "commit": %s,' % json.dumps(commit),
           ' "license": "MIT, Copyright (c) 2017-2019 Erik Moqvist, see LICENSE",',
           ' "groups": [']
    txt = []
    for group in groups:
        vects = []
        for tname, value, enc in group['vectors']:
            if (len(enc) > LARGE) == large:
                try:
                    vects.append('    ' + json.dumps([tname, to_json(value), enc.hex()]))
                except NotLiteral:
                    pass
        if not vects:
            continue
        grp = ['  {']
        for key in ('file', 'test', 'line', 'codec', 'spec'):
            grp.append('   %s: %s,' % (json.dumps(key), json.dumps(group[key])))
        grp.append('   "vectors": [')
        grp.append(',\n'.join(vects))
        grp.append('   ]')
        grp.append('  }')
        txt.append('\n'.join(grp))
    out.append(',\n'.join(txt))
    out.extend([' ]', '}', ''])
    return '\n'.join(out)


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 1
    repo, dest = sys.argv[1:]
    try:
        commit = subprocess.check_output(('git', '-C', repo, 'rev-parse', 'HEAD'))\
                 .decode('ascii').strip()
    except Exception:
        commit = None
    groups = []
    for name in TEST_FILES:
        groups.extend(extract(os.path.join(repo, 'tests', name)))
    with open(os.path.join(dest, 'asn1tools_vectors.json'), 'w', encoding='ascii') as fd:
        fd.write(dump(groups, commit, False))
    with open(os.path.join(dest, 'asn1tools_vectors_large.json.xz'), 'wb') as fd:
        fd.write(lzma.compress(dump(groups, commit, True).encode('ascii'),
                               preset=9 | lzma.PRESET_EXTREME))
    return 0


if __name__ == '__main__':
    sys.exit(main())
