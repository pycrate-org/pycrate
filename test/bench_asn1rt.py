# -*- coding: UTF-8 -*-
#/**
# * Software Name : pycrate
# * Version : 0.4
# *
# * Copyright 2026. Benoit Michau. P1Sec.
# *
# * This library is free software; you can redistribute it and/or
# * modify it under the terms of the GNU Lesser General Public
# * License as published by the Free Software Foundation; either
# * version 2.1 of the License, or (at your option) any later version.
# *
# * This library is distributed in the hope that it will be useful,
# * but WITHOUT ANY WARRANTY; without even the implied warranty of
# * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# * Lesser General Public License for more details.
# *
# * You should have received a copy of the GNU Lesser General Public
# * License along with this library; if not, write to the Free Software
# * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
# * MA 02110-1301  USA
# *
# *--------------------------------------------------------
# * File Name : test/bench_asn1rt.py
# * Created : 2026-12-12
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""
Micro-benchmarks of the encoders and decoders of pycrate_asn1rt.

Each case times one codec (BER, CER, DER, UPER, APER, OER, COER, JER, ASN.1
text, each with its _ws variant when there is one) in one direction over one
corpus of values: the packets of test/test_asn1rt.py, values of the basic
types of the Test-Asn1rt module and recursive values of different depths.
Times are reported per value, in microseconds.

Run it against a source tree, save the results, and compare two runs:

    python test/bench_asn1rt.py -o new.json
    python test/bench_asn1rt.py --root ../pycrate-master -o base.json
    python test/bench_asn1rt.py --compare base.json new.json

--filter selects cases with a regular expression matched against their name
(corpus/codec/direction), e.g. --filter 's1ap|rec_' or --filter '/uper/'.
--loop runs the selected cases for a given time without measuring, to be
used under a profiler.
"""

import sys
import os
import re
import gc
import json
import time
import argparse
import platform
import subprocess
import importlib.util


HERE = os.path.dirname(os.path.abspath(__file__))

# codecs, and whether they have a _ws variant
CODECS = (
    ('ber',  True),
    ('cer',  True),
    ('der',  True),
    ('uper', True),
    ('aper', True),
    ('oer',  True),
    ('coer', True),
    ('jer',  False),
    ('asn1', False),
    )


#------------------------------------------------------------------------------#
# corpora
#------------------------------------------------------------------------------#
# each corpus is (name, loader), where loader returns (obj, [values]), the obj
# being the ASN.1 object to encode and decode the values with

def _mod(name):
    from pycrate_asn1rt.glob import GLOBAL
    return GLOBAL.MOD[name]


def _decode_all(obj, codec, pkts):
    vals = []
    for p in pkts:
        getattr(obj, 'from_' + codec)(p)
        vals.append(obj._val)
    return vals


def _pkts(name):
    import test.test_asn1rt as T
    return getattr(T, name)


def _load_test_mod():
    if root_has('test/test_asn1rt_mod.py'):
        from test import test_asn1rt_mod
    else:
        load_file(os.path.join(HERE, 'test_asn1rt_mod.py'), 'test_asn1rt_mod')


def _load_rec_mod():
    # the recursive module is only provided with recent sources: when missing
    # in the benchmarked tree, it is loaded from this script directory
    if root_has('test/test_asn1rt_rec_mod.py'):
        from test import test_asn1rt_rec_mod
    else:
        load_file(os.path.join(HERE, 'test_asn1rt_rec_mod.py'), 'test_asn1rt_rec_mod')


# basic types from the Test-Asn1rt module, with values in ASN.1 text
BASE_VALUES = (
    ('Boo01', ('TRUE', 'FALSE')),
    ('Int01', ('0', '4096', '-1234567')),
    ('Int10', ('1', '257', '65538')),
    ('Int13', ('1234567890123456789012345678901234567890',)),
    ('Rea01', ('8.56323e215', '{mantissa 123456, base 2, exponent -53}')),
    ('Enu04', ('cheese', 'tea')),
    ('Oid01', ('{iso member-body(2) fr(250) type-org(1)}',)),
    ('Bst01', ('\'001111001001011010\'B', '\'\'B')),
    ('Ost01', ('\'0123456789ABCDEFFEDCBA9876543210\'H',)),
    ('Prs01', ('"ambiguite"',)),
    ('Ias04', ('"This is a sentence of 32 chars:)"',)),
    ('U8s01', (u'"ambiguïté"',)),
    ('Uti01', ('"1705181130Z"',)),
    ('Gti01', ('"20170518073512.012300-1130"',)),
    ('Cho01', ('int: 2000', 'bst: \'0011\'B')),
    ('Seq01', ('{boo FALSE, int 1024, enu cake}', '{boo TRUE, int 7, bst \'01\'B, ost \'AB\'H}')),
    ('Seq02', ('{"un", "gros", "pterodactyle"}',)),
    ('Set01', ('{enu cheese, boo TRUE, int 5565, cho enu: cake}',)),
    )


def _base_loader(tname, txts):
    def load():
        _load_test_mod()
        obj = _mod('Test-Asn1rt')[tname]
        vals = []
        for t in txts:
            obj.from_asn1(t)
            vals.append(obj._val)
        return obj, vals
    return load


def _list_val(depth):
    val = {'val': depth % 256}
    for i in range(depth - 1, 0, -1):
        val = {'val': i % 256, 'next': val}
    return val


def _tree_val(depth, width):
    if depth == 0:
        return ('leaf', width)
    return ('node', [_tree_val(depth - 1, width) for i in range(width)])


def _rec_loader(tname, vals):
    def load():
        _load_rec_mod()
        return _mod('Test-Asn1rt-Rec')[tname], list(vals)
    return load


def _pkts_loader(load_mod, mod, tname, codec, pkts):
    def load():
        load_mod()
        obj = _mod(mod)[tname]
        return obj, _decode_all(obj, codec, _pkts(pkts))
    return load


def _ld_rrc3g():
    from pycrate_asn1dir import RRC3G

def _ld_lteran():
    from pycrate_asn1dir import S1AP
    from pycrate_asn1dir import X2AP
    from pycrate_asn1dir import RRCLTE

def _ld_nrran():
    from pycrate_asn1dir import RRCNR

def _ld_tcap_map():
    from pycrate_asn1dir import TCAP_MAP

def _ld_tcap_cap():
    from pycrate_asn1dir import TCAP_CAP

def _ld_x509():
    from pycrate_asn1dir import RFC5912


def corpora():
    c = []
    for tname, txts in BASE_VALUES:
        c.append(('base_' + tname, _base_loader(tname, txts)))
    c.extend((
        ('rec_list_d4',  _rec_loader('List', [_list_val(4)])),
        ('rec_list_d32', _rec_loader('List', [_list_val(32)])),
        ('rec_tree_d3w3', _rec_loader('Tree', [_tree_val(3, 3)])),
        ('rec_tree_d2w8', _rec_loader('Tree', [_tree_val(2, 8)])),
        # the PCCH, DL-DCCH and UL-DCCH packets of test_rrc3g
        ('rrc3g_pcch', lambda: _pkts_rrc3g('PCCH-Message', 0, 3)),
        ('rrc3g_dldcch', lambda: _pkts_rrc3g('DL-DCCH-Message', 3, 14)),
        ('rrc3g_uldcch', lambda: _pkts_rrc3g('UL-DCCH-Message', 14, None)),
        ('s1ap', _pkts_loader(_ld_lteran, 'S1AP-PDU-Descriptions', 'S1AP-PDU', 'aper', 'pkts_s1ap')),
        ('x2ap', _pkts_loader(_ld_lteran, 'X2AP-PDU-Descriptions', 'X2AP-PDU', 'aper', 'pkts_x2ap')),
        ('nbiot_sib1', _pkts_loader(_ld_lteran, 'NBIOT-RRC-Definitions', 'BCCH-DL-SCH-Message-NB', 'uper', 'pkts_nbiot')),
        ('rrcnr_cgcfginf', _pkts_loader(_ld_nrran, 'NR-InterNodeDefinitions', 'CG-ConfigInfo', 'uper', 'pkts_rrc_nr')),
        ('tcap_map', _pkts_loader(_ld_tcap_map, 'TCAP-MAP-Messages', 'TCAP-MAP-Message', 'ber', 'pkts_tcap_map')),
        ('tcap_cap', _pkts_loader(_ld_tcap_cap, 'CAP-gsmSSF-gsmSCF-pkgs-contracts-acs', 'GenericSSF-gsmSCF-PDUs', 'ber', 'pkts_tcap_cap')),
        ('x509', _pkts_loader(_ld_x509, 'PKIX1Explicit-2009', 'Certificate', 'der', 'pkts_X509')),
        ))
    return c


def _pkts_rrc3g(tname, start, stop):
    _ld_rrc3g()
    obj = _mod('Class-definitions')[tname]
    return obj, _decode_all(obj, 'uper', _pkts('pkts_rrc3g')[start:stop])


#------------------------------------------------------------------------------#
# source tree handling
#------------------------------------------------------------------------------#

ROOT = None

def set_root(root):
    global ROOT
    ROOT = os.path.abspath(root)
    sys.path.insert(0, ROOT)


def root_has(path):
    return os.path.exists(os.path.join(ROOT, path))


def load_file(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def git_rev(root):
    try:
        return subprocess.check_output(
            ['git', '-C', root, 'describe', '--always', '--dirty'],
            stderr=subprocess.DEVNULL).decode().strip()
    except Exception:
        return None


#------------------------------------------------------------------------------#
# cases
#------------------------------------------------------------------------------#

def _enc_case(obj, meth, vals):
    to = getattr(obj, meth)
    def run():
        for v in vals:
            to(v)
    return run


def _dec_case(obj, meth, bufs):
    fr = getattr(obj, meth)
    def run():
        for b in bufs:
            fr(b)
    return run


def _setval_case(obj, vals):
    def run():
        for v in vals:
            obj.set_val(v)
    return run


def build_cases(cname, obj, vals):
    """yield (name, func, info) for all codecs and directions of a corpus

    info is a dict giving whether the case could be run and whether the value
    went through the encoding and decoding unchanged ("valid"); encoders are
    benchmarked even when the decoding of their output differs, as with
    recursive values on sources before the re-entrant encoding was fixed
    """
    yield '{0}/set_val/-'.format(cname), _setval_case(obj, vals), {'ok': True, 'valid': True}
    for codec, has_ws in CODECS:
        for ws in ((False, True) if has_ws else (False,)):
            sfx = '_ws' if ws else ''
            label = codec + sfx
            enc, dec = 'to_' + codec + sfx, 'from_' + codec + sfx
            info = {'ok': True, 'valid': True}
            try:
                bufs = [getattr(obj, enc)(v) for v in vals]
            except Exception as err:
                info = {'ok': False, 'err': '{0}: {1}'.format(type(err).__name__, err)[:200]}
                yield '{0}/{1}/enc'.format(cname, label), None, info
                yield '{0}/{1}/dec'.format(cname, label), None, info
                continue
            dinfo = dict(info)
            try:
                for v, b in zip(vals, bufs):
                    getattr(obj, dec)(b)
                    if obj._val != v:
                        info['valid'] = dinfo['valid'] = False
            except Exception as err:
                info['valid'] = False
                dinfo = {'ok': False, 'err': '{0}: {1}'.format(type(err).__name__, err)[:200]}
            info['size'] = dinfo['size'] = sum(len(b) for b in bufs) // len(bufs)
            yield '{0}/{1}/enc'.format(cname, label), _enc_case(obj, enc, vals), info
            yield '{0}/{1}/dec'.format(cname, label), \
                  _dec_case(obj, dec, bufs) if dinfo['ok'] else None, dinfo


#------------------------------------------------------------------------------#
# timing
#------------------------------------------------------------------------------#

def _time(func, number):
    t0 = time.perf_counter()
    for _ in range(number):
        func()
    return time.perf_counter() - t0


def measure(func, target, repeat):
    """return a list of times of a single call of func, each the mean over a
    number of calls lasting about target seconds"""
    gcold = gc.isenabled()
    gc.collect()
    gc.disable()
    try:
        func()  # warm-up
        number = 1
        while True:
            t = _time(func, number)
            if t >= target / 4:
                break
            number *= 4 if t < target / 40 else 2
        number = max(1, int(number * target / t))
        return [_time(func, number) / number for _ in range(repeat)]
    finally:
        if gcold:
            gc.enable()


#------------------------------------------------------------------------------#
# commands
#------------------------------------------------------------------------------#

def run(args):
    filt = re.compile(args.filter) if args.filter else None
    res = {
        'meta': {
            'root': ROOT,
            'rev': git_rev(ROOT),
            'python': sys.version,
            'platform': platform.platform(),
            'date': time.strftime('%Y-%m-%d %H:%M:%S'),
            'target': args.time,
            'repeat': args.repeat,
            },
        'cases': {},
        }
    import pycrate_asn1rt
    assert os.path.dirname(os.path.dirname(pycrate_asn1rt.__file__)) == ROOT, \
           'pycrate_asn1rt not imported from {0}'.format(ROOT)
    print('# pycrate {0} ({1}), Python {2}'.format(ROOT, res['meta']['rev'],
          platform.python_version()))
    for cname, loader in corpora():
        if filt and not any(filt.search('{0}/{1}'.format(cname, s)) for s in _all_suffixes()):
            continue
        try:
            obj, vals = loader()
        except Exception as err:
            print('{0:40} cannot load: {1}: {2}'.format(cname, type(err).__name__, err))
            continue
        for name, func, info in build_cases(cname, obj, vals):
            if filt and not filt.search(name):
                continue
            ent = dict(info, n=len(vals))
            if func is not None:
                ts = measure(func, args.time, args.repeat)
                ent['us'] = [t * 1e6 / len(vals) for t in ts]
                print('{0:40} {1:10.2f} us  (+/- {2:.1f}%){3}'.format(
                      name, min(ent['us']), 100 * _spread(ent['us']),
                      '' if info['valid'] else '  [round-trip differs]'), flush=True)
            else:
                print('{0:40} {1:>10}     {2}'.format(name, 'n/a', info['err'][:60]), flush=True)
            res['cases'][name] = ent
    if args.output:
        with open(args.output, 'w') as fd:
            json.dump(res, fd, indent=1)
        print('# saved to {0}'.format(args.output))


def loop(args):
    # run the selected cases repeatedly, without timing, e.g. under a profiler
    filt = re.compile(args.filter) if args.filter else None
    funcs = []
    for cname, loader in corpora():
        if filt and not any(filt.search('{0}/{1}'.format(cname, s)) for s in _all_suffixes()):
            continue
        obj, vals = loader()
        for name, func, info in build_cases(cname, obj, vals):
            if func is not None and (not filt or filt.search(name)):
                funcs.append(func)
    print('# looping over {0} cases for {1}s'.format(len(funcs), args.loop))
    t_end = time.perf_counter() + args.loop
    while time.perf_counter() < t_end:
        for f in funcs:
            f()


def _all_suffixes():
    sfx = ['set_val/-']
    for codec, has_ws in CODECS:
        for label in ((codec, codec + '_ws') if has_ws else (codec,)):
            sfx.extend((label + '/enc', label + '/dec'))
    return sfx


def _spread(ts):
    ts = sorted(ts)
    return (ts[len(ts) // 2] - ts[0]) / ts[0] if ts[0] else 0.0


def _geomean(xs):
    import math
    return math.exp(sum(map(math.log, xs)) / len(xs)) if xs else float('nan')


def load_results(paths):
    """load and merge comma-separated JSON results of runs on the same tree,
    keeping all the measurements of each case"""
    res = None
    for path in paths.split(','):
        with open(path) as fd:
            r = json.load(fd)
        if res is None:
            res = r
            res['meta']['runs'] = 1
            continue
        res['meta']['runs'] += 1
        for name, ent in r['cases'].items():
            cur = res['cases'].setdefault(name, ent)
            if cur is ent:
                continue
            if 'us' in ent:
                cur['us'] = cur.get('us', []) + ent['us']
            cur['valid'] = cur.get('valid', True) and ent.get('valid', True)
    return res


def compare(args):
    base = load_results(args.compare[0])
    new  = load_results(args.compare[1])
    filt = re.compile(args.filter) if args.filter else None
    print('# base: {0} ({1}), {2} run(s)'.format(base['meta']['root'], base['meta']['rev'],
          base['meta']['runs']))
    print('# new:  {0} ({1}), {2} run(s)'.format(new['meta']['root'], new['meta']['rev'],
          new['meta']['runs']))
    print('# min time per value, and speedup of new against base (base time / new time):')
    print('# above 1.00x new is faster, below it is slower; ! marks a round-trip that differs')
    print('{0:40} {1:>10} {2:>10} {3:>8}'.format('case', 'base us', 'new us', 'speedup'))
    speedups, by_codec, by_corpus = [], {}, {}
    for name in sorted(set(base['cases']) | set(new['cases'])):
        if filt and not filt.search(name):
            continue
        b, n = base['cases'].get(name), new['cases'].get(name)
        bus = min(b['us']) if b and 'us' in b else None
        nus = min(n['us']) if n and 'us' in n else None
        mark = ''
        if b and not b.get('valid', True) or n and not n.get('valid', True):
            mark = ' !'
        if bus and nus:
            s = bus / nus
            if not mark:
                speedups.append(s)
                corpus, codec, _ = name.split('/')
                by_codec.setdefault(codec, []).append(s)
                by_corpus.setdefault(corpus, []).append(s)
            flag = '  slower' if s <= 1 - args.threshold else '  faster' if s >= 1 + args.threshold else ''
            print('{0:40} {1:10.2f} {2:10.2f} {3:7.2f}x{4}{5}'.format(name, bus, nus, s, mark, flag))
        elif not args.quiet:
            print('{0:40} {1:>10} {2:>10}{3}'.format(name,
                  '{0:.2f}'.format(bus) if bus else 'n/a',
                  '{0:.2f}'.format(nus) if nus else 'n/a', mark))
    print()
    print('# geometric mean of speedups of new against base, per codec (round-trip valid cases)')
    for codec in sorted(by_codec):
        print('{0:20} {1:6.2f}x  ({2} cases)'.format(codec, _geomean(by_codec[codec]), len(by_codec[codec])))
    print()
    print('# geometric mean of speedups of new against base, per corpus (round-trip valid cases)')
    for corpus in sorted(by_corpus):
        print('{0:20} {1:6.2f}x  ({2} cases)'.format(corpus, _geomean(by_corpus[corpus]), len(by_corpus[corpus])))
    print()
    overall = _geomean(speedups)
    print('# overall speedup of new against base: {0:.2f}x  ({1} cases)'.format(overall, len(speedups)))
    # regression check, as used in CI
    fail = []
    if args.min_overall and overall < args.min_overall:
        fail.append('overall speedup {0:.2f}x below {1:.2f}x'.format(overall, args.min_overall))
    if args.min_codec:
        for codec in sorted(by_codec):
            s = _geomean(by_codec[codec])
            if s < args.min_codec:
                fail.append('{0} speedup {1:.2f}x below {2:.2f}x'.format(codec, s, args.min_codec))
    if fail:
        print()
        for f in fail:
            print('# REGRESSION: ' + f)
        return 1
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[1],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default=os.path.dirname(HERE),
                    help='pycrate source tree to benchmark (default: this one)')
    ap.add_argument('--filter', help='regular expression selecting cases by name')
    ap.add_argument('--time', type=float, default=0.05,
                    help='duration of a single measurement, in seconds (default: 0.05)')
    ap.add_argument('--repeat', type=int, default=7,
                    help='number of measurements per case (default: 7)')
    ap.add_argument('-o', '--output', help='save the results to a JSON file')
    ap.add_argument('--loop', type=float, metavar='SECONDS',
                    help='run the cases repeatedly without measuring, for profiling')
    ap.add_argument('--compare', nargs=2, metavar=('BASE', 'NEW'),
                    help='compare JSON results, each argument being a file or '
                         'comma-separated files of runs on the same tree')
    ap.add_argument('--min-overall', type=float, metavar='SPEEDUP',
                    help='with --compare, fail when the overall geometric mean of the '
                         'speedups of new against base is below SPEEDUP (e.g. 0.91)')
    ap.add_argument('--min-codec', type=float, metavar='SPEEDUP',
                    help='with --compare, fail when the geometric mean of the speedups '
                         'of new against base of a codec is below SPEEDUP (e.g. 0.87)')
    ap.add_argument('--threshold', type=float, default=0.05,
                    help='relative difference flagged by --compare (default: 0.05)')
    ap.add_argument('-q', '--quiet', action='store_true',
                    help='with --compare, do not list cases that ran on one side only')
    args = ap.parse_args()
    if args.compare:
        sys.exit(compare(args))
    set_root(args.root)
    if args.loop:
        return loop(args)
    run(args)


if __name__ == '__main__':
    main()
