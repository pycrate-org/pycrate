#!/usr/bin/env python3
# -*- coding: UTF-8 -*-
#/**
# * Software Name : pycrate
# * Version : 0.4
# *
# * Copyright 2026. Gabriel Ferreira
# *
# * This library is free software; you can redistribute it and/or
# * modify it under the terms of the GNU Lesser General Public
# * License as published by the Free Software Foundation; either
# * version 2.1 of the License, or (at your option) any later version.
# *
# *--------------------------------------------------------
# * File Name : tools/pycrate_3gpp_vectors.py
# * Created : 2026-12-06
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Download 3GPP specifications and check pycrate against their test data.

The vectors are also stored in test/test_3gpp_vectors.py with their origin:
this tool downloads the specification, extracts the vectors and checks them,
which enables to verify the stored copy against the specification.

Supported vectors:
  TS 33.501 V20.3.0 (33501-k30.zip), annex C.4.3 and C.4.4, SUCI test data
  for ECIES profiles A and B, IMSI-based and network specific identifier-based
  SUPI. The scheme outputs are set in a 5GS mobile identity (TS 24.501,
  9.11.3.4) of type SUCI, which is then re-encoded and decoded back byte for
  byte, and the ECC ephemeral public key, cipher text and MAC tag fields are
  compared to the spec values. The plaintext block of the IMSI-based vectors
  is compared to the null-scheme encoding of the MSIN.
"""

import os
import re
import sys
import zipfile
import argparse
from binascii import unhexlify
from urllib.request import urlopen

if __name__ == '__main__':
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from pycrate_mobile.TS24501_IE import FGSIDSUPI


TS33501_ZIP = '33501-k30.zip'
TS33501_URL = 'https://www.3gpp.org/ftp/Specs/archive/33_series/33.501/' + TS33501_ZIP

# clause, ProtSchemeID, SUPI format (0: IMSI, 1: NAI)
TS33501_CLAUSES = (
    ('C.4.3.1', 1, 0),
    ('C.4.3.2', 1, 1),
    ('C.4.4.1', 2, 0),
    ('C.4.4.2', 2, 1),
    )

TS33501_HEADINGS = {
    'C.4.3.1': 'C.4.3.1IMSI-based SUPI',
    'C.4.3.2': 'C.4.3.2Network specific identifier-based SUPI',
    'C.4.4.1': 'C.4.4.1IMSI-based SUPI',
    'C.4.4.2': 'C.4.4.2Network specific identifier-based SUPI',
    }


def download(url, dst_dir):
    path = os.path.join(dst_dir, url.rsplit('/', 1)[1])
    if not os.path.exists(path):
        with urlopen(url, timeout=60) as resp, open(path, 'wb') as fd:
            fd.write(resp.read())
    return path


def docx_paragraphs(zip_path):
    """returns the list of text paragraphs of the single .docx in `zip_path'
    """
    with zipfile.ZipFile(zip_path) as zf:
        docx = [n for n in zf.namelist() if n.endswith('.docx')]
        if len(docx) != 1:
            raise ValueError('expected a single .docx in %s' % zip_path)
        with zipfile.ZipFile(zf.open(docx[0])) as dz:
            xml = dz.read('word/document.xml').decode('utf-8')
    return [''.join(re.findall(r'<w:t(?: [^>]*)?>([^<]*)</w:t>', p))
            for p in re.findall(r'<w:p[ >].*?</w:p>', xml, re.S)]


def _hex_after(text, label):
    m = re.search(label + r"[^'’]*?'([0-9A-Fa-f]+)['’]", text)
    if m is None:
        raise ValueError('value for %r not found' % label)
    return unhexlify(m.group(1))


def ts33501_suci_vectors(zip_path):
    """returns a list of dict with the SUCI test data of TS 33.501 annex C.4
    """
    paras = docx_paragraphs(zip_path)
    starts = {}
    for i, p in enumerate(paras):
        for clause, head in TS33501_HEADINGS.items():
            # the last match skips the table of contents
            if p.strip() == head:
                starts[clause] = i
    vectors = []
    for clause, schid, fmt in TS33501_CLAUSES:
        start = starts[clause]
        end = start + 1
        while end < len(paras) and not re.match(r'(C\.4\.\d|Annex )', paras[end]):
            end += 1
        sec = '\n'.join(paras[start:end])
        vec = {
            'clause'    : clause,
            'schid'     : schid,
            'fmt'       : fmt,
            'ecckey'    : _hex_after(sec, r'Eph\. Public Key'),
            'plaintext' : _hex_after(sec, r'(?:Plaintext block|Scheme-input corresponding to the plaintext-block)'),
            'cipher'    : _hex_after(sec, r'Cipher-text va'),
            'mac'       : _hex_after(sec, r'MAC-tag value'),
            }
        if fmt == 0:
            m = re.search(r"MCC\|MNC: '(\d{3})(\d{2,3})' and MSIN: '(\d+)'", sec)
            vec['mcc'], vec['mnc'], vec['msin'] = m.groups()
            vec['output'] = _hex_after(sec, r'Scheme Output:')
        else:
            vec['supi'] = re.search(r'SUPI is: (\S+@\S+)', sec).group(1)
            vec['output'] = re.search(r'Scheme Output:\s*(ecckey\S+)', sec).group(1)
        vectors.append(vec)
    return vectors


def check_ts33501_suci(vec):
    """builds the 5GS mobile identity for a TS 33.501 annex C.4 SUCI vector,
    checks its decoding and re-encoding and returns it
    """
    sid = FGSIDSUPI()
    if vec['fmt'] == 0:
        sid.from_sba('0-%s-%s-0-%i-0-%s'
                     % (vec['mcc'], vec['mnc'], vec['schid'], vec['output'].hex()))
        # the plaintext block is the null-scheme output, i.e. the BCD MSIN
        null = FGSIDSUPI()
        null.from_sba('0-%s-%s-0-0-0-%s' % (vec['mcc'], vec['mnc'], vec['msin']))
        assert null['Value']['Output'].get_alt().get_val() == vec['plaintext']
    else:
        user, realm = vec['supi'].split('@')
        assert user.encode('utf-8') == vec['plaintext']
        sid.from_nai('type1.rid0.schid%i.hnkey0.%s@%s' % (vec['schid'], vec['output'], realm))
    buf = sid.to_bytes()
    dec = FGSIDSUPI()
    dec.from_bytes(buf)
    assert dec.to_bytes() == buf
    if vec['fmt'] == 0:
        suci = dec['Value']
        assert suci['PLMN'].decode() == vec['mcc'] + vec['mnc']
        assert suci['ProtSchemeID'].get_val() == vec['schid']
        ecc = suci['Output'].get_alt().get_val_d()
    else:
        ecc = dec['Value'].get_alt().get_val_d()
        assert ecc['Realm'] == realm
        assert ecc['ProtSchemeID'] == vec['schid']
    assert ecc['ECCEphemPK'] == vec['ecckey']
    assert ecc['CipherText'] == vec['cipher']
    assert ecc['MAC'] == vec['mac']
    return dec


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    parser.add_argument('dir', help='directory where specifications are downloaded')
    args = parser.parse_args()
    zip_path = download(TS33501_URL, args.dir)
    err = 0
    for vec in ts33501_suci_vectors(zip_path):
        try:
            check_ts33501_suci(vec)
        except AssertionError as e:
            err += 1
            print('[-] TS 33.501 %s: FAIL %r' % (vec['clause'], e))
        else:
            print('[+] TS 33.501 %s: OK' % vec['clause'])
    return 1 if err else 0


if __name__ == '__main__':
    sys.exit(main())
