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
# * File Name : test/test_xchk_wycheproof.py
# * Created : 2026-12-08
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Cross-check with the ECDSA signature encodings of Project Wycheproof.

This is NOT ground truth for the encoding rules: the test vectors are made
for implementations of ECDSA, by a third party. They are used here for their
labelled malformed encodings of an ECDSA-Sig-Value (RFC 3279, 2.2.3; bundled
in pycrate_asn1dir.RFC5912, PKIXAlgs-2009), which has to be DER-encoded.

Source  : https://github.com/C2SP/wycheproof
          commit c0cfeee0654850a5f407628a00381e6e685227cd (2026-11-29)
          testvectors_v1/ecdsa_secp256r1_sha256_test.json
Licence : Apache License 2.0, Copyright 2016-2026 The Wycheproof Authors
          (test/res/wycheproof/LICENSE and NOTICE.txt)
Files   : test/res/wycheproof/ecdsa_secp256r1_sha256_sig.json, a subset of
          the test cases, selected on their flag (see NOTICE.txt):
          - 11 valid signatures,
          - 7 BerEncodedSignature: "valid values for r and s, but it uses
            alternative BER encoding",
          - 92 InvalidEncoding: "an incorrectly encoded signature",
          - 63 InvalidTypesInSignature: "The signature contains invalid types".
          Signatures that are invalid for another reason than their encoding
          are not selected.

A signature is considered as valid DER when it is decoded and encoded back to
the same bytes. pycrate has no strict DER decoder: from_der() accepts some
BER encodings (long form of a length, indefinite length) and ignores what
follows the value in the buffer, which the comparison catches.
"""

import os
import json
import logging
import unittest


_VECTORS = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'res',
                        'wycheproof', 'ecdsa_secp256r1_sha256_sig.json')

WYCHEPROOF_NUM = {
    'ValidSignature'                : 10,
    'EdgeCaseShamirMultiplication'  : 1,
    'BerEncodedSignature'           : 7,
    'InvalidEncoding'               : 92,
    'InvalidTypesInSignature'       : 63,
    }


class TestWycheproofECDSASig(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        with open(_VECTORS, 'r', encoding='ascii') as fd:
            cls.tests = json.load(fd)['tests']

    def setUp(self):
        self._log_level = logging.root.manager.disable
        logging.disable(logging.CRITICAL)

    def tearDown(self):
        logging.disable(self._log_level)

    def test_signatures(self):
        from pycrate_asn1dir.RFC5912 import PKIXAlgs_2009
        Sig = PKIXAlgs_2009.ECDSA_Sig_Value
        num = dict.fromkeys(WYCHEPROOF_NUM, 0)
        # number of invalid signatures failing to decode, the other ones
        # being encoded differently
        rejected = 0
        for tcid, result, flag, comment, sig in self.tests:
            buf = bytes.fromhex(sig)
            num[flag] += 1
            with self.subTest(tcId=tcid, flag=flag, comment=comment):
                try:
                    Sig.from_der(buf)
                    enc = Sig.to_der()
                except Exception:
                    enc = None
                if result == 'valid':
                    self.assertEqual(enc, buf)
                else:
                    self.assertNotEqual(enc, buf)
                    if flag == 'BerEncodedSignature':
                        # valid BER
                        Sig.from_ber(buf)
                        self.assertEqual(Sig.to_der(), enc)
                    elif enc is None:
                        rejected += 1
        self.assertEqual(num, WYCHEPROOF_NUM)
        # accepted by from_der(): trailing octets after the signature
        # (tcId 25, 52)
        self.assertEqual(rejected, 92 + 63 - 2)


if __name__ == '__main__':
    unittest.main()
