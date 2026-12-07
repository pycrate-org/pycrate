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
# * File Name : test/test_ref_ts48.py
# * Created : 2026-12-07
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Ground-truth DER vectors: GSMA TS.48 generic eUICC test profiles.

Source  : GSMA TS.48 v7.0, "Generic eUICC Test Profile for Device Testing"
          https://github.com/GSMATerminals/Generic-eUICC-Test-Profile-for-Device-Testing-Public
          commit a3dd91cfb093d0cd37cce664e11fe6f8d98754da (2026-05-07)
          file "TS48 V7.0 eSIM_GTP_SAIP2.3.zip", SHA-256
          809b0d1c372f5e20fb4a2acf550e348efa876cbcd2c09ad03ed5e14f506af2cd
Licence : the repository has an Apache-2.0 LICENSE file, but its README states
          that the files are "provided by the GSMA for information and third
          party internal use only": they are hence not embedded here.

The archive holds 4 profile packages, each one as a sequence of ProfileElement
(TCA / SIMalliance eUICC Profile Package: Interoperable Format, PEDefinitions,
bundled as pycrate_asn1dir.eUICCPP_IFTv3), in the ASN.1 value notation (.txt)
and in DER (.rename2der): 112 profile elements with both their value and their
encoding.

The test is skipped unless the environment variable PYCRATE_TS48_ZIP gives the
path to the archive.
"""

import os
import re
import zipfile
import unittest

from pycrate_asn1rt.codecs import ASN1CodecBER
from pycrate_core.charpy import Charpy


_TS48_ZIP = os.environ.get('PYCRATE_TS48_ZIP')

TS48_NUM_PE = {
    'TS48 V7.0 eSIM_GTP_SAIP2.3_BERTLV_SUCI'            : 30,
    'TS48 V7.0 eSIM_GTP_SAIP2.3_BERTLV_SUCI_NoRAMRFM'   : 26,
    'TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV'               : 30,
    'TS48 V7.0 eSIM_GTP_SAIP2.3_NoBERTLV_NoRAMRFM'      : 26,
    }


def _split_tlv(buf):
    tlvs, off = [], 0
    while off < len(buf):
        char = Charpy(buf[off:])
        ASN1CodecBER.decode_single(char)
        tlvs.append(buf[off:off+(char._cur>>3)])
        off += char._cur>>3
    return tlvs


@unittest.skipUnless(_TS48_ZIP, 'PYCRATE_TS48_ZIP not set')
class TestGSMATS48Profiles(unittest.TestCase):

    def test_profile_elements(self):
        from pycrate_asn1dir.eUICCPP_IFTv3 import PEDefinitions
        PE = PEDefinitions.ProfileElement
        with zipfile.ZipFile(_TS48_ZIP) as arc:
            for name, num in TS48_NUM_PE.items():
                tlvs = _split_tlv(arc.read(name + '.rename2der'))
                vals = re.split(r'^value\d+ ProfileElement ::= ',
                                arc.read(name + '.txt').decode('utf-8'),
                                flags=re.M)[1:]
                self.assertEqual(len(tlvs), num)
                self.assertEqual(len(vals), num)
                for ind in range(num):
                    with self.subTest(name=name, pe=1+ind):
                        # DER to value to DER
                        PE.from_der(tlvs[ind])
                        self.assertEqual(PE.to_der(), tlvs[ind])
                        # value notation to value to DER (the value notation
                        # gives the components equal to their DEFAULT value,
                        # which are not encoded in DER)
                        PE.from_asn1(vals[ind])
                        self.assertEqual(PE.to_der(), tlvs[ind])


if __name__ == '__main__':
    unittest.main()
