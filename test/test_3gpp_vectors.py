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
# * File Name : test/test_3gpp_vectors.py
# * Created : 2026-12-06
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Test data from 3GPP specifications.

Each vector records the specification, version, clause and archive URL it is
taken from. tools/pycrate_3gpp_vectors.py can re-extract the TS 33.501 vectors
from the specification archive.
"""

import os
import importlib.util
import unittest
from binascii import unhexlify


_TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     'tools', 'pycrate_3gpp_vectors.py')


def _load_tool():
    spec = importlib.util.spec_from_file_location('pycrate_3gpp_vectors', _TOOL)
    mod  = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# TS 33.501 V20.3.0, annex C.4 (SUCI test data)
# https://www.3gpp.org/ftp/Specs/archive/33_series/33.501/33501-k30.zip
TS33501_SUCI_VECTORS = {
    # C.4.3.1 ECIES Profile A, IMSI-based SUPI
    'C.4.3.1': {
        'clause'    : 'C.4.3.1',
        'schid'     : 1,
        'fmt'       : 0,
        'mcc'       : '274',
        'mnc'       : '012',
        'msin'      : '001002086',
        'ecckey'    : unhexlify('b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d'),
        'plaintext' : unhexlify('00012080f6'),
        'cipher'    : unhexlify('cb02352410'),
        'mac'       : unhexlify('cddd9e730ef3fa87'),
        'output'    : unhexlify('b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d'
                                'cb02352410cddd9e730ef3fa87'),
        },
    # C.4.3.2 ECIES Profile A, network specific identifier-based SUPI
    'C.4.3.2': {
        'clause'    : 'C.4.3.2',
        'schid'     : 1,
        'fmt'       : 1,
        'supi'      : 'verylongusername1@3gpp.com',
        'ecckey'    : unhexlify('977D8B2FDAA7B64AA700D04227D5B440630EA4EC50F9082273A26BB678C92222'),
        'plaintext' : unhexlify('766572796C6F6E67757365726E616D6531'),
        'cipher'    : unhexlify('8E358A1582ADB15322C10E515141D2039A'),
        'mac'       : unhexlify('12E1D7783A97F1AC'),
        'output'    : 'ecckey977D8B2FDAA7B64AA700D04227D5B440630EA4EC50F9082273A26BB678C92222'
                      '.cip8E358A1582ADB15322C10E515141D2039A.mac12E1D7783A97F1AC',
        },
    # C.4.4.1 ECIES Profile B, IMSI-based SUPI
    'C.4.4.1': {
        'clause'    : 'C.4.4.1',
        'schid'     : 2,
        'fmt'       : 0,
        'mcc'       : '274',
        'mnc'       : '012',
        'msin'      : '001002086',
        'ecckey'    : unhexlify('039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1'),
        'plaintext' : unhexlify('00012080F6'),
        'cipher'    : unhexlify('46A33FC271'),
        'mac'       : unhexlify('6AC7DAE96AA30A4D'),
        'output'    : unhexlify('039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1'
                                '46A33FC2716AC7DAE96AA30A4D'),
        },
    # C.4.4.2 ECIES Profile B, network specific identifier-based SUPI
    'C.4.4.2': {
        'clause'    : 'C.4.4.2',
        'schid'     : 2,
        'fmt'       : 1,
        'supi'      : 'verylongusername1@3gpp.com',
        'ecckey'    : unhexlify('03759BB22C563D9F4A6B3C1419E543FC2F39D6823F02A9D71162B39399218B244B'),
        'plaintext' : unhexlify('766572796C6F6E67757365726E616D6531'),
        'cipher'    : unhexlify('BE22D8B9F856A52ED381CD7EAF4CF2D525'),
        'mac'       : unhexlify('3CDDC61A0A7882EB'),
        'output'    : 'ecckey03759BB22C563D9F4A6B3C1419E543FC2F39D6823F02A9D71162B39399218B244B'
                      '.cipBE22D8B9F856A52ED381CD7EAF4CF2D525.mac3CDDC61A0A7882EB',
        },
    }


class TestTS33501SUCIVectors(unittest.TestCase):
    """SUCI scheme outputs of TS 33.501 annex C.4 set in a 5GS mobile identity
    (TS 24.501, 9.11.3.4), decoded and re-encoded byte for byte, with the ECC
    ephemeral public key, cipher text, MAC tag, PLMN and plaintext block
    checked against the spec values
    """

    @classmethod
    def setUpClass(cls):
        cls.tool    = _load_tool()
        cls.vectors = TS33501_SUCI_VECTORS

    def _check(self, clause):
        vec = self.vectors[clause]
        sid = self.tool.check_ts33501_suci(vec)
        self.assertEqual(sid['Type'].get_val(), 1)
        self.assertEqual(sid['Fmt'].get_val(), vec['fmt'])

    def test_c431_profile_a_imsi(self):
        self._check('C.4.3.1')

    def test_c432_profile_a_nai(self):
        self._check('C.4.3.2')
        self.assertEqual(self.vectors['C.4.3.2']['plaintext'], b'verylongusername1')

    def test_c441_profile_b_imsi(self):
        # profile B scheme output carries the compressed ephemeral public key
        self._check('C.4.4.1')

    def test_c442_profile_b_nai(self):
        self._check('C.4.4.2')
        self.assertEqual(self.vectors['C.4.4.2']['plaintext'], b'verylongusername1')

    def test_extracted_vectors(self):
        # the vectors re-extracted from the spec archive equal the embedded ones
        path = os.environ.get('PYCRATE_3GPP_DIR')
        if not path:
            self.skipTest('PYCRATE_3GPP_DIR not set')
        zip_path = os.path.join(path, self.tool.TS33501_ZIP)
        if not os.path.exists(zip_path):
            self.skipTest('%s not found' % zip_path)
        for vec in self.tool.ts33501_suci_vectors(zip_path):
            self.assertEqual(vec, self.vectors[vec['clause']])


# TS 23.003 V20.1.0, clause 28.7.3 (NAI format for SUCI), EXAMPLES
# https://www.3gpp.org/ftp/Specs/archive/23_series/23.003/23003-k10.zip
# The ECC ephemeral public key, cipher text and MAC tag are placeholders in the
# Profile <A> examples: the fictitious values of TS 29.503 annex C are used
_TS23003_ECCKEY = 'e9b9916c911f448d8792e6b2f387f85d3ecab9040049427d9edbb5431b0bc711'
_TS23003_CIP    = '023be6a057'
_TS23003_MAC    = 'b45d936238aebeb7'
# (NAI, routing indicator, protection scheme id, user id, realm)
TS23003_SUCI_NAI_VECTORS = (
    # IMSI 234150999999999, null-scheme
    ('type0.rid678.schid0.userid0999999999@5gc.mnc015.mcc234.3gppnetwork.org',
     '678', 0, '0999999999', '5gc.mnc015.mcc234.3gppnetwork.org'),
    # IMSI 234150999999999, Profile <A> protection scheme, HN public key id 27
    ('type0.rid678.schid1.hnkey27.ecckey%s.cip%s.mac%s@5gc.mnc015.mcc234.3gppnetwork.org'
     % (_TS23003_ECCKEY, _TS23003_CIP, _TS23003_MAC),
     '678', 1, None, '5gc.mnc015.mcc234.3gppnetwork.org'),
    # Network Specific Identifier user17@example.com, Profile <A>
    ('type1.rid678.schid1.hnkey27.ecckey%s.cip%s.mac%s@example.com'
     % (_TS23003_ECCKEY, _TS23003_CIP, _TS23003_MAC),
     '678', 1, None, 'example.com'),
    # anonymous SUCI with modified username, random number 0123456789ABCDEF
    ('type1.rid678.schid0.useridanonymous0123456789ABCDEF@example.com',
     '678', 0, 'anonymous0123456789ABCDEF', 'example.com'),
    # Network Specific Identifier user17@example.com, null-scheme
    ('type1.rid678.schid0.useriduser17@example.com',
     '678', 0, 'user17', 'example.com'),
    # anonymous SUCI, username "anonymous"
    ('type1.rid678.schid0.useridanonymous@example.com',
     '678', 0, 'anonymous', 'example.com'),
    # anonymous SUCI, empty username
    ('type1.rid678.schid0.userid@example.com',
     '678', 0, '', 'example.com'),
    )


class TestTS23003SUCINAIVectors(unittest.TestCase):
    """SUCI NAI examples of TS 23.003 clause 28.7.3 set in a 5GS mobile
    identity (TS 24.501, 9.11.3.4), decoded and re-encoded byte for byte, with
    the routing indicator, protection scheme, user id and realm checked
    """

    def test_suci_nai(self):
        from pycrate_mobile.TS24501_IE import FGSIDSUPI
        for nai, rid, schid, userid, realm in TS23003_SUCI_NAI_VECTORS:
            sid = FGSIDSUPI()
            sid.from_nai(nai)
            buf = sid.to_bytes()
            dec = FGSIDSUPI()
            dec.from_bytes(buf)
            self.assertEqual(dec.to_bytes(), buf, nai)
            self.assertEqual(dec.to_nai(), nai)
            if nai.startswith('type0'):
                suci = dec['Value']
                self.assertEqual(suci['RoutingInd'].decode(), rid)
                self.assertEqual(suci['ProtSchemeID'].get_val(), schid)
                # "MCC=234, MNC=15": the 0 of mnc015 only exists in the realm
                # (TS 23.003, 28.2), the PLMN identity of TS 24.008, 10.5.1.3
                # is 32 f4 51. Routing indicator 678: 76 f8 (TS 24.501, 9.11.3.4)
                self.assertEqual(suci['PLMN'].decode(), '23415')
                if schid == 0:
                    self.assertEqual(suci['Output'].get_alt().decode(), userid)
                    self.assertEqual(buf, unhexlify('0132f45176f800009099999999'))
                else:
                    self.assertEqual(suci['HNPKID'].get_val(), 27)
                    self.assertEqual(buf, unhexlify(
                        '0132f45176f8011b' + _TS23003_ECCKEY + _TS23003_CIP + _TS23003_MAC))
            else:
                val = dec['Value'].get_alt().get_val_d()
                self.assertEqual(val['RoutingInd'], rid)
                self.assertEqual(val['ProtSchemeID'], schid)
                self.assertEqual(val['Realm'], realm)
                if schid == 0:
                    self.assertEqual(val['UserID'], userid)
                else:
                    self.assertEqual(val['HNPKID'], 27)
                    self.assertEqual(val['ECCEphemPK'], unhexlify(_TS23003_ECCKEY))
                    self.assertEqual(val['CipherText'], unhexlify(_TS23003_CIP))
                    self.assertEqual(val['MAC'], unhexlify(_TS23003_MAC))
                self.assertEqual(buf, b'\x11' + nai.encode())


# TS 29.503 V19.7.0, annex C (SUCI encoding), EXAMPLES
# https://www.3gpp.org/ftp/Specs/archive/29_series/29.503/29503-j70.zip
# (SUCI as sent on the UDM APIs, SUCI NAI as sent by the UE or None,
#  5GS mobile identity value of TS 24.501, 9.11.3.4, derived from the fields
#  listed in the example, or None)
TS29503_SUCI_SBA_VECTORS = (
    # 1) IMSI-based, MCC=123, MNC=45, MSIN 0123456789, routing indicator 012,
    # null-scheme
    ('suci-0-123-45-012-0-0-0123456789',
     None,
     '01' '21f354' '10f2' '00' '00' '1032547698'),
    # 2) IMSI-based, MCC=123, MNC=45, routing indicator 0002, Profile A, home
    # network public key identifier 17
    ('suci-0-123-45-0002-1-17-e9b9916c911f448d8792e6b2f387f85d3ecab9040049427d'
     '9edbb5431b0bc711023be6a057b45d936238aebeb7',
     None,
     '01' '21f354' '0020' '01' '11' 'e9b9916c911f448d8792e6b2f387f85d3ecab9040'
     '049427d9edbb5431b0bc711023be6a057b45d936238aebeb7'),
    # 3) NAI-based, alice@example.com, routing indicator 84, Profile B, home
    # network public key identifier 250
    ('suci-1-example.com-84-2-250-e9b9916c911f448d8792e6b2f387f85d3ecab9040049'
     '427d9edbb5431b0bc71195023be6a057b45d936238aebeb7',
     'type1.rid84.schid2.hnkey250.ecckeye9b9916c911f448d8792e6b2f387f85d3ecab9'
     '040049427d9edbb5431b0bc71195.cip023be6a057.macb45d936238aebeb7@example.com',
     None),
    # 4) GCI, 00-00-5E-00-53-00@operator.com, routing indicator 012, null-scheme
    ('suci-3-operator.com-012-0-0-00-00-5E-00-53-00',
     'type3.rid012.schid0.userid00-00-5E-00-53-00@operator.com',
     None),
    # 5) anonymous SUCI
    ('suci-1-operator.com-3456-0-0-anonymous',
     'type1.rid3456.schid0.useridanonymous@operator.com',
     None),
    ('suci-1-operator.com-3456-0-0-',
     'type1.rid3456.schid0.userid@operator.com',
     None),
    )


class TestTS29503SUCISBAVectors(unittest.TestCase):
    """SUCI encoding examples of TS 29.503 annex C: the character string sent
    on the UDM APIs against the 5GS mobile identity (TS 24.501, 9.11.3.4) for
    an IMSI-based SUCI, and against the NAI sent by the UE otherwise
    """

    def test_suci_sba(self):
        from pycrate_mobile.TS24501_IE import FGSIDSUPI
        for sba, nai, buf in TS29503_SUCI_SBA_VECTORS:
            sid = FGSIDSUPI()
            if nai is None:
                sid.from_sba(sba)
                self.assertEqual(sid.to_bytes(), unhexlify(buf), sba)
                dec = FGSIDSUPI()
                dec.from_bytes(unhexlify(buf))
                self.assertEqual(dec.to_sba(), sba)
            else:
                sid.from_nai(nai)
                self.assertEqual(sid.to_sba(), sba)


if __name__ == '__main__':
    unittest.main()
