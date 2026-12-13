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
# * File Name : test/test_asn1_conformance_vectors.py
# * Created : 2026-12-06
# * Authors : Gabriel Ferreira
# *--------------------------------------------------------
#*/

"""Encoded PDUs taken from public conformance test material.

ETSI ITS ATS for TS 103 191-3 (MAPEM / SPATEM / IVIM / SREM / SSEM):
  repository https://forge.etsi.org/rep/ITS/ttcn/ats_ts103191-3.git
  branch TTF_T036, commit 4ef7678769c00f11762c514fae267b255e0c8102
  files ItsMapem_TpFunctions.ttcn (f_TC_IS_RLT_xxx_BV_01) and
  ItsSpatem_TpFunctions.ttcn (f_TC_IS_TLM_xxx_BV_01)
  The vectors are reproduced under the ATS license:

    Copyright 2019-2024 ETSI
    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are
    met: 1. Redistributions of source code must retain the above copyright
    notice, this list of conditions and the following disclaimer.
    2. Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.
    3. Neither the name of the copyright holder nor the names of its
    contributors may be used to endorse or promote products derived from
    this software without specific prior written permission.
    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
    "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES ARE DISCLAIMED.

  The ATS decodes each octetstring with decvalue() as a MAPEM or SPATEM
  (UPER, TS 103 301 modules bundled as pycrate_asn1dir.ITS_IS); the PDU is
  followed in each capture by security trailer octets which decvalue()
  leaves undecoded. The tests hence check the length of the PDU, its UPER
  re-encoding and a few decoded fields.
"""

import unittest
from binascii import unhexlify


ATS_TS103191_MAPEM = (
        '020500013db0080000100010bb9022a2e1d0839cb41410092050a000000000a1'
        '6861a51f74c081432101422000000000a334c34a86e48040018a00020b79ddab'
        '69488064c78c07981e0d4a80801655d5e609b1de5f1ca0a16995ebc979347dce'
        '9708356c609b294df59f7af4b82c83c48d45cc5688cdbe80fb62d18876ecb839'
        'b25496000480260bc4118c67ec'
    )

ATS_TS103191_SPATEM = (
    (
        '020400013db00018800085dc8100001e7800444000321450005523c002a80438'
        '40018900020b79de8c1c418064c78c07981e0d4a808047b94b941ccb4474cd5a'
        'c58df09911feeacb4c89ad487e6b7cdd0a7de2fd6bdfec6786ee22eea496e6af'
        'd96f1462a451292339071786fbf918ca11b08b913472'
    ),
    (
        '020400013db00018800085dc8100001e77fb7d8000321430460f22c2307802a8'
        '40018900020b79ddb60e938064c78c07981e0d4a808054602ffa352f526f59f3'
        'd14b35c6b5728663ee2229c7b865fb96c45765c8c9f34d56030279b078247c94'
        'c5aa3456053e21675f8d037b0a467df414eb3f2ca720'
    ),
    (
        '020400013db00018800085dc8100001e77fbbc1000321450005523c002a80438'
        '40018900020b79ddc556b48064c78c07981e0d4a808067e9afcdea14074c82dd'
        '4d98b5d1fbaecc0bc57ede228bb71db35aa8438ef03c3a229a1b886630f0aad8'
        '9fdfc169536407b653142f60f2998753ae1b2c540f6e'
    ),
    )


class TestETSIITSATSVectors(unittest.TestCase):

    def _check(self, Obj, hexstr, pdu_len, msg_id):
        buf = unhexlify(hexstr)
        Obj.from_uper(buf)
        val = Obj.get_val()
        self.assertEqual(val['header']['protocolVersion'], 2)
        self.assertEqual(val['header']['messageID'], msg_id)
        self.assertEqual(val['header']['stationID'], 0x13db0)
        enc = Obj.to_uper()
        self.assertEqual(len(enc), pdu_len)
        self.assertEqual(enc, buf[:pdu_len])
        Obj.from_uper(enc)
        self.assertEqual(Obj.get_val(), val)

    def test_mapem(self):
        from pycrate_asn1dir.ITS_IS import MAPEM_PDU_Descriptions
        self._check(MAPEM_PDU_Descriptions.MAPEM, ATS_TS103191_MAPEM, 55, 5)

    def test_spatem(self):
        from pycrate_asn1dir.ITS_IS import SPATEM_PDU_Descriptions
        for hexstr in ATS_TS103191_SPATEM:
            self._check(SPATEM_PDU_Descriptions.SPATEM, hexstr, 32, 4)


if __name__ == '__main__':
    unittest.main()
