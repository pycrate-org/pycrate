#!/usr/bin/python

# -*- coding: UTF-8 -*-
#/**
# * S1AP test utility
# * Test of pycrate decoding / re-encoding for APER
# * The test is using tshark json pipe input which was generated from real pcap
# *
# * Usage:
# * Use any s1ap pcap (trace.pcap)
# * ./tshark -T ek -x -j s1ap -r trace.pcap > trace.json
# * python test_s1ap.py [trace.json]
# *
# * Copyright 2017 Martin Kacer, H21 lab
# *
# *
# *
# * Software Name : pycrate
# * Version : 0.4
# *
# * Copyright 2017 Benoit Michau. ANSSI.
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
# * File Name : test_s1ap.py
# * Created : 2017-12-28
# * Authors : Martin Kacer 
# *--------------------------------------------------------
#*/

import sys
import os
import re
from binascii import hexlify, unhexlify

from pycrate_asn1dir import S1AP


S1AP_CAPTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'res', 's1ap_pcapr.json')


def read_captures(path, key):
    """returns the list of distinct hex strings for `key' in the tshark json
    output at `path', in their order of appearance
    """
    with open(path) as fd:
        caps = re.findall('"%s": "([0-9a-fA-F]*)"' % key, fd.read())
    return [cap for i, cap in enumerate(caps) if cap and cap not in caps[:i]]


def test_s1ap(path=S1AP_CAPTURES, verbose=False):
    # every capture must be decoded and re-encoded to the same bytes
    pdu  = S1AP.S1AP_PDU_Descriptions.S1AP_PDU
    caps = read_captures(path, 's1ap_raw')
    assert( path != S1AP_CAPTURES or len(caps) == 47 )
    fail = []
    for i, cap in enumerate(caps):
        buf = unhexlify(cap)
        try:
            pdu.from_aper(buf)
            val = pdu.get_val()
            if verbose:
                print(pdu.to_asn1())
            pdu.set_val(val)
            ret = pdu.to_aper()
        except Exception as err:
            fail.append('capture %i, %s: %r' % (i, cap, err))
        else:
            if ret != buf:
                fail.append('capture %i, %s: re-encoded to %s'
                            % (i, cap, hexlify(ret).decode()))
    assert( not fail ), '\n'.join(fail)


if __name__ == '__main__':
    if len(sys.argv) > 1:
        test_s1ap(sys.argv[1], verbose=True)
    else:
        test_s1ap(verbose=True)
