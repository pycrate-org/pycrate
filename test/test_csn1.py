# -*- coding: UTF-8 -*-
#/**
# * Software Name : pycrate
# * Version : 0.4
# *
# * Copyright 2016. Benoit Michau. ANSSI.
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
# * File Name : test/test_csn1.py
# * Created : 2016-06-22
# * Authors : Benoit Michau 
# *--------------------------------------------------------
#*/

from binascii import *
from timeit   import timeit

from pycrate_csn1dir.classmark_3_value_part           import classmark_3_value_part
from pycrate_csn1dir.ms_network_capability_value_part import ms_network_capability_value_part
from pycrate_csn1dir.ms_ra_capability_value_part      import ms_ra_capability_value_part
from pycrate_csn1dir.receive_npdu_number_list_value   import receive_npdu_number_list_value
from pycrate_csn1dir.si2quater_rest_octets            import si2quater_rest_octets
from pycrate_csn1dir.si_13_rest_octets                import si_13_rest_octets

from pycrate_csn1.csnobj import _with_json
from pycrate_core.utils  import uint_to_bitstr


def test_msnetcap():
    Obj = ms_network_capability_value_part.clone()
    buf = unhexlify(b'e5e034')
    val = [1, 1, 1, 0, 1, 0, 1, 1, [1, 1, 0, 0, 0, 0], 0, 0, 0, 1, 1, 0, 1, 0, 0]
    #
    Obj.from_bytes(buf)
    rep = Obj.repr()
    assert( Obj.get_val() == val )
    assert( Obj.to_bytes() == buf )
    #
    if _with_json:
        t = Obj.to_json()
        Obj.from_json(t)
        assert( Obj.get_val() == val )


def test_mscm3():
    Obj = classmark_3_value_part.clone()
    buf = unhexlify(b'601404cf65233b880092f28000')
    val = [0,
         ['110', [0, 0, 0, 0], 1, 4],
         ['0'],
         ['0'],
         0,
         0,
         ['0'],
         ['1', 6],
         ['0'],
         ['1', [1, ['1', 2], ['1', 2]]],
         ['0'],
         ['1', 4],
         ['1', 1],
         1,
         0,
         0,
         ['1', 3, 0, ['1', 3]],
         ['0'],
         ['0'],
         0,
         1,
         ['0'],
         ['0'],
         '0',
         0,
         0,
         0,
         ['0'],
         '0',
         1,
         0,
         ['0'],
         1,
         ['0'],
         ['0'],
         1,
         0,
         1,
         1,
         1,
         1,
         0,
         1,
         1,
         0,
         0,
         0,
         0,
         0,
         0,
         0,
         0,
         0,
         0,
         [0, 0, 0]]
    #
    Obj.from_bytes(buf)
    rep = Obj.repr()
    assert( Obj.get_val() == val )
    assert( Obj.to_bytes() == buf )
    #
    if _with_json:
        t = Obj.to_json()
        Obj.from_json(t)
        assert( Obj.get_val() == val )

def test_rcvnpdunumlist():
    Obj = receive_npdu_number_list_value.clone()
    # TODO: get a buffer to test against


def test_msracap():
    Obj = ms_ra_capability_value_part.clone()
    buf = unhexlify(b'1a53432b259ef9890040009dd9c633120080013a332c662401000260')
    val = [[['0001', # Access capabilities struct 1
           [82,
            [[4,
              ['1', [1, 0, 1, 0, 0, 0, 0]],
              1,
              1,
              0,
              0,
              ['1',
               [['0'],
                ['1', 12, 1],
                ['0'],
                ['0'],
                ['1', 12, 1],
                ['1', 3, 0, ['1', 3]]]],
              ['1', 2],
              0,
              1,
              1,
              0,
              0,
              0,
              1,
              ['0'],
              0,
              ['1', 0],
              '0',
              0,
              0,
              0,
              1,
              0,
              0,
              ['0'],
              0,
              0,
              ['0'],
              0,
              0,
              0,
              0,
              0,
              0,
              1,
              0,
              1,
              1],
             []]]],
          ['1', # more Access capabiities struct
           [['0111', # Access capabilities struct 2
             [51,
              [[4,
                ['0'],
                1,
                1,
                0,
                0,
                ['0'],
                ['1', 2],
                0,
                1,
                1,
                0,
                0,
                0,
                1,
                ['0'],
                0,
                ['1', 0],
                '0',
                0,
                0,
                0,
                1,
                0,
                0,
                ['0'],
                0,
                0,
                ['0'],
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                0,
                1,
                1],
               []]]],
            ['1', # more Access capabiities struct
             [['0100', # Access capabilities struct 3
               [51,
                [[1,
                  ['0'],
                  1,
                  1,
                  0,
                  0,
                  ['0'],
                  ['1', 2],
                  0,
                  1,
                  1,
                  0,
                  0,
                  0,
                  1,
                  ['0'],
                  0,
                  ['1', 0],
                  '0',
                  0,
                  0,
                  0,
                  1,
                  0,
                  0,
                  ['0'],
                  0,
                  0,
                  ['0'],
                  0,
                  0,
                  0,
                  0,
                  0,
                  0,
                  1,
                  0,
                  1,
                  1],
                 []]]],
              ['0']]]]]], # no more Access capabiities struct
         [[0, 0, 0, 0]]] # spare bits
    #
    Obj.from_bytes(buf)
    rep = Obj.repr()
    assert( Obj.get_val() == val )
    assert( Obj.to_bytes() == buf )
    #
    if _with_json:
        t = Obj.to_json()
        Obj.from_json(t)
        assert( Obj.get_val() == val )
    
    #
    buf = unhexlify(b'1bb3432b259ef989004000d801bbe8c662401000360068f8b1989004000d8010')
    val = [[['0001',
           [93,
            [[4,
              ['1', [1, 0, 1, 0, 0, 0, 0]],
              1,
              1,
              0,
              0,
              ['1',
               [['0'],
                ['1', 12, 1],
                ['0'],
                ['0'],
                ['1', 12, 1],
                ['1', 3, 0, ['1', 3]]]],
              ['1', 2],
              0,
              1,
              1,
              0,
              0,
              0,
              1,
              ['0'],
              0,
              ['1', 0],
              '0',
              0,
              0,
              0,
              1,
              0,
              0,
              ['0'],
              0,
              0,
              ['0'],
              0,
              0,
              0,
              0,
              0,
              0,
              1,
              1,
              1,
              1,
              ['0'],
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              0,
              1],
             []]]],
          ['1',
           [['0111',
             [62,
              [[4,
                ['0'],
                1,
                1,
                0,
                0,
                ['0'],
                ['1', 2],
                0,
                1,
                1,
                0,
                0,
                0,
                1,
                ['0'],
                0,
                ['1', 0],
                '0',
                0,
                0,
                0,
                1,
                0,
                0,
                ['0'],
                0,
                0,
                ['0'],
                0,
                0,
                0,
                0,
                0,
                0,
                1,
                1,
                1,
                1,
                ['0'],
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                1],
               []]]],
            ['1',
             [['0100',
               [62,
                [[1,
                  ['0'],
                  1,
                  1,
                  0,
                  0,
                  ['0'],
                  ['1', 2],
                  0,
                  1,
                  1,
                  0,
                  0,
                  0,
                  1,
                  ['0'],
                  0,
                  ['1', 0],
                  '0',
                  0,
                  0,
                  0,
                  1,
                  0,
                  0,
                  ['0'],
                  0,
                  0,
                  ['0'],
                  0,
                  0,
                  0,
                  0,
                  0,
                  0,
                  1,
                  1,
                  1,
                  1,
                  ['0'],
                  0,
                  0,
                  0,
                  0,
                  0,
                  0,
                  0,
                  0,
                  1],
                 []]]],
              ['0']]]]]],
         [[0, 0, 0]]]
    #
    Obj.from_bytes(buf)
    rep = Obj.repr()
    assert( Obj.get_val() == val )
    assert( Obj.to_bytes() == buf )
    #
    if _with_json:
        t = Obj.to_json()
        Obj.from_json(t)
        assert( Obj.get_val() == val )


def test_si2qr():
    Obj = si2quater_rest_octets.clone()
    buf = unhexlify(b'46a032caa88c2fcf8e0b2b2b2b2b2b2b2b2b2b2b')
    #
    Obj.from_bytes(buf)
    val = Obj.get_val()
    rep = Obj.repr()
    assert( Obj.to_bytes() == buf )
    #
    if _with_json:
        t = Obj.to_json()
        Obj.from_json(t)
        assert( Obj.get_val() == val )
    
    buf = unhexlify(b'cee0048648c0100401004010040100401000802b')
    #
    Obj.from_bytes(buf)
    val = Obj.get_val()
    rep = Obj.repr()
    assert( Obj.to_bytes() == buf )
    #
    if _with_json:
        t = Obj.to_json()
        Obj.from_json(t)
        assert( Obj.get_val() == val )
    
    buf = unhexlify(b'ef200bc10996463fc15010c1ceada382a02b2b2b')
    #
    Obj.from_bytes(buf)
    val = Obj.get_val()
    rep = Obj.repr()
    assert( Obj.to_bytes() == buf )
    #
    if _with_json:
        t = Obj.to_json()
        Obj.from_json(t)
        assert( Obj.get_val() == val )


def test_si13r():
    Obj = si_13_rest_octets.clone()
    buf = unhexlify(b'a0005847eb4a93e51a298a16ab2b2b2b2b2b2b2b')
    val = [['H',
          2,
          0,
          ['0'],
          ['0',
           1,
           0,
           6,
           0,
           [1,
            0,
            7,
            7,
            0,
            1,
            6,
            ['1', 1, 2, 4],
            ['1', 15, [[['1', 0, 5], 0, 0, 0], [1, 1], [0, 1, 0, ['0']], 0]]],
           [10, 12, 10, 0, 2]],
          ['H', 1, ['H', 1, ['L']]]],
         ['L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L',
          'L']]
    #
    Obj.from_bytes(buf)
    rep = Obj.repr()
    assert( Obj.get_val() == val )
    assert( Obj.to_bytes() == buf )
    #
    if _with_json:
        t = Obj.to_json()
        Obj.from_json(t)
        assert( Obj.get_val() == val )


def test_csn1_zero_repetition():
    # issue #99 / #235: a repetition count of 0 is valid
    from pycrate_csn1dir.packet_measurement_report_message_content import nc_measurement_report_struct
    from pycrate_csn1dir.ps_handover_radio_resources_3_ie import ccn_support_description_struct
    nc = nc_measurement_report_struct.clone()
    nc.from_bytes(unhexlify('0000'))
    assert( nc.to_bytes() == b'\x00\x00' )
    ccn = ccn_support_description_struct.clone()
    ccn.from_bytes(b'\x00')
    assert( ccn.get_val() == [0, []] )
    assert( ccn.to_bytes() == b'\x00' )
    if _with_json:
        ccn.from_json(ccn.to_json())
        assert( ccn.get_val() == [0, []] )


def test_csn1_trunc_restore_cursor():
    # issue #109: a truncated list must not consume the bits of the failed component
    for h in ('1082', '1207001308a0'):
        m = ms_ra_capability_value_part.clone()
        m.from_bytes(unhexlify(h))
        assert( hexlify(m.to_bytes()).decode() == h )


def test_csn1dir_generator_psi3_quater():
    # issue #224: the generator finds the .csn sources and PSI3 quater has a source
    from pycrate_csn1dir.generator import gen
    header, externs, pycode, objs = gen.process_file('44060', 'psi3_quater_message_content.csn')
    assert( 'psi3_quater_message_content' in objs )
    assert( '_3g_neighbour_cells_description_struct' in objs )


def test_csn1dir_ipa_rest_octets():
    # issue #100: TS 44.018 10.5.2.78, the TN and frequency fields belong to the assignment structs
    from pycrate_csn1dir import ipa_rest_octets as m
    s = m.ipa_uplink_assignment_struct.clone()
    s.from_bytes(unhexlify('50'))
    assert( s.get_val() == [[], '0', 5, ['0']] )
    s = m.ipa_downlink_assignment_struct.clone()
    s.from_bytes(unhexlify('34'))
    assert( s.get_val() == [[], '0', ['0'], 1, 5, ['0']] )
    o = m.ipa_rest_octets.clone()
    o.from_bytes(unhexlify('a8' + '2b' * 18))
    assert( o.get_val()[:4] == [['1', [[], '0', 5, ['0']]], ['0'], ['0'], ['L']] )


def test_csn1dir_si4_rest_octets_trunc():
    # issue #101: TS 44.018 10.5.2.35, SI4 Rest Octets are truncated concatenations
    from pycrate_csn1dir import si4_rest_octets as m
    o = m.si4_rest_octets_o.clone()
    o.from_bytes(unhexlify('8000'))
    assert( o.get_val() == [['H', [0, 0, 0, 0]]] )
    assert( o.to_bytes() == unhexlify('8000') )
    o = m.si4_rest_octets.clone()
    o.from_bytes(unhexlify('8000'))
    assert( o.get_val() == [[['H', [0, 0, 0, 0]]]] )


def test_csn1dir_dtm_ho_ps_rr2_trunc():
    # issue #236: TS 44.060 12.48, the Extension Information may be truncated
    from pycrate_core.charpy import Charpy
    from pycrate_csn1dir.dtm_handover_ps_radio_resources_2_ie import dtm_handover_ps_radio_resources_2_ie
    char = Charpy()
    char.set_bytes(unhexlify('0000000000000000210000000002046700'), bitlen=131)
    ie = dtm_handover_ps_radio_resources_2_ie.clone()
    ie.from_bytes(char)
    assert( char.len_bit() == 0 )
    # the IE ends with 1 (extension present), Extension Length 000110 for 7 bits
    # of Extension Information: 0 1 (EMST_NW_Capability), 1 1
    # (MTTI_DOWNLINK_ASSIGNMENT_C1), 0 0 0 (no other MTTI assignment), which
    # stops before the Rel-11 and Rel-12 extensions
    assert( ie.bin()[-14:] == '1' + '000110' + '01' + '11' + '000' )
    assert( ie.get_val()[-1] == ['1', 6, [[['0', 1], ['1', 1], ['0'], ['0'], ['0']]]] )
    assert( ie.bin() == format(0x0000000000000000210000000002046700 >> 5, '0131b') )


def test_csn1dir_si18_container_count():
    # issue #144: TS 44.018 10.5.2.37h, NR_OF_CONTAINER_OCTETS 31 takes the remaining
    # octets and 0 ends the list of Non-GSM messages
    from pycrate_csn1dir.si_18_rest_octets import si_18_rest_octets
    o = si_18_rest_octets.clone()
    o.from_bytes(unhexlify('003f' + '2b' * 18))
    assert( o.get_val()[4] == [[1, 31, [0x2b] * 18]] )
    assert( o.to_bytes() == unhexlify('003f' + '2b' * 18) )
    o = si_18_rest_octets.clone()
    o.from_bytes(unhexlify('0022aabb00' + '2b' * 15))
    assert( o.get_val()[4] == [[1, 2, [0xaa, 0xbb]]] )
    assert( o.to_bytes() == unhexlify('0022aabb00' + '2b' * 15) )


def test_csn1dir_epdan_ext_length():
    # issue #148: TS 44.060 11.2.6a, the EPD A/N extension is index + 1 bits long,
    # and the bits of the extension that are not decoded are skipped
    from pycrate_core.charpy import Charpy
    from pycrate_csn1dir.egprs_packet_downlink_ack_nack_message_content import \
        egprs_packet_downlink_ack_nack_message_content
    for ext, ext_val, buf in (
            ('000', [[['0'], ['0'], ['0']]], '904211444f55'),
            ('011', [], '904211444f55')):
        bits = '1001000001000010' + ext + '10001010001000100111101010101'
        char = Charpy()
        char.set_uint(int(bits, 2), len(bits))
        o = egprs_packet_downlink_ack_nack_message_content.clone()
        o.from_bytes(char)
        assert( char.len_bit() == 0 )
        val = o.get_val()
        assert( val[5] == ['1', 2, ext_val] )
        assert( val[6] == ['1', 20, [0, 1, 0, 317, ['0'], 21]] )
        assert( o.to_bytes() == unhexlify(buf) )
    # an extension length exceeding the buffer is a decoding error: length
    # index 7, i.e. 8 bits, with 5 bits left
    from pycrate_csn1.utils import CSN1NoCharErr
    bits = '1001000001000010' + '1000111' + '00000'
    char = Charpy()
    char.set_uint(int(bits, 2), len(bits))
    o = egprs_packet_downlink_ack_nack_message_content.clone()
    try:
        o.from_bytes(char)
    except CSN1NoCharErr:
        pass
    else:
        assert()


def test_csn1dir_pulse_format_non_hopping():
    # issue #221: TS 44.060 12.8.3, the non hopping carrier pulse format is 1, 01 or 00
    from pycrate_core.charpy import Charpy
    from pycrate_csn1dir.pulse_format_ie import pulse_format_ie
    for bits in ('111', '1101', '1100'):
        char = Charpy()
        char.set_uint(int(bits, 2), len(bits))
        o = pulse_format_ie.clone()
        o.from_bytes(char)
        assert( char.len_bit() == 0 )
        assert( o.get_val() == ['1', ['1', [bits[2:]]]] )
        assert( o.bin() == bits )


def test_csn1dir_rcvnpdunumlist_padding():
    # issue #222: TS 24.008 10.5.5.11, the list of entries is followed by 0 or 4 padding bits
    for h in ('5100', '510611', '5106117120', '510611712813'):
        o = receive_npdu_number_list_value.clone()
        o.from_bytes(unhexlify(h))
        assert( hexlify(o.to_bytes()).decode() == h )
    o = receive_npdu_number_list_value.clone()
    o.from_bytes(unhexlify('5106117120'))
    assert( o.get_val() == [[5, 16, ['', [6, 17, ['', [7, 18, []]]]]], ['0000']] )


def test_csn1dir_psi6_terminator():
    # issue #223: TS 44.060 11.2.23a, the list terminator is 3 spare bits and 00000
    from pycrate_csn1dir.psi6_message_content import psi6_message_content
    term = psi6_message_content._list[4]._list[1].clone()
    term.from_bytes(unhexlify('e0'))
    assert( term.get_val() == [[1, 1, 1], '00000'] )
    assert( term.to_bytes() == unhexlify('e0') )


def test_csn1dir_container_repetition_pd():
    # issue #232: TS 44.060 11.2.9e / 11.2.17a, each container record has its own PD
    from pycrate_csn1dir.packet_neighbour_cell_data_message_content import \
        container_repetition_struct as pncd
    from pycrate_csn1dir.packet_serving_cell_data_message_content import \
        container_repetition_struct as pscd
    for model in (pncd, pscd):
        o = model.clone()
        o.from_bytes(unhexlify('01a5225a5b00'))
        assert( o.get_val() == [[[0, ['00001', 165]], [1, ['00010', [90, 91]]]], [0, '00000']] )
        assert( o.to_bytes() == unhexlify('01a5225a5b00') )


def test_csn1dir_mua2_n_pairs():
    # issue #233: TS 44.060 12.48a.6, the RTTI Uplink TBF Assignment struct uses N_PAIRS
    from pycrate_core.charpy import Charpy
    from pycrate_csn1dir.multiple_uplink_assignment_2_ie import multiple_uplink_assignment_2_ie
    bits = '01010001000101001010010000101011100100010'
    char = Charpy()
    char.set_uint(int(bits, 2), len(bits))
    o = multiple_uplink_assignment_2_ie.clone()
    o.from_bytes(char)
    assert( char.len_bit() == 0 )
    assert( o.get_val()[7][4] == [['1', 0, [['0'], 1, 9, ['0'], ['0'], ['0'], ['0'], 1, ['0'], ['1', 3, ['1', 1], ['0']]]]] )
    assert( o.bin() == bits )


def test_csn1_unprocessed_ref():
    # issue #231: a width or count the translator could not process must not
    # silently decode as 0 bit
    from pycrate_core.charpy import Charpy
    from pycrate_csn1.utils import CSN1Err
    from pycrate_csn1.csnobj import CSN1List, CSN1Bit
    from pycrate_csn1dir.multiple_tbf_uplink_assignment_message_content import \
        uplink_assignment_2_struct
    o = CSN1List(name='t', list=[
        CSN1Bit(name='n', bit=2),
        CSN1Bit(name='v', bit=('# unprocessed: (N)', lambda: 0))])
    try:
        o._from_char(Charpy(b'\xff'))
    except CSN1Err:
        pass
    else:
        assert()
    # TS 44.060 11.2.29a, Uplink Assignment 2 struct in RTTI mode: N and M
    # depend on the PDCH pairs description and on the RTTI_USF_MODE which
    # follows the Uplink TBF Assignment 2 struct, they are not resolved
    # no optional field, RTTI mode, default PDCH pair configuration, without
    # power control parameters, 1 TBF: PFI, RLC_MODE, TFI, 2 absent fields,
    # USF_GRANULARITY, 2 absent fields, then RTTI_USF_MODE
    bits = '0' + '0' + '0' + '0' + '0' + '1' + '0' + '1' \
           + '000' + '0' \
           + '1' + '0000001' + '0' + '00001' + '0' + '0' + '0' + '0' + '0' \
           + '%s' + '0' + '0'
    for alloc, ok in (('0' + '0' + '010' + '0', True), ('1' + '11' + '0' + '010' + '0', False),
                      ('0' + '1' + '010' + '1' + '011', False)):
        char = Charpy()
        char.set_uint(int(bits % alloc, 2), len(bits % alloc))
        o = uplink_assignment_2_struct.clone()
        try:
            o.from_bytes(char)
        except CSN1Err:
            assert( not ok )
        else:
            assert( ok and char.len_bit() == 0 and o.bin() == bits % alloc )


def test_csn1dir_tbf_timeslot_allocation():
    # issue #231: TS 44.060 11.2.29a, 11.2.31a, 11.2.7a (Packet CS Release),
    # 12.42 and 12.48, Uplink TBF Assignment struct:
    # < TBF_TIMESLOT_ALLOCATION : bit (N) >, N being the number of timeslots
    # assigned to the MS in the Global Timeslot description, and
    # { 0 | 1 < USF_ALLOCATION : bit (3) > } * (M-1), M being the number of
    # timeslots assigned to the TBF in the TBF_TIMESLOT_ALLOCATION if present,
    # else in the Global Timeslot description
    from pycrate_core.charpy import Charpy
    from pycrate_csn1dir import ps_handover_radio_resources_ie as ps_ho
    from pycrate_csn1dir import dtm_handover_ps_radio_resources_ie as dtm_ho
    from pycrate_csn1dir.packet_cs_release_message_content import \
        multiple_uplink_assignment_struct as cs_rel_struct
    from pycrate_csn1dir.multiple_tbf_uplink_assignment_message_content import \
        uplink_assignment_struct, uplink_assignment_2_struct
    from pycrate_csn1dir.multiple_tbf_timeslot_reconfigure_message_content import \
        multiple_uplink_assignment_struct, multiple_uplink_assignment_2_struct
    #
    # Global Timeslot description:
    # MS_TIMESLOT_ALLOCATION with TN1, TN2 and TN3 assigned, N = 3
    gtd_3 = '0' + '01110000'
    # with power control parameters, GAMMA_TN1 and GAMMA_TN7, N = 2
    gtd_2 = '1' + '0000' + '0' + '1' + '00001' + 5*'0' + '1' + '00010'
    # end of an Uplink TBF Assignment struct, from USF_GRANULARITY:
    # TBF_TIMESLOT_ALLOCATION 101, M = 2, USF 3 then a different USF 6
    tbf_3a = '0' + '1' + '101' + '1' + '011' + '1' + '110'
    val_3a = [0, ['1', 5], ['1', 3, ['1', 6]]]
    # no TBF_TIMESLOT_ALLOCATION, M = N = 3, USF 1, the same USF, then USF 7
    tbf_3b = '0' + '0' + '1' + '001' + '0' + '1' + '111'
    val_3b = [0, ['0'], ['1', 1, [['0'], ['1', 7]]]]
    # TBF_TIMESLOT_ALLOCATION 01, M = 1, USF 2 on the single timeslot
    tbf_2a = '0' + '1' + '01' + '1' + '010'
    val_2a = [0, ['1', 1], ['1', 2, []]]
    # TBF_TIMESLOT_ALLOCATION 11, same USF 4 on all timeslots
    tbf_2b = '0' + '1' + '11' + '0' + '100'
    val_2b = [0, ['1', 3], ['0', 4]]
    #
    # start of the Uplink TBF Assignment struct, up to USF_GRANULARITY, and
    # bits before and after the Global Timeslot description and the TBFs
    for obj, pre, tbf, post in (
            # PS Handover Radio Resources, GPRS mode struct: no
            # CHANNEL_CODING_COMMAND / no PFI, RLC_MODE, TFI, 3 absent fields
            (ps_ho.gprs_mode_struct, '0' + '1', '0' + '0' + '00101' + '000', '0'),
            (dtm_ho.gprs_mode_struct, '0' + '1', '0' + '0' + '00101' + '000', '0'),
            # Packet CS Release, Multiple Uplink Assignment struct:
            # EXTENDED_DYNAMIC_ALLOCATION, no P0 / no PFI, TFI, 3 absent fields
            (cs_rel_struct, '0' + '0' + '1', '0' + '00101' + '000', ''),
            # Multiple TBF Timeslot Reconfigure, Multiple Uplink Assignment struct:
            # EXTENDED_DYNAMIC_ALLOCATION, no P0 and starting time / PFI,
            # RLC_MODE, TFI, 3 absent fields
            (multiple_uplink_assignment_struct, '0' + '0' + '0' + '1',
             '1' + '0000001' + '0' + '00101' + '000', ''),
            # Multiple TBF Uplink Assignment, Uplink Assignment struct:
            # EXTENDED_DYNAMIC_ALLOCATION, no control timeslot, P0 and starting
            # time / PFI, RLC_MODE, TFI, 3 absent fields
            (uplink_assignment_struct, '0' + '0' + '0' + '0' + '1',
             '1' + '0000001' + '0' + '00101' + '000', '')):
        for gtd, tbfs, vals in (
                (gtd_3, (tbf_3a, tbf_3b), (val_3a, val_3b)),
                (gtd_2, (tbf_2a, tbf_2b), (val_2a, val_2b))):
            bits = pre + gtd + ''.join(['1' + tbf + t for t in tbfs]) + '0' + post
            char = Charpy()
            char.set_uint(int(bits, 2), len(bits))
            o = obj.clone()
            o.from_bytes(char)
            assert( char.len_bit() == 0 )
            # values of the TBFs, within the last alternative of the uplink part
            alt = [v for v in o.get_val() if isinstance(v, list) and len(v) == 4][-1]
            assert( [t[1][-3:] for t in alt[2]] == list(vals) )
            assert( o.bin() == bits )
            if _with_json:
                txt = o.to_json()
                o = obj.clone()
                o.from_json(txt)
                assert( o.bin() == bits )
            o.repr()
    #
    # Uplink Assignment 2 struct in BTTI mode, Timeslot description 2 struct:
    # MS_TIMESLOT_ALLOCATION_C1 TN0 and TN1, MS_TIMESLOT_ALLOCATION_C2 TN2,
    # N = 3, TBF_TIMESLOT_ALLOCATION 110, M = 2, USF 2 then the same USF
    for obj, pre, tbf in (
            # Multiple TBF Uplink Assignment: EXTENDED_DYNAMIC_ALLOCATION, no
            # control timeslots, P0 and FANR, BTTI mode / PFI, RLC_MODE, TFI,
            # 2 absent fields, USF_GRANULARITY, 2 absent fields
            (uplink_assignment_2_struct, '0' + '0' + '0' + '0' + '0' + '1' + '1',
             '0000001' + '0' + '00001' + '00' + '0' + '00'),
            # Multiple TBF Timeslot Reconfigure: EXTENDED_DYNAMIC_ALLOCATION, no
            # P0 and FANR, BTTI mode / PFI, RLC_MODE, TFI, 4 absent fields,
            # USF_GRANULARITY
            (multiple_uplink_assignment_2_struct, '0' + '0' + '0' + '1' + '1',
             '0000001' + '0' + '00001' + '0000' + '0')):
        bits = pre \
               + '0' + '11000000' + '1' + '00100000' \
               + '1' + tbf + '1' + '110' + '1' + '010' + '0' + '0' + '0'
        char = Charpy()
        char.set_uint(int(bits, 2), len(bits))
        o = obj.clone()
        o.from_bytes(char)
        assert( char.len_bit() == 0 )
        tbf_val = o.get_val()[-1][1][2][0][1]
        assert( tbf_val[-2:] == [['1', 6], ['1', 2, ['0']]] )
        assert( o.bin() == bits )


def test_gmr1_csn1_cell_information_field():
    # issue #231: ETSI TS 101 376-4-8 11.5.2.126 and TS 101 376-4-12 11.2.4,
    # FDD_CELL_INFORMATION Field : bit (p(NR_OF_FDD_CELLS)), with "p(x) defined
    # in table 11.2.9b.2.a / ETSI TS 144 060": p(0) = 0, p(1) = 10, p(2) = 19,
    # and q(1) = 9 in table 11.2.9b.2.b
    from pycrate_core.charpy import Charpy
    from pycrate_gmr1_csn1 import segment_4a
    from pycrate_gmr1_csn1 import packet_cell_change_order_message_content as pcco
    for obj, pre, nr, bl in (
            (segment_4a.repeated_utran_fdd_neighbour_cells_struct, '', 0, 0),
            (segment_4a.repeated_utran_fdd_neighbour_cells_struct, '', 1, 10),
            (segment_4a.repeated_utran_fdd_neighbour_cells_struct, '', 2, 19),
            (pcco.repeated_utran_fdd_neighbour_cells_struct, '0', 0, 0),
            (pcco.repeated_utran_fdd_neighbour_cells_struct, '0', 1, 10),
            (pcco.repeated_utran_tdd_neighbour_cells_struct, '0', 0, 0),
            (pcco.repeated_utran_tdd_neighbour_cells_struct, '0', 1, 9)):
        bits = pre + '00000000000001' + '0' + uint_to_bitstr(nr, 5) + bl * '1'
        char = Charpy()
        char.set_uint(int(bits, 2), len(bits))
        o = obj.clone()
        o.from_bytes(char)
        assert( char.len_bit() == 0 )
        assert( o.get_val()[-3:] == [0, nr, (1 << bl) - 1] )
        assert( o.bin() == bits )


def test_csn1dir_nas_type4_lv_min_length():
    # issue #230: the type 4 IE carried as length and value has at least 1 value octet
    from pycrate_core.charpy import Charpy
    from pycrate_csn1.utils import CSN1InvalidValueErr
    from pycrate_csn1dir.notification_facch import notification_facch
    from pycrate_csn1dir.vbs_vgcs_reconfigure import vbs_vgcs_reconfigure
    for obj, bits, ok in (
            (notification_facch, '00000100' + '1' + '00000000' + '00' + '0', False),
            (notification_facch, '00000100' + '1' + '00000001' + '00010001' + '00' + '0', True),
            (vbs_vgcs_reconfigure, '00011000' + '0' * 24 + '10' + '00000000' + '0' * 16 + '0', False)):
        char = Charpy()
        char.set_uint(int(bits, 2), len(bits))
        o = obj.clone()
        try:
            o.from_bytes(char)
        except CSN1InvalidValueErr:
            assert( not ok )
        else:
            assert( ok and o.bin() == bits )
    # the verification of excluded values can be disabled
    from pycrate_csn1.csnobj import CSN1Bit
    bits = '00000100' + '1' + '00000000' + '00' + '0'
    char = Charpy()
    char.set_uint(int(bits, 2), len(bits))
    o = notification_facch.clone()
    CSN1Bit._SAFE_EXCL = False
    try:
        o.from_bytes(char)
    finally:
        CSN1Bit._SAFE_EXCL = True
    assert( char.len_bit() == 0 and o.bin() == bits )


def test_csn1_zero_width_json():
    # issue #234: a field of 0 bit decodes to an empty value and supports JSON
    from pycrate_core.charpy import Charpy
    from pycrate_csn1dir.packet_measurement_order_message_content import \
        repeated_utran_fdd_neighbour_cells_struct
    bits = '0' + '0' * 14 + '0' + '00000'
    char = Charpy()
    char.set_uint(int(bits, 2), len(bits))
    o = repeated_utran_fdd_neighbour_cells_struct.clone()
    o.from_bytes(char)
    assert( o.bin() == bits )
    if _with_json:
        o2 = repeated_utran_fdd_neighbour_cells_struct.clone()
        o2.from_json(o.to_json())
        assert( o2.bin() == bits )


def test_csn1dir_emr_bitmap_end():
    # issue #71: TS 44.018 9.1.55, the reporting bitmap ends at the end of the
    # available bits, the following L | H selector keeps its padding offset
    from pycrate_csn1dir.enhanced_measurement_report import enhanced_measurement_report
    o = enhanced_measurement_report.clone()
    o.from_bytes(unhexlify('1002000000000000000000000001'))
    v = o.get_val()
    assert( v[10] == ['1', [['0']] * 96] )
    assert( v[11] == ['L', 0] )
    assert( o.to_bytes() == unhexlify('1002000000000000000000000001') )


def test_csn1dir_psi16_drx_coeff():
    # issue #228: TS 44.118 9.3.16, the CN domain specific DRX cycle length
    # coefficient is 2 bits
    from pycrate_csn1dir.psi16_message_content import psi16_message_content
    o = psi16_message_content.clone()
    o.from_bytes(unhexlify('000091a136d5e6d68b'))
    v = o.get_val()
    assert( v[7] == [[0, 3], [1, 2]] )
    assert( o.to_bytes() == unhexlify('000091a136d5e6d68b') )


def test_csn1_lref_restore_on_error():
    # the buffer length set for a length-limited object must be restored when
    # its decoding fails and an enclosing object recovers from the error
    from pycrate_core.charpy import Charpy
    from pycrate_csn1.csnobj import CSN1List, CSN1Alt, CSN1Bit, CSN1Val
    lim = lambda: CSN1List(name='lim', lref=4, list=[CSN1Bit(name='x', bit=8)])
    for o, val, cur in (
            # null alternative taken after the failure (issue #222)
            (CSN1List(name='t', list=[
                CSN1Alt(name='a', alt={'': ('', [lim()]), None: ('', [])}),
                CSN1Bit(name='y', bit=8)]),
             [[], 0xab], 8),
            # truncated list (issue #109)
            (CSN1List(name='t', list=[
                CSN1List(name='tr', trunc=True, list=[CSN1Bit(name='w', bit=2), lim()]),
                CSN1Bit(name='y', bit=8)]),
             [[2], 0xaf], 10),
            # end of an indefinite repetition
            (CSN1List(name='t', list=[
                CSN1List(name='rep', num=-1, list=[CSN1Val(name='', val='1'), lim()]),
                CSN1Bit(name='y', bit=8)]),
             [[], 0xab], 8)):
        char = Charpy(b'\xab\xcd')
        o._from_char(char)
        assert( o.get_val() == val )
        assert( char._cur == cur and char._len_bit == 16 )


def test_perf_csn1():
    
    print('[+] CSN.1 MS network capability decoding and re-encoding')
    Ta = timeit(test_msnetcap, number=600)
    print('test_msnetcap: {0:.4f}'.format(Ta))
    
    print('[+] CSN.1 MS classmark 3 decoding and re-encoding')
    Tb = timeit(test_mscm3, number=200)
    print('test_mscm3: {0:.4f}'.format(Tb))
    
    print('[+] CSN.1 MS radio access capability decoding and re-encoding')
    Tc = timeit(test_msracap, number=30)
    print('test_msracap: {0:.4f}'.format(Tc))
    
    print('[+] CSN.1 SI2 quater rest octets decoding and re-encoding')
    Td = timeit(test_si2qr, number=50)
    print('test_si2qr: {0:.4f}'.format(Td))
    
    print('[+] CSN.1 SI13 rest octets decoding and re-encoding')
    Te = timeit(test_si13r, number=200)
    print('test_si13r: {0:.4f}'.format(Te))
    
    print('[+] test_csn1 total time: {0:.4f}'.format(Ta+Tb+Tc+Td+Te))


if __name__ == '__main__':
    test_perf_csn1()

