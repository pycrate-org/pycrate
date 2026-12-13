Codec options of the ASN.1 and CSN.1 runtimes
=============================================

The ASN.1 runtime (`pycrate_asn1rt`) and the CSN.1 runtime (`pycrate_csn1`)
have a few options, which select between an encoding required by the standard
and the one produced or accepted by other implementations, or by former
versions of pycrate. This page lists them, with a minimal example for each
setting. The same information is in the docstrings of the classes:

```
pydoc pycrate_asn1rt.codecs.ASN1CodecPER
pydoc pycrate_asn1rt.codecs.ASN1CodecBER
pydoc pycrate_asn1rt.asnobj.ASN1Obj
pydoc pycrate_csn1.csnobj.CSN1Bit
```

All the encodings below are checked by `test_codec_options()` in
`test/test_asn1rt.py`. "pycrate 0.8.1" stands for pycrate up to version 0.8.1.
What asn1c and Erlang/OTP asn1 (OTP 29) do is given where it has been
observed; "-" means it has not been checked.


Setting an option
-----------------

Options are class attributes: they are set on the class itself, not on an
ASN.1 object, and apply to every object of the process until they are set
back. There is no per-object or per-call setting. To change one temporarily,
restore it in a `finally` clause:

```python
from pycrate_asn1rt.codecs import ASN1CodecPER

ASN1CodecPER.CHOICE_IDX_TEXTUAL = True
try:
    buf = Obj.to_uper()
finally:
    ASN1CodecPER.CHOICE_IDX_TEXTUAL = False
```

The examples use the following module, the values being set with `set_val()`
and encoded with `to_uper()`, `to_aper()` or decoded with `from_ber()`:

```
Codec-Options DEFINITIONS AUTOMATIC TAGS ::= BEGIN
Oct ::= SEQUENCE { f BOOLEAN, a OCTET STRING (SIZE(0..8)), b BOOLEAN }
Ch ::= CHOICE { q [5] BOOLEAN, p [1] BOOLEAN }
N10 ::= NumericString (FROM("0123456789")) (SIZE(3))
Status ::= ENUMERATED { a, b, c }
Root ::= SEQUENCE { key BOOLEAN, status Status DEFAULT b }
Inner ::= SEQUENCE { a BOOLEAN, b BOOLEAN }
Outer ::= SEQUENCE { x BIT STRING (CONTAINING Inner) }
I ::= INTEGER
P ::= PrintableString
R ::= REAL
N ::= NumericString
C ::= CLASS { &id INTEGER UNIQUE, &number INTEGER }
E C ::= { { &id 7, &number 11 } }
Use ::= SEQUENCE { id C.&id ({E}), number C.&number ({E}{@.id}) }
END
```


PER: `pycrate_asn1rt.codecs.ASN1CodecPER`
-----------------------------------------

Clause numbers are those of the 2008 and later editions of ITU-T X.691.

### Options that both peers must agree on

These three options change the encoding produced and the encoding expected
when decoding. The two forms cannot be told apart by a decoder: decoding with
the other setting fails, or returns another value without any error (see the
last column). Both peers must hence use the same setting.

| Option | Default | Effect | Clause | Interoperability |
|--------|---------|--------|--------|------------------|
| `ALIGN_ZERO_LEN` | `True` | APER only. `True`: when a length determinant encodes a zero length, the padding to an octet boundary is still added (and expected), as if the empty contents was octet-aligned. `False`: no such padding. | X.691 11.9.3.3: "If "n" is zero there shall be no further addition to the field-list", which is the `False` setting | `True`: asn1c, Erlang/OTP, pycrate 0.8.1. `False`: none of them |
| `CHOICE_IDX_TEXTUAL` | `False` | `False`: the index of a root alternative of a CHOICE follows the canonical order of the tags of the alternatives. `True`: it follows their textual order. Only matters for a CHOICE whose root alternatives are not defined in the order of their tags; no effect on SET. | X.691 23.2: "taking the alternatives in the canonical order specified in Rec. ITU-T X.680 \| ISO/IEC 8824-1, 8.6", which is the `False` setting | `False`: asn1c. `True`: Erlang/OTP, pycrate 0.8.1 |
| `NUMSTR_FROM_LEGACY` | `False` | `False`: the characters of a NumericString with a permitted alphabet (FROM) are encoded with their index in this alphabet. `True`: when they are encoded in 4 bits (alphabet of 9 to 16 characters, and of 5 to 8 characters in APER), they take the values they have in the unconstrained type (space: 0, "0" to "9": 1 to 10). | X.691 30.5.4 b): "The first is assigned the value zero and the next in canonical order is assigned a value that is one greater than the value assigned to the previous character", and its NOTE: "Item a) above can never apply to a constrained or unconstrained NumericString character, which always encodes into four bits or less using b)", which is the `False` setting | `False`: Erlang/OTP. `True`: asn1c, pycrate 0.8.1 |

| Option | Type | Value | Rule | Default | Other setting | Decoded with the other setting |
|--------|------|-------|------|---------|---------------|--------------------------------|
| `ALIGN_ZERO_LEN` | `Oct` | `{f TRUE, a ''H, b TRUE}` | APER | `8080` | `84` | `8080` decoded with `False`: `{f TRUE, a ''H, b FALSE}` |
| `CHOICE_IDX_TEXTUAL` | `Ch` | `p: TRUE` | UPER, APER | `40` | `c0` | `40` decoded with `True`: `q: TRUE` |
| `NUMSTR_FROM_LEGACY` | `N10` | `"019"` | UPER, APER | `0190` | `12a0` | error (character out of the alphabet) |
| `NUMSTR_FROM_LEGACY` | `N10` | `"123"` | UPER, APER | `1230` | `2340` | `2340` decoded with `False`: `"234"` |

### Options of the encoder

These options change the encoding produced; the decoder accepts both forms,
whatever the setting.

| Option | Default | Effect | Clause | Interoperability |
|--------|---------|--------|--------|------------------|
| `ENC_DEF_SIMPLE` | `False` | Only when `CANONICAL` is `False` (BASIC-PER; with CANONICAL-PER, the default, a DEFAULT value is never encoded). `False`: a component of a simple type equal to its DEFAULT value is not encoded. `True`: it is encoded. | X.691 19.5: "For BASIC-PER, encodings of components marked DEFAULT shall always be absent if the value to be encoded is the default value of a simple type", which is the `False` setting | `True`: pycrate 0.8.1 with `CANONICAL` disabled. asn1c, Erlang/OTP: - |
| `ENC_CONT_BSTR_PAD` | `False` | UPER only. `False`: the encoding of a value contained in a BIT STRING (CONTAINING) is not padded to an octet boundary. `True`: it is padded, as a top-level encoding. | X.691 11.1.3.2: "No padding bits shall be appended", which is the `False` setting | `True`: Erlang/OTP, pycrate 0.8.1. asn1c: - |

| Option | Type | Value | Rule | Default | Other setting |
|--------|------|-------|------|---------|---------------|
| `ENC_DEF_SIMPLE` | `Root` | `{key TRUE, status b}` | UPER, `CANONICAL = False` | `40` | `d0` |
| `ENC_CONT_BSTR_PAD` | `Outer` | `{x {a TRUE, b FALSE}}` | UPER | `0280` | `0880` |


BER, CER, DER: `pycrate_asn1rt.codecs.ASN1CodecBER`
---------------------------------------------------

These options only concern the decoder. Each one makes it reject (`True`, the
default) or accept (`False`) encodings which are forbidden by ITU-T X.690 but
are produced by some equipments. pycrate 0.8.1 and Erlang/OTP accept the four
encodings below; asn1c has not been checked.

| Option | Default | Rejected when `True` | Clause |
|--------|---------|----------------------|--------|
| `DEC_INT_STRICT` | `True` | An INTEGER or ENUMERATED value whose contents octets are not minimal, i.e. start with 9 bits all 0 or all 1 (e.g. fixed-width integers). | X.690 8.3.2 |
| `DEC_STR_STRICT` | `True` | A NumericString, PrintableString, VisibleString, IA5String, UTCTime or GeneralizedTime value with a character out of the character set of its type (e.g. PrintableString values with `*`, `@`, `_` or `&` found in X.509 certificates). | X.680 clause 41 |
| `DEC_REAL_STRICT` | `True` | REAL contents octets that are complete but forbidden: a special value followed by further octets, a binary encoding with a zero mantissa, or with an exponent in the long form starting with 9 bits all 0 or all 1. This applies to PER and OER too, which hold the same contents octets. | X.690 8.5.9, 8.5.2, 8.5.7.4 d) |
| `DEC_STR_FRAG_STRICT` | `True` | A constructed restricted character string with segments that are not OCTET STRING ones. `False` also accepts segments with the tag of the character string type, as emitted by pycrate 0.8.1 for strings fragmented with `ENC_OSTR_FRAG` or in CER. | X.690 8.23.3 to 8.23.5 |

| Option | Type | Encoding | Default (`True`) | `False` |
|--------|------|----------|------------------|---------|
| `DEC_INT_STRICT` | `I` | `02020000` | rejected (`ASN1BERDecodeErr`) | `0` |
| `DEC_STR_STRICT` | `P` | `130140` | rejected (`ASN1BERDecodeErr`) | `"@"` |
| `DEC_REAL_STRICT` | `R` | `0903800000` | rejected (`ASN1BERDecodeErr`) | `(0, 2, 0)`, i.e. 0 |
| `DEC_STR_FRAG_STRICT` | `N` | `32081202303012023030` | rejected (`ASN1BERDecodeErr`) | `"0000"` |


Value verification: `pycrate_asn1rt.asnobj.ASN1Obj`
---------------------------------------------------

`ASN1Obj._SAFE_INIT`, `_SAFE_VAL`, `_SAFE_BND` and `_SAFE_BNDTAB` enable the
verification of objects when a module is initialized, and of values, of their
constraints and of their table constraint. They are all `True` by default.
Only what `_SAFE_BNDTAB` controls has changed.

| Option | Default | Effect | Clause | Interoperability |
|--------|---------|--------|--------|------------------|
| `_SAFE_BNDTAB` | `True` | A value is verified against its table constraint. This now includes the value that the row selected by a component relation constraint gives to a fixed-type value field, unless the object set is extensible. `False` disables the verification of table constraints. | X.682 10.6 | pycrate 0.8.1 and Erlang/OTP do not verify the value of such a field. asn1c: - |

| Option | Type | BER encoding | Default (`True`) | `False` |
|--------|------|--------------|------------------|---------|
| `_SAFE_BNDTAB` | `Use` | `300680010781010b` | `{id 7, number 11}` | `{id 7, number 11}` |
| `_SAFE_BNDTAB` | `Use` | `300680010781010c` | rejected (`ASN1ObjErr`) | `{id 7, number 12}` |


CSN.1: `pycrate_csn1.csnobj.CSN1Bit`
------------------------------------

| Option | Default | Effect | Interoperability |
|--------|---------|--------|------------------|
| `_SAFE_EXCL` | `True` | A value excluded in the CSN.1 definition (`exclude ...`) is refused when decoding, raising `CSN1InvalidValueErr`. `False` disables this verification. | `False`: pycrate 0.8.1 |

Example: TS 44.018 9.1.21a, Notification/FACCH (`pycrate_csn1dir.notification_facch`),
whose `<NAS Type4 LV>` starts with `<Length: bit (8) exclude 00000000>`.
The bits `00000100 1 00000000 00 0`, in which this length is 0, are rejected
by default, and decoded with `CSN1Bit._SAFE_EXCL = False`.
