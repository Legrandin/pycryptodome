ECC
===

ECC_ (Elliptic Curve Cryptography) is a modern and efficient type of public key cryptography.
Its security is based on the difficulty to solve discrete logarithms
on the field defined by specific equations computed over a curve.

ECC can be used to create digital signatures or to perform a key exchange.

Compared to traditional algorithms like RSA, an ECC key
is significantly smaller at the same security level.
For instance, a 3072-bit RSA key takes 768 bytes whereas the equally strong NIST P-256
private key only takes 32 bytes (that is, 256 bits).

With this module you can generate new ECC keys::

    >>> from Crypto.PublicKey import ECC
    >>>
    >>> mykey = ECC.generate(curve='p384')

export an ECC private key and protect it with a password, so that it is
resistant to brute force attacks::

    >>> pwd = b'secret'
    >>> with open("myprivatekey.pem", "wt") as f:
    ...     data = mykey.export_key(format='PEM', passphrase=pwd)
    ...     f.write(data)

and reimport it later::

    >>> pwd = b'secret'
    >>> with open("myprivatekey.pem", "rt") as f:
    ...     data = f.read()
    ...     mykey = ECC.import_key(data, pwd)

The key is encrypted with PKCS#8 and ``'PBKDF2WithHMAC-SHA256AndAES256-CBC'``
by default. To choose another scheme, pass the ``protection`` and ``prot_params``
parameters (see :ref:`the encryption parameters of PKCS#8<enc_params>`).

You can also export the public key, which is not sensitive::

    >>> with open("mypublickey.pem", "wt") as f:
    ...     data = mykey.public_key().export_key(format='PEM')

.. _ECC table:
.. csv-table::
   :header: Curve, Canonical name, Aliases
   :widths: 15, 15, 70

   "NIST P-192", "``'NIST P-192'``", "``'p192'``, ``'P-192'``, ``'prime192v1'``, ``'secp192r1'``"
   "NIST P-224", "``'NIST P-224'``", "``'p224'``, ``'P-224'``, ``'prime224v1'``, ``'secp224r1'``"
   "NIST P-256", "``'NIST P-256'``", "``'p256'``, ``'P-256'``, ``'prime256v1'``, ``'secp256r1'``"
   "NIST P-384", "``'NIST P-384'``", "``'p384'``, ``'P-384'``, ``'prime384v1'``, ``'secp384r1'``"
   "NIST P-521", "``'NIST P-521'``", "``'p521'``, ``'P-521'``, ``'prime521v1'``, ``'secp521r1'``"
   "Ed25519",    "``'Ed25519'``", "``'ed25519'``"
   "Ed448",      "``'Ed448'``", "``'ed448'``"
   "Curve25519", "``'Curve25519'``", "``'curve25519'``"
   "Curve448", "``'Curve448'``", "``'curve448'``"
   "secp256k1", "``'secp256k1'``", "``'k256'``, ``'K-256'``, ``'bitcoin'``"

For more information about each NIST curve see `FIPS 186-4`_, Section D.1.2.

In December 2026, NIST deprecated the curves smaller than 384 bits (including P-256 and Ed25519),
and it disallows them for new signatures and key agreements after 2027.
P-384, P-521 and Ed448 remain acceptable until the end of 2028.
No curve is secure against a large quantum computer.
See :ref:`nist_transition`.

Curves Ed25519 and Ed448 are defined in RFC8032_.

Curves Curve25519 and Curve448 are defined in RFC7748_.

The curve secp256k1 is defined in `SEC 2`_, Section 2.4.1.
`NIST SP 800-186`_ (Appendix H) only allows it for blockchain-related applications:
prefer another curve for any other purpose.
It has no standard use in HPKE or in OpenSSH, so those two do not accept its keys.
ECDSA with this curve is defined in `SEC 1`_: in :mod:`Crypto.Signature.DSS`,
use the mode ``'sec1'`` or ``'deterministic-rfc6979'`` (and not ``'fips-186-3'``).

The ECC keys can be used to perform or verify signatures, using the modules
:mod:`Crypto.Signature.DSS` (ECDSA; NIST curves and secp256k1 only)
or :mod:`Crypto.Signature.eddsa` (EdDSA; Ed25519 and Ed448 curve only).

.. _SEC 1: https://www.secg.org/sec1-v2.pdf
.. _SEC 2: https://www.secg.org/sec2-v2.pdf
.. _NIST SP 800-186: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf
.. _ECC: http://andrea.corbellini.name/2015/05/17/elliptic-curve-cryptography-a-gentle-introduction/
.. _`FIPS 186-4`: http://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-4.pdf
.. _RFC8032: https://datatracker.ietf.org/doc/html/rfc8032

.. automodule:: Crypto.PublicKey.ECC
    :members:
