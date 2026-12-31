RSA
===

RSA_ is one of the most widespread and public key algorithms. Its security is
based on the difficulty of factoring large integers. The algorithm has
withstood attacks for more than 30 years, and it is therefore considered
reasonably secure.

For new designs, prefer a post-quantum algorithm (:doc:`ML-KEM <mlkem>` for encryption,
:doc:`ML-DSA <mldsa>` for signatures) or a :doc:`hybrid key <hybrid>`,
because a large quantum computer would break RSA at any key size.
If you need a traditional algorithm, :doc:`ECC <ecc>` on P-384 has smaller keys
and faster private key operations than RSA, and the same NIST status
(see :ref:`nist_transition`).

The RSA algorithm can be used for both confidentiality (encryption) and
authentication (digital signature). Signing and
decryption are significantly slower than verification and encryption.

The cryptographic strength is primarily linked to the length of the RSA modulus *n*.
Use at least 3072 bits. NIST considers such keys acceptable until the end of 2028,
deprecated from 2029, and plans to disallow them after 2032.
A 2048-bit key only provides 112 bits of security: `SP 800-57 Part 1`_ disallows
that strength for protecting data after 2030, so do not use it for data (or signatures)
that must remain protected beyond 2030 (see :ref:`nist_transition`).
Both RSA ciphertexts and RSA signatures are as large as the RSA modulus *n* (384
bytes if *n* is 3072 bit long).

With this module you can generate new RSA keys::

    >>> from Crypto.PublicKey import RSA
    >>>
    >>> mykey = RSA.generate(3072)

export an RSA private key and protect it with a password, so that it is
resistant to brute force attacks::

    >>> pwd = b'secret'
    >>> with open("myprivatekey.pem", "wb") as f:
    ...     data = mykey.export_key(passphrase=pwd)
    ...     f.write(data)

and reimport it later::

    >>> pwd = b'secret'
    >>> with open("myprivatekey.pem", "rb") as f:
    ...     data = f.read()
    ...     mykey = RSA.import_key(data, pwd)

The key is encrypted with PKCS#8 and ``'PBKDF2WithHMAC-SHA256AndAES256-CBC'``
by default. To choose another scheme, pass the ``protection`` and ``prot_params``
parameters (see :ref:`the encryption parameters of PKCS#8<enc_params>`).

You can also export the public key, which is not sensitive::

    >>> with open("mypublickey.pem", "wb") as f:
    ...     data = mykey.public_key().export_key()

For signing data with RSA, use a higher level module such as :ref:`rsa_pss`.

For encrypting data with RSA, use :ref:`rsa_oaep`.

.. _RSA: http://en.wikipedia.org/wiki/RSA_%28algorithm%29
.. _SP 800-57 Part 1: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-57pt1r5.pdf

.. automodule:: Crypto.PublicKey.RSA
   :members:
