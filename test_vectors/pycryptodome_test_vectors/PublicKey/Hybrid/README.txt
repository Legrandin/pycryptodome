Test vectors for the hybrid KEMs MLKEM768-P256, MLKEM768-X25519 and MLKEM1024-P384

test-vectors.json

    The file test-vectors.json of draft-irtf-cfrg-concrete-hybrid-kems, unmodified:

        https://github.com/cfrg/draft-irtf-cfrg-concrete-hybrid-kems
        (commit e76e1939fb5bec71d3d6c206de20ca2c008f1f80, 6 July 2026)

Test vectors for the composite ML-DSA signatures of RFC 10073

rfc10073-testvectors.json

    The file src/testvectors.json of the repository of RFC 10073 (Appendix E,
    reference [TestVectors]), unmodified:

        https://github.com/lamps-wg/draft-composite-sigs
        (commit f0627ab34acfe1aee0abce4bee91ed2b577eab76, 7 January 2026)

Interoperability artifacts for the composite ML-DSA signatures of RFC 10073

hackathon/<provider>_<parameter set>_ta.der
hackathon/<provider>_<parameter set>_priv.der

    The self-signed certificate (_ta) and the PKCS#8 private key (_priv) of each
    parameter set, as published by three independent implementations at the IETF
    Hackathon (files artifacts_certs_r5.zip, renamed, contents unmodified):

        https://github.com/IETF-Hackathon/pqc-certificates
        (commit 9504311933997c3875f9c26616939a8693c28751, 25 November 2026)

    bc          providers/bc (Bouncy Castle)
    openssl     providers/openssl-composite-preliminary-impl
    cryptonext  providers/cryptonext

    The brainpool parameter sets (not supported) are left out.

hackathon/entrust-pkihub_<parameter set>_priv.der

    The ECDSA private keys of providers/entrust-pkihub (same commit), which are
    not valid: their ECPrivateKey contains the publicKey field, which RFC 10073
    (Section 4.2) forbids.
