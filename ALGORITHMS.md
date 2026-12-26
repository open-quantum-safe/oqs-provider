Algorithms supported
====================

This page lists all quantum-safe algorithms supported by oqs-provider.

Some algorithms by default may not be enabled for use in the master code-generator template file.

As standardization for these algorithms within TLS is not done, all TLS code points/IDs can be changed from their default values to values set by environment variables. This facilitates interoperability testing with TLS1.3 implementations that use different IDs.

Algorithms that are disabled or cannot be used in TLS 1.3 have no code point and are not listed below.

The following list of algorithms may change when loading oqsprovider (version >= 0.9.0) with OpenSSL (version >= 3.5.0); please see [README.md](README.md#using-with-openssl-3.5.0).

Also available is an environment-variable driven mechanism to disable operation of all hybrid (classic+PQ) algorithms: This can be facilitated by setting the environment variable "OQS_CEDE_HYBRIDS".

The "OpenSSL x.y" columns below show which provider serves an algorithm when `oqsprovider` is loaded in that OpenSSL release: `oqsprovider`, OpenSSL's `default` provider, `both` or `none`. `-` means not recorded, e.g., because the algorithm is disabled by default. [scripts/check_algorithms.py](scripts/check_algorithms.py) checks and updates these columns. In the code point table the columns refer to use in TLS, in the OID table to the signature algorithm itself: e.g., SLH-DSA is served by `default` from OpenSSL 3.5 but is usable in TLS only from 4.1.

# Code points / algorithm IDs

<!--- OQS_TEMPLATE_FRAGMENT_IDS_START -->
|Algorithm name | default ID | enabled | OpenSSL 3.5 | OpenSSL 4.0 | OpenSSL 4.1 | environment variable |
|---------------|:----------:|:-------:|:-----------:|:-----------:|:-----------:|----------------------|
| efrodo640aes | 65024 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_EFRODO640AES |
| p256_efrodo640aes | 65025 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_EFRODO640AES |
| x25519_efrodo640aes | 65026 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X25519_EFRODO640AES |
| efrodo640shake | 65027 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_EFRODO640SHAKE |
| p256_efrodo640shake | 65028 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_EFRODO640SHAKE |
| x25519_efrodo640shake | 65029 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X25519_EFRODO640SHAKE |
| efrodo976aes | 65030 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_EFRODO976AES |
| p384_efrodo976aes | 65031 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_EFRODO976AES |
| x448_efrodo976aes | 65032 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X448_EFRODO976AES |
| efrodo976shake | 65033 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_EFRODO976SHAKE |
| p384_efrodo976shake | 65034 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_EFRODO976SHAKE |
| x448_efrodo976shake | 65035 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X448_EFRODO976SHAKE |
| efrodo1344aes | 65036 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_EFRODO1344AES |
| p521_efrodo1344aes | 65037 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_EFRODO1344AES |
| efrodo1344shake | 65038 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_EFRODO1344SHAKE |
| p521_efrodo1344shake | 65039 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_EFRODO1344SHAKE |
| frodo640aes | 65059 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FRODO640AES |
| p256_frodo640aes | 65060 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_FRODO640AES |
| x25519_frodo640aes | 65061 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X25519_FRODO640AES |
| frodo640shake | 65062 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FRODO640SHAKE |
| p256_frodo640shake | 65063 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_FRODO640SHAKE |
| x25519_frodo640shake | 65064 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X25519_FRODO640SHAKE |
| frodo976aes | 65065 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FRODO976AES |
| p384_frodo976aes | 65066 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_FRODO976AES |
| x448_frodo976aes | 65067 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X448_FRODO976AES |
| frodo976shake | 65068 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FRODO976SHAKE |
| p384_frodo976shake | 65069 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_FRODO976SHAKE |
| x448_frodo976shake | 65070 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X448_FRODO976SHAKE |
| frodo1344aes | 65071 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FRODO1344AES |
| p521_frodo1344aes | 65072 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_FRODO1344AES |
| frodo1344shake | 65073 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FRODO1344SHAKE |
| p521_frodo1344shake | 65074 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_FRODO1344SHAKE |
| mlkem512 | 512 | Yes | default | default | default | OQS_CODEPOINT_MLKEM512 |
| SecP256r1MLKEM512 | 0x11e9 | Yes | oqsprovider | none | none | OQS_CODEPOINT_SECP256R1MLKEM512 |
| x25519_mlkem512 | 0x11ea | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X25519_MLKEM512 |
| bp256_mlkem512 | 65056 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_BP256_MLKEM512 |
| mlkem768 | 513 | Yes | default | default | default | OQS_CODEPOINT_MLKEM768 |
| p384_mlkem768 | 65083 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_MLKEM768 |
| x448_mlkem768 | 65084 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X448_MLKEM768 |
| bp384_mlkem768 | 65057 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_BP384_MLKEM768 |
| X25519MLKEM768 | 0x11ec | Yes | default | default | default | OQS_CODEPOINT_X25519MLKEM768 |
| SecP256r1MLKEM768 | 0x11eb | Yes | default | default | default | OQS_CODEPOINT_SECP256R1MLKEM768 |
| mlkem1024 | 514 | Yes | default | default | default | OQS_CODEPOINT_MLKEM1024 |
| p521_mlkem1024 | 65085 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_MLKEM1024 |
| SecP384r1MLKEM1024 | 0x11ED | Yes | default | default | default | OQS_CODEPOINT_SECP384R1MLKEM1024 |
| bp512_mlkem1024 | 65058 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_BP512_MLKEM1024 |
| bikel1 | 65040 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_BIKEL1 |
| p256_bikel1 | 65041 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_BIKEL1 |
| x25519_bikel1 | 65042 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X25519_BIKEL1 |
| bikel3 | 65043 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_BIKEL3 |
| p384_bikel3 | 65044 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_BIKEL3 |
| x448_bikel3 | 65045 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X448_BIKEL3 |
| bikel5 | 65046 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_BIKEL5 |
| p521_bikel5 | 65047 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_BIKEL5 |
| hqc1 | 65086 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_HQC1 |
| p256_hqc1 | 65087 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_HQC1 |
| x25519_hqc1 | 65088 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X25519_HQC1 |
| hqc3 | 65089 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_HQC3 |
| p384_hqc3 | 65090 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_HQC3 |
| x448_hqc3 | 65091 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_X448_HQC3 |
| hqc5 | 65092 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_HQC5 |
| p521_hqc5 | 65093 | Yes | oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_HQC5 |
| mldsa44 | 0x0904 |Yes| default | default | default | OQS_CODEPOINT_MLDSA44|
| p256_mldsa44 | 0xff06 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_MLDSA44|
| rsa3072_mldsa44 | 0xff07 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_RSA3072_MLDSA44|
| mldsa65 | 0x0905 |Yes| default | default | default | OQS_CODEPOINT_MLDSA65|
| p384_mldsa65 | 0xff08 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_MLDSA65|
| mldsa87 | 0x0906 |Yes| default | default | default | OQS_CODEPOINT_MLDSA87|
| p521_mldsa87 | 0xff09 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_MLDSA87|
| falcon512 | 0xfed7 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FALCON512|
| p256_falcon512 | 0xfed8 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_FALCON512|
| rsa3072_falcon512 | 0xfed9 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_RSA3072_FALCON512|
| falconpadded512 | 0xfedc |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FALCONPADDED512|
| p256_falconpadded512 | 0xfedd |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_FALCONPADDED512|
| rsa3072_falconpadded512 | 0xfede |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_RSA3072_FALCONPADDED512|
| falcon1024 | 0xfeda |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FALCON1024|
| p521_falcon1024 | 0xfedb |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_FALCON1024|
| falconpadded1024 | 0xfedf |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FALCONPADDED1024|
| p521_falconpadded1024 | 0xfee0 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_FALCONPADDED1024|
| mayo1 | 0xff7b |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_MAYO1|
| p256_mayo1 | 0xff7f |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_MAYO1|
| mayo2 | 0xff7c |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_MAYO2|
| p256_mayo2 | 0xff80 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_MAYO2|
| mayo3 | 0xff7d |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_MAYO3|
| p384_mayo3 | 0xff81 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_MAYO3|
| mayo5 | 0xff7e |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_MAYO5|
| p521_mayo5 | 0xff82 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_MAYO5|
| crossrsdp128balanced | 0xff53 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_CROSSRSDP128BALANCED|
| ov_ip_pkc | 0xfe00 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_OV_IP_PKC|
| p256_ov_ip_pkc | 0xfe01 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_OV_IP_PKC|
| ov_ip_pkc_skc | 0xfe02 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_OV_IP_PKC_SKC|
| p256_ov_ip_pkc_skc | 0xfe03 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_OV_IP_PKC_SKC|
| snova1k | 0xff83 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SNOVA1K|
| p256_snova1k | 0xff84 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_SNOVA1K|
| snova1b | 0xff85 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SNOVA1B|
| p256_snova1b | 0xff86 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_SNOVA1B|
| snova1s | 0xff87 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SNOVA1S|
| p256_snova1s | 0xff88 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_SNOVA1S|
| snova3k | 0xff89 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SNOVA3K|
| p384_snova3k | 0xff8a |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_SNOVA3K|
| snova3b | 0xff8b |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SNOVA3B|
| p384_snova3b | 0xff8c |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_SNOVA3B|
| snova3s | 0xff8d |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SNOVA3S|
| p384_snova3s | 0xff8e |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_SNOVA3S|
| snova5k | 0xff8f |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SNOVA5K|
| p521_snova5k | 0xff90 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_SNOVA5K|
| snova5b | 0xff91 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SNOVA5B|
| p521_snova5b | 0xff92 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_SNOVA5B|
| snova5s | 0xff93 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SNOVA5S|
| p521_snova5s | 0xff94 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_SNOVA5S|
| slhdsasha2128s | 0x0911 |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHA2128S|
| slhdsasha2128f | 0x0912 |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHA2128F|
| slhdsasha2192s | 0x0913 |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHA2192S|
| slhdsasha2192f | 0x0914 |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHA2192F|
| slhdsasha2256s | 0x0915 |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHA2256S|
| slhdsasha2256f | 0x0916 |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHA2256F|
| slhdsashake128s | 0x0917 |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHAKE128S|
| slhdsashake128f | 0x0918 |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHAKE128F|
| slhdsashake192s | 0x0919 |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHAKE192S|
| slhdsashake192f | 0x091A |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHAKE192F|
| slhdsashake256s | 0x091B |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHAKE256S|
| slhdsashake256f | 0x091C |Yes| none | none | default | OQS_CODEPOINT_SLHDSASHAKE256F|
| mqom3cat1gf16fastct | 0xff99 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_MQOM3CAT1GF16FASTCT|
| p256_mqom3cat1gf16fastct | 0xff9a |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_MQOM3CAT1GF16FASTCT|
| mqom3cat3gf16fastct | 0xffa5 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_MQOM3CAT3GF16FASTCT|
| p384_mqom3cat3gf16fastct | 0xffa6 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_MQOM3CAT3GF16FASTCT|
| mqom3cat5gf16fastct | 0xffb1 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_MQOM3CAT5GF16FASTCT|
| p521_mqom3cat5gf16fastct | 0xffb2 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_MQOM3CAT5GF16FASTCT|
| faest128f | 0xfe04 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FAEST128F|
| p256_faest128f | 0xfe05 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_FAEST128F|
| faest192f | 0xfe06 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FAEST192F|
| p384_faest192f | 0xfe07 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_FAEST192F|
| faest256f | 0xfe08 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_FAEST256F|
| p521_faest256f | 0xfe09 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_FAEST256F|
| sdith3l1gf2fast | 0xfe0a |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SDITH3L1GF2FAST|
| p256_sdith3l1gf2fast | 0xfe10 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_SDITH3L1GF2FAST|
| sdith3l3gf2fast | 0xfe11 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SDITH3L3GF2FAST|
| p384_sdith3l3gf2fast | 0xfe12 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_SDITH3L3GF2FAST|
| sdith3l5gf2fast | 0xfe13 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SDITH3L5GF2FAST|
| p521_sdith3l5gf2fast | 0xfe14 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_SDITH3L5GF2FAST|
| sqisignp3243 | 0xfe15 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SQISIGNP3243|
| p256_sqisignp3243 | 0xfe16 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_SQISIGNP3243|
| sqisignp50027 | 0xfe17 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SQISIGNP50027|
| p384_sqisignp50027 | 0xfe18 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_SQISIGNP50027|
| sqisignp66417 | 0xfe19 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_SQISIGNP66417|
| p521_sqisignp66417 | 0xfe1a |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_SQISIGNP66417|
| qruov1q31l10shake | 0xfe1b |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_QRUOV1Q31L10SHAKE|
| p256_qruov1q31l10shake | 0xfe1c |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P256_QRUOV1Q31L10SHAKE|
| qruov3q31l10shake | 0xfe1d |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_QRUOV3Q31L10SHAKE|
| p384_qruov3q31l10shake | 0xfe1e |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P384_QRUOV3Q31L10SHAKE|
| qruov5q31l10shake | 0xfe1f |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_QRUOV5Q31L10SHAKE|
| p521_qruov5q31l10shake | 0xfe20 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_CODEPOINT_P521_QRUOV5Q31L10SHAKE|
<!--- OQS_TEMPLATE_FRAGMENT_IDS_END -->

Changing code points
--------------------

In order to dynamically change the code point of any one algorithm, the respective
environment variable listed above has to be set to the `INT`eger value of the
desired code point. For example, as Cloudflare has chosen `0xfe30` as the code
point for their hybrid X25519_kyber512 implementation, the following command
can be used to successfully confirm interoperability between the oqs-provider
and the Cloudflare infrastructure using this hybrid classic/quantum-safe algorithm:

```
OQS_CODEPOINT_X25519_KYBER512=65072  ./openssl/apps/openssl s_client -groups x25519_kyber512 -connect cloudflare.com:443 -provider-path _build/oqsprov -provider oqsprovider -provider default
```

# OIDs

Along the same lines as the code points, X.509 OIDs may be subject to change
prior to final standardization. The environment variables below permit
adapting the OIDs of all supported signature algorithms as per the table below.
OIDs denoted with NULL are not maintained and may lead to errors in code
execution. Anyone interested in using an algorithm with such designation is
requested to contribute to the maintenance of these OIDs along the lines
discussed in https://github.com/open-quantum-safe/oqs-provider/issues/351.

<!--- OQS_TEMPLATE_FRAGMENT_OIDS_START -->
|Algorithm name |    default OID    | enabled | OpenSSL 3.5 | OpenSSL 4.0 | OpenSSL 4.1 | environment variable |
|---------------|:-----------------:|:-------:|:-----------:|:-----------:|:-----------:|----------------------|
| mldsa44 | 2.16.840.1.101.3.4.3.17 |Yes| default | default | default | OQS_OID_MLDSA44|
| p256_mldsa44 | 1.3.9999.7.5 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_MLDSA44|
| rsa3072_mldsa44 | 1.3.9999.7.6 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_RSA3072_MLDSA44|
| mldsa65 | 2.16.840.1.101.3.4.3.18 |Yes| default | default | default | OQS_OID_MLDSA65|
| p384_mldsa65 | 1.3.9999.7.7 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_MLDSA65|
| mldsa87 | 2.16.840.1.101.3.4.3.19 |Yes| default | default | default | OQS_OID_MLDSA87|
| p521_mldsa87 | 1.3.9999.7.8 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_MLDSA87|
| falcon512 | 1.3.9999.3.11 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_FALCON512|
| p256_falcon512 | 1.3.9999.3.12 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_FALCON512|
| rsa3072_falcon512 | 1.3.9999.3.13 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_RSA3072_FALCON512|
| falconpadded512 | 1.3.9999.3.16 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_FALCONPADDED512|
| p256_falconpadded512 | 1.3.9999.3.17 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_FALCONPADDED512|
| rsa3072_falconpadded512 | 1.3.9999.3.18 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_RSA3072_FALCONPADDED512|
| falcon1024 | 1.3.9999.3.14 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_FALCON1024|
| p521_falcon1024 | 1.3.9999.3.15 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_FALCON1024|
| falconpadded1024 | 1.3.9999.3.19 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_FALCONPADDED1024|
| p521_falconpadded1024 | 1.3.9999.3.20 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_FALCONPADDED1024|
| mayo1 | 1.3.9999.8.1.5 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_MAYO1|
| p256_mayo1 | 1.3.9999.8.1.6 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_MAYO1|
| mayo2 | 1.3.9999.8.2.5 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_MAYO2|
| p256_mayo2 | 1.3.9999.8.2.6 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_MAYO2|
| mayo3 | 1.3.9999.8.3.5 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_MAYO3|
| p384_mayo3 | 1.3.9999.8.3.6 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_MAYO3|
| mayo5 | 1.3.9999.8.5.5 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_MAYO5|
| p521_mayo5 | 1.3.9999.8.5.6 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_MAYO5|
| crossrsdp128balanced | 1.3.6.1.4.1.62245.2.1.1.2.2 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_CROSSRSDP128BALANCED|
| crossrsdp128fast | 1.3.6.1.4.1.62245.2.1.2.2.2 |No| - | - | - | OQS_OID_CROSSRSDP128FAST|
| crossrsdp128small | 1.3.6.1.4.1.62245.2.1.3.2.2 |No| - | - | - | OQS_OID_CROSSRSDP128SMALL|
| crossrsdp192balanced | 1.3.6.1.4.1.62245.2.1.4.2.2 |No| - | - | - | OQS_OID_CROSSRSDP192BALANCED|
| crossrsdp192fast | 1.3.6.1.4.1.62245.2.1.5.2.2 |No| - | - | - | OQS_OID_CROSSRSDP192FAST|
| crossrsdp192small | 1.3.6.1.4.1.62245.2.1.6.2.2 |No| - | - | - | OQS_OID_CROSSRSDP192SMALL|
| crossrsdp256small | 1.3.6.1.4.1.62245.2.1.9.2.2 |No| - | - | - | OQS_OID_CROSSRSDP256SMALL|
| crossrsdpg128balanced | 1.3.6.1.4.1.62245.2.1.10.2.2 |No| - | - | - | OQS_OID_CROSSRSDPG128BALANCED|
| crossrsdpg128fast | 1.3.6.1.4.1.62245.2.1.11.2.2 |No| - | - | - | OQS_OID_CROSSRSDPG128FAST|
| crossrsdpg128small | 1.3.6.1.4.1.62245.2.1.12.2.2 |No| - | - | - | OQS_OID_CROSSRSDPG128SMALL|
| crossrsdpg192balanced | 1.3.6.1.4.1.62245.2.1.13.2.2 |No| - | - | - | OQS_OID_CROSSRSDPG192BALANCED|
| crossrsdpg192fast | 1.3.6.1.4.1.62245.2.1.14.2.2 |No| - | - | - | OQS_OID_CROSSRSDPG192FAST|
| crossrsdpg192small | 1.3.6.1.4.1.62245.2.1.15.2.2 |No| - | - | - | OQS_OID_CROSSRSDPG192SMALL|
| crossrsdpg256balanced | 1.3.6.1.4.1.62245.2.1.16.2.2 |No| - | - | - | OQS_OID_CROSSRSDPG256BALANCED|
| crossrsdpg256fast | 1.3.6.1.4.1.62245.2.1.17.2.2 |No| - | - | - | OQS_OID_CROSSRSDPG256FAST|
| crossrsdpg256small | 1.3.6.1.4.1.62245.2.1.18.2.2 |No| - | - | - | OQS_OID_CROSSRSDPG256SMALL|
| ov_is | 1.3.6.1.4.1.22554.2.14.1.3 |No| - | - | - | OQS_OID_OV_IS|
| p256_ov_is | 1.3.9999.9.1.4 |No| - | - | - | OQS_OID_P256_OV_IS|
| ov_ip | 1.3.6.1.4.1.22554.2.14.4.3 |No| - | - | - | OQS_OID_OV_IP|
| p256_ov_ip | 1.3.9999.9.2.4 |No| - | - | - | OQS_OID_P256_OV_IP|
| ov_iii | 1.3.6.1.4.1.22554.2.14.7.3 |No| - | - | - | OQS_OID_OV_III|
| p384_ov_iii | 1.3.9999.9.3.4 |No| - | - | - | OQS_OID_P384_OV_III|
| ov_v | 1.3.6.1.4.1.22554.2.14.10.3 |No| - | - | - | OQS_OID_OV_V|
| p521_ov_v | 1.3.9999.9.4.4 |No| - | - | - | OQS_OID_P521_OV_V|
| ov_is_pkc | 1.3.6.1.4.1.22554.2.14.2.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_OV_IS_PKC|
| p256_ov_is_pkc | 1.3.9999.9.5.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_OV_IS_PKC|
| ov_ip_pkc | 1.3.6.1.4.1.22554.2.14.5.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_OV_IP_PKC|
| p256_ov_ip_pkc | 1.3.9999.9.6.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_OV_IP_PKC|
| ov_iii_pkc | 1.3.6.1.4.1.22554.2.14.8.3 |No| - | - | - | OQS_OID_OV_III_PKC|
| p384_ov_iii_pkc | 1.3.9999.9.7.4 |No| - | - | - | OQS_OID_P384_OV_III_PKC|
| ov_v_pkc | 1.3.6.1.4.1.22554.2.14.11.3 |No| - | - | - | OQS_OID_OV_V_PKC|
| p521_ov_v_pkc | 1.3.9999.9.8.4 |No| - | - | - | OQS_OID_P521_OV_V_PKC|
| ov_is_pkc_skc | 1.3.6.1.4.1.22554.2.14.3.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_OV_IS_PKC_SKC|
| p256_ov_is_pkc_skc | 1.3.9999.9.9.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_OV_IS_PKC_SKC|
| ov_ip_pkc_skc | 1.3.6.1.4.1.22554.2.14.6.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_OV_IP_PKC_SKC|
| p256_ov_ip_pkc_skc | 1.3.9999.9.10.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_OV_IP_PKC_SKC|
| ov_iii_pkc_skc | 1.3.6.1.4.1.22554.2.14.9.3 |No| - | - | - | OQS_OID_OV_III_PKC_SKC|
| p384_ov_iii_pkc_skc | 1.3.9999.9.11.4 |No| - | - | - | OQS_OID_P384_OV_III_PKC_SKC|
| ov_v_pkc_skc | 1.3.6.1.4.1.22554.2.14.12.3 |No| - | - | - | OQS_OID_OV_V_PKC_SKC|
| p521_ov_v_pkc_skc | 1.3.9999.9.12.4 |No| - | - | - | OQS_OID_P521_OV_V_PKC_SKC|
| snova1k | 1.3.9999.10.1.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SNOVA1K|
| p256_snova1k | 1.3.9999.10.1.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_SNOVA1K|
| snova1b | 1.3.9999.10.2.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SNOVA1B|
| p256_snova1b | 1.3.9999.10.2.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_SNOVA1B|
| snova1s | 1.3.9999.10.3.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SNOVA1S|
| p256_snova1s | 1.3.9999.10.3.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_SNOVA1S|
| snova3k | 1.3.9999.10.4.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SNOVA3K|
| p384_snova3k | 1.3.9999.10.4.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_SNOVA3K|
| snova3b | 1.3.9999.10.5.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SNOVA3B|
| p384_snova3b | 1.3.9999.10.5.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_SNOVA3B|
| snova3s | 1.3.9999.10.6.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SNOVA3S|
| p384_snova3s | 1.3.9999.10.6.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_SNOVA3S|
| snova5k | 1.3.9999.10.7.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SNOVA5K|
| p521_snova5k | 1.3.9999.10.7.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_SNOVA5K|
| snova5b | 1.3.9999.10.8.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SNOVA5B|
| p521_snova5b | 1.3.9999.10.8.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_SNOVA5B|
| snova5s | 1.3.9999.10.9.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SNOVA5S|
| p521_snova5s | 1.3.9999.10.9.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_SNOVA5S|
| snova1ka | 1.3.6.1.4.1.22554.2.11.45.3 |No| - | - | - | OQS_OID_SNOVA1KA|
| p256_snova1ka | 1.3.9999.10.10.4 |No| - | - | - | OQS_OID_P256_SNOVA1KA|
| snova1ba | 1.3.6.1.4.1.22554.2.11.46.3 |No| - | - | - | OQS_OID_SNOVA1BA|
| p256_snova1ba | 1.3.9999.10.11.4 |No| - | - | - | OQS_OID_P256_SNOVA1BA|
| snova1sa | 1.3.6.1.4.1.22554.2.11.47.3 |No| - | - | - | OQS_OID_SNOVA1SA|
| p256_snova1sa | 1.3.9999.10.12.4 |No| - | - | - | OQS_OID_P256_SNOVA1SA|
| snova3ka | 1.3.6.1.4.1.22554.2.11.48.3 |No| - | - | - | OQS_OID_SNOVA3KA|
| p384_snova3ka | 1.3.9999.10.13.4 |No| - | - | - | OQS_OID_P384_SNOVA3KA|
| snova3ba | 1.3.6.1.4.1.22554.2.11.49.3 |No| - | - | - | OQS_OID_SNOVA3BA|
| p384_snova3ba | 1.3.9999.10.14.4 |No| - | - | - | OQS_OID_P384_SNOVA3BA|
| snova3sa | 1.3.6.1.4.1.22554.2.11.50.3 |No| - | - | - | OQS_OID_SNOVA3SA|
| p384_snova3sa | 1.3.9999.10.15.4 |No| - | - | - | OQS_OID_P384_SNOVA3SA|
| snova5ka | 1.3.6.1.4.1.22554.2.11.51.3 |No| - | - | - | OQS_OID_SNOVA5KA|
| p521_snova5ka | 1.3.9999.10.16.4 |No| - | - | - | OQS_OID_P521_SNOVA5KA|
| snova5ba | 1.3.6.1.4.1.22554.2.11.52.3 |No| - | - | - | OQS_OID_SNOVA5BA|
| p521_snova5ba | 1.3.9999.10.17.4 |No| - | - | - | OQS_OID_P521_SNOVA5BA|
| snova5sa | 1.3.6.1.4.1.22554.2.11.53.3 |No| - | - | - | OQS_OID_SNOVA5SA|
| p521_snova5sa | 1.3.9999.10.18.4 |No| - | - | - | OQS_OID_P521_SNOVA5SA|
| slhdsasha2128s | 2.16.840.1.101.3.4.3.20 |Yes| default | default | default | OQS_OID_SLHDSASHA2128S|
| slhdsasha2128f | 2.16.840.1.101.3.4.3.21 |Yes| default | default | default | OQS_OID_SLHDSASHA2128F|
| slhdsasha2192s | 2.16.840.1.101.3.4.3.22 |Yes| default | default | default | OQS_OID_SLHDSASHA2192S|
| slhdsasha2192f | 2.16.840.1.101.3.4.3.23 |Yes| default | default | default | OQS_OID_SLHDSASHA2192F|
| slhdsasha2256s | 2.16.840.1.101.3.4.3.24 |Yes| default | default | default | OQS_OID_SLHDSASHA2256S|
| slhdsasha2256f | 2.16.840.1.101.3.4.3.25 |Yes| default | default | default | OQS_OID_SLHDSASHA2256F|
| slhdsashake128s | 2.16.840.1.101.3.4.3.26 |Yes| default | default | default | OQS_OID_SLHDSASHAKE128S|
| slhdsashake128f | 2.16.840.1.101.3.4.3.27 |Yes| default | default | default | OQS_OID_SLHDSASHAKE128F|
| slhdsashake192s | 2.16.840.1.101.3.4.3.28 |Yes| default | default | default | OQS_OID_SLHDSASHAKE192S|
| slhdsashake192f | 2.16.840.1.101.3.4.3.29 |Yes| default | default | default | OQS_OID_SLHDSASHAKE192F|
| slhdsashake256s | 2.16.840.1.101.3.4.3.30 |Yes| default | default | default | OQS_OID_SLHDSASHAKE256S|
| slhdsashake256f | 2.16.840.1.101.3.4.3.31 |Yes| default | default | default | OQS_OID_SLHDSASHAKE256F|
| mqom3cat1gf16fastct | 1.3.9999.11.1.9 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_MQOM3CAT1GF16FASTCT|
| p256_mqom3cat1gf16fastct | 1.3.9999.11.1.10 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_MQOM3CAT1GF16FASTCT|
| mqom3cat1gf16fastot | 1.3.9999.11.1.11 |No| - | - | - | OQS_OID_MQOM3CAT1GF16FASTOT|
| p256_mqom3cat1gf16fastot | 1.3.9999.11.1.12 |No| - | - | - | OQS_OID_P256_MQOM3CAT1GF16FASTOT|
| mqom3cat1gf16shortct | 1.3.9999.11.1.13 |No| - | - | - | OQS_OID_MQOM3CAT1GF16SHORTCT|
| p256_mqom3cat1gf16shortct | 1.3.9999.11.1.14 |No| - | - | - | OQS_OID_P256_MQOM3CAT1GF16SHORTCT|
| mqom3cat1gf16shortot | 1.3.9999.11.1.15 |No| - | - | - | OQS_OID_MQOM3CAT1GF16SHORTOT|
| p256_mqom3cat1gf16shortot | 1.3.9999.11.1.16 |No| - | - | - | OQS_OID_P256_MQOM3CAT1GF16SHORTOT|
| mqom3cat1gf2shorterct | 1.3.9999.11.1.17 |No| - | - | - | OQS_OID_MQOM3CAT1GF2SHORTERCT|
| p256_mqom3cat1gf2shorterct | 1.3.9999.11.1.18 |No| - | - | - | OQS_OID_P256_MQOM3CAT1GF2SHORTERCT|
| mqom3cat1gf2shorterot | 1.3.9999.11.1.19 |No| - | - | - | OQS_OID_MQOM3CAT1GF2SHORTEROT|
| p256_mqom3cat1gf2shorterot | 1.3.9999.11.1.20 |No| - | - | - | OQS_OID_P256_MQOM3CAT1GF2SHORTEROT|
| mqom3cat3gf16fastct | 1.3.9999.11.3.9 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_MQOM3CAT3GF16FASTCT|
| p384_mqom3cat3gf16fastct | 1.3.9999.11.3.10 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_MQOM3CAT3GF16FASTCT|
| mqom3cat3gf16fastot | 1.3.9999.11.3.11 |No| - | - | - | OQS_OID_MQOM3CAT3GF16FASTOT|
| p384_mqom3cat3gf16fastot | 1.3.9999.11.3.12 |No| - | - | - | OQS_OID_P384_MQOM3CAT3GF16FASTOT|
| mqom3cat3gf16shortct | 1.3.9999.11.3.13 |No| - | - | - | OQS_OID_MQOM3CAT3GF16SHORTCT|
| p384_mqom3cat3gf16shortct | 1.3.9999.11.3.14 |No| - | - | - | OQS_OID_P384_MQOM3CAT3GF16SHORTCT|
| mqom3cat3gf16shortot | 1.3.9999.11.3.15 |No| - | - | - | OQS_OID_MQOM3CAT3GF16SHORTOT|
| p384_mqom3cat3gf16shortot | 1.3.9999.11.3.16 |No| - | - | - | OQS_OID_P384_MQOM3CAT3GF16SHORTOT|
| mqom3cat3gf2shorterct | 1.3.9999.11.3.17 |No| - | - | - | OQS_OID_MQOM3CAT3GF2SHORTERCT|
| p384_mqom3cat3gf2shorterct | 1.3.9999.11.3.18 |No| - | - | - | OQS_OID_P384_MQOM3CAT3GF2SHORTERCT|
| mqom3cat3gf2shorterot | 1.3.9999.11.3.19 |No| - | - | - | OQS_OID_MQOM3CAT3GF2SHORTEROT|
| p384_mqom3cat3gf2shorterot | 1.3.9999.11.3.20 |No| - | - | - | OQS_OID_P384_MQOM3CAT3GF2SHORTEROT|
| mqom3cat5gf16fastct | 1.3.9999.11.5.9 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_MQOM3CAT5GF16FASTCT|
| p521_mqom3cat5gf16fastct | 1.3.9999.11.5.10 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_MQOM3CAT5GF16FASTCT|
| mqom3cat5gf16fastot | 1.3.9999.11.5.11 |No| - | - | - | OQS_OID_MQOM3CAT5GF16FASTOT|
| p521_mqom3cat5gf16fastot | 1.3.9999.11.5.12 |No| - | - | - | OQS_OID_P521_MQOM3CAT5GF16FASTOT|
| mqom3cat5gf16shortct | 1.3.9999.11.5.13 |No| - | - | - | OQS_OID_MQOM3CAT5GF16SHORTCT|
| p521_mqom3cat5gf16shortct | 1.3.9999.11.5.14 |No| - | - | - | OQS_OID_P521_MQOM3CAT5GF16SHORTCT|
| mqom3cat5gf16shortot | 1.3.9999.11.5.15 |No| - | - | - | OQS_OID_MQOM3CAT5GF16SHORTOT|
| p521_mqom3cat5gf16shortot | 1.3.9999.11.5.16 |No| - | - | - | OQS_OID_P521_MQOM3CAT5GF16SHORTOT|
| mqom3cat5gf2shorterct | 1.3.9999.11.5.17 |No| - | - | - | OQS_OID_MQOM3CAT5GF2SHORTERCT|
| p521_mqom3cat5gf2shorterct | 1.3.9999.11.5.18 |No| - | - | - | OQS_OID_P521_MQOM3CAT5GF2SHORTERCT|
| mqom3cat5gf2shorterot | 1.3.9999.11.5.19 |No| - | - | - | OQS_OID_MQOM3CAT5GF2SHORTEROT|
| p521_mqom3cat5gf2shorterot | 1.3.9999.11.5.20 |No| - | - | - | OQS_OID_P521_MQOM3CAT5GF2SHORTEROT|
| faest128s | 1.3.6.1.4.1.22554.2.12.1.3 |No| - | - | - | OQS_OID_FAEST128S|
| p256_faest128s | 1.3.9999.12.1.4 |No| - | - | - | OQS_OID_P256_FAEST128S|
| faest128f | 1.3.6.1.4.1.22554.2.12.2.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_FAEST128F|
| p256_faest128f | 1.3.9999.12.2.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_FAEST128F|
| faest192s | 1.3.6.1.4.1.22554.2.12.3.3 |No| - | - | - | OQS_OID_FAEST192S|
| p384_faest192s | 1.3.9999.12.3.4 |No| - | - | - | OQS_OID_P384_FAEST192S|
| faest192f | 1.3.6.1.4.1.22554.2.12.4.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_FAEST192F|
| p384_faest192f | 1.3.9999.12.4.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_FAEST192F|
| faest256s | 1.3.6.1.4.1.22554.2.12.5.3 |No| - | - | - | OQS_OID_FAEST256S|
| p521_faest256s | 1.3.9999.12.5.4 |No| - | - | - | OQS_OID_P521_FAEST256S|
| faest256f | 1.3.6.1.4.1.22554.2.12.6.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_FAEST256F|
| p521_faest256f | 1.3.9999.12.6.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_FAEST256F|
| faestem128s | 1.3.6.1.4.1.22554.2.12.7.3 |No| - | - | - | OQS_OID_FAESTEM128S|
| p256_faestem128s | 1.3.9999.12.7.4 |No| - | - | - | OQS_OID_P256_FAESTEM128S|
| faestem128f | 1.3.6.1.4.1.22554.2.12.8.3 |No| - | - | - | OQS_OID_FAESTEM128F|
| p256_faestem128f | 1.3.9999.12.8.4 |No| - | - | - | OQS_OID_P256_FAESTEM128F|
| faestem192s | 1.3.6.1.4.1.22554.2.12.9.3 |No| - | - | - | OQS_OID_FAESTEM192S|
| p384_faestem192s | 1.3.9999.12.9.4 |No| - | - | - | OQS_OID_P384_FAESTEM192S|
| faestem192f | 1.3.6.1.4.1.22554.2.12.10.3 |No| - | - | - | OQS_OID_FAESTEM192F|
| p384_faestem192f | 1.3.9999.12.10.4 |No| - | - | - | OQS_OID_P384_FAESTEM192F|
| faestem256s | 1.3.6.1.4.1.22554.2.12.11.3 |No| - | - | - | OQS_OID_FAESTEM256S|
| p521_faestem256s | 1.3.9999.12.11.4 |No| - | - | - | OQS_OID_P521_FAESTEM256S|
| faestem256f | 1.3.6.1.4.1.22554.2.12.12.3 |No| - | - | - | OQS_OID_FAESTEM256F|
| p521_faestem256f | 1.3.9999.12.12.4 |No| - | - | - | OQS_OID_P521_FAESTEM256F|
| sdith3l1gf2short | 1.3.6.1.4.1.22554.2.16.13.3 |No| - | - | - | OQS_OID_SDITH3L1GF2SHORT|
| p256_sdith3l1gf2short | 1.3.9999.13.13.4 |No| - | - | - | OQS_OID_P256_SDITH3L1GF2SHORT|
| sdith3l1gf2fast | 1.3.6.1.4.1.22554.2.16.14.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SDITH3L1GF2FAST|
| p256_sdith3l1gf2fast | 1.3.9999.13.14.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_SDITH3L1GF2FAST|
| sdith3l3gf2short | 1.3.6.1.4.1.22554.2.16.15.3 |No| - | - | - | OQS_OID_SDITH3L3GF2SHORT|
| p384_sdith3l3gf2short | 1.3.9999.13.15.4 |No| - | - | - | OQS_OID_P384_SDITH3L3GF2SHORT|
| sdith3l3gf2fast | 1.3.6.1.4.1.22554.2.16.16.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SDITH3L3GF2FAST|
| p384_sdith3l3gf2fast | 1.3.9999.13.16.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_SDITH3L3GF2FAST|
| sdith3l5gf2short | 1.3.6.1.4.1.22554.2.16.17.3 |No| - | - | - | OQS_OID_SDITH3L5GF2SHORT|
| p521_sdith3l5gf2short | 1.3.9999.13.17.4 |No| - | - | - | OQS_OID_P521_SDITH3L5GF2SHORT|
| sdith3l5gf2fast | 1.3.6.1.4.1.22554.2.16.18.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SDITH3L5GF2FAST|
| p521_sdith3l5gf2fast | 1.3.9999.13.18.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_SDITH3L5GF2FAST|
| sdith3l1gf2shortcipherpow | 1.3.6.1.4.1.22554.2.16.19.3 |No| - | - | - | OQS_OID_SDITH3L1GF2SHORTCIPHERPOW|
| p256_sdith3l1gf2shortcipherpow | 1.3.9999.13.19.4 |No| - | - | - | OQS_OID_P256_SDITH3L1GF2SHORTCIPHERPOW|
| sdith3l1gf2fastcipherpow | 1.3.6.1.4.1.22554.2.16.20.3 |No| - | - | - | OQS_OID_SDITH3L1GF2FASTCIPHERPOW|
| p256_sdith3l1gf2fastcipherpow | 1.3.9999.13.20.4 |No| - | - | - | OQS_OID_P256_SDITH3L1GF2FASTCIPHERPOW|
| sdith3l3gf2shortcipherpow | 1.3.6.1.4.1.22554.2.16.21.3 |No| - | - | - | OQS_OID_SDITH3L3GF2SHORTCIPHERPOW|
| p384_sdith3l3gf2shortcipherpow | 1.3.9999.13.21.4 |No| - | - | - | OQS_OID_P384_SDITH3L3GF2SHORTCIPHERPOW|
| sdith3l3gf2fastcipherpow | 1.3.6.1.4.1.22554.2.16.22.3 |No| - | - | - | OQS_OID_SDITH3L3GF2FASTCIPHERPOW|
| p384_sdith3l3gf2fastcipherpow | 1.3.9999.13.22.4 |No| - | - | - | OQS_OID_P384_SDITH3L3GF2FASTCIPHERPOW|
| sdith3l5gf2shortcipherpow | 1.3.6.1.4.1.22554.2.16.23.3 |No| - | - | - | OQS_OID_SDITH3L5GF2SHORTCIPHERPOW|
| p521_sdith3l5gf2shortcipherpow | 1.3.9999.13.23.4 |No| - | - | - | OQS_OID_P521_SDITH3L5GF2SHORTCIPHERPOW|
| sdith3l5gf2fastcipherpow | 1.3.6.1.4.1.22554.2.16.24.3 |No| - | - | - | OQS_OID_SDITH3L5GF2FASTCIPHERPOW|
| p521_sdith3l5gf2fastcipherpow | 1.3.9999.13.24.4 |No| - | - | - | OQS_OID_P521_SDITH3L5GF2FASTCIPHERPOW|
| sqisignp3243 | 1.3.6.1.4.1.22554.2.19.1.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SQISIGNP3243|
| p256_sqisignp3243 | 1.3.9999.14.1.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_SQISIGNP3243|
| sqisignp50027 | 1.3.6.1.4.1.22554.2.19.2.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SQISIGNP50027|
| p384_sqisignp50027 | 1.3.9999.14.2.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_SQISIGNP50027|
| sqisignp66417 | 1.3.6.1.4.1.22554.2.19.3.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_SQISIGNP66417|
| p521_sqisignp66417 | 1.3.9999.14.3.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_SQISIGNP66417|
| qruov1q127l3shake | 1.3.6.1.4.1.22554.2.17.1.3 |No| - | - | - | OQS_OID_QRUOV1Q127L3SHAKE|
| p256_qruov1q127l3shake | 1.3.9999.15.1.4 |No| - | - | - | OQS_OID_P256_QRUOV1Q127L3SHAKE|
| qruov1q127l3aes | 1.3.9999.15.16.3 |No| - | - | - | OQS_OID_QRUOV1Q127L3AES|
| p256_qruov1q127l3aes | 1.3.9999.15.16.4 |No| - | - | - | OQS_OID_P256_QRUOV1Q127L3AES|
| qruov1q31l3shake | 1.3.6.1.4.1.22554.2.17.2.3 |No| - | - | - | OQS_OID_QRUOV1Q31L3SHAKE|
| p256_qruov1q31l3shake | 1.3.9999.15.2.4 |No| - | - | - | OQS_OID_P256_QRUOV1Q31L3SHAKE|
| qruov1q31l3aes | 1.3.9999.15.17.3 |No| - | - | - | OQS_OID_QRUOV1Q31L3AES|
| p256_qruov1q31l3aes | 1.3.9999.15.17.4 |No| - | - | - | OQS_OID_P256_QRUOV1Q31L3AES|
| qruov1q31l10shake | 1.3.6.1.4.1.22554.2.17.3.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_QRUOV1Q31L10SHAKE|
| p256_qruov1q31l10shake | 1.3.9999.15.3.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P256_QRUOV1Q31L10SHAKE|
| qruov1q31l10aes | 1.3.9999.15.18.3 |No| - | - | - | OQS_OID_QRUOV1Q31L10AES|
| p256_qruov1q31l10aes | 1.3.9999.15.18.4 |No| - | - | - | OQS_OID_P256_QRUOV1Q31L10AES|
| qruov1q7l10shake | 1.3.6.1.4.1.22554.2.17.4.3 |No| - | - | - | OQS_OID_QRUOV1Q7L10SHAKE|
| p256_qruov1q7l10shake | 1.3.9999.15.4.4 |No| - | - | - | OQS_OID_P256_QRUOV1Q7L10SHAKE|
| qruov1q7l10aes | 1.3.9999.15.19.3 |No| - | - | - | OQS_OID_QRUOV1Q7L10AES|
| p256_qruov1q7l10aes | 1.3.9999.15.19.4 |No| - | - | - | OQS_OID_P256_QRUOV1Q7L10AES|
| qruov3q127l3shake | 1.3.6.1.4.1.22554.2.17.5.3 |No| - | - | - | OQS_OID_QRUOV3Q127L3SHAKE|
| p384_qruov3q127l3shake | 1.3.9999.15.5.4 |No| - | - | - | OQS_OID_P384_QRUOV3Q127L3SHAKE|
| qruov3q127l3aes | 1.3.9999.15.20.3 |No| - | - | - | OQS_OID_QRUOV3Q127L3AES|
| p384_qruov3q127l3aes | 1.3.9999.15.20.4 |No| - | - | - | OQS_OID_P384_QRUOV3Q127L3AES|
| qruov3q31l3shake | 1.3.6.1.4.1.22554.2.17.6.3 |No| - | - | - | OQS_OID_QRUOV3Q31L3SHAKE|
| p384_qruov3q31l3shake | 1.3.9999.15.6.4 |No| - | - | - | OQS_OID_P384_QRUOV3Q31L3SHAKE|
| qruov3q31l3aes | 1.3.9999.15.21.3 |No| - | - | - | OQS_OID_QRUOV3Q31L3AES|
| p384_qruov3q31l3aes | 1.3.9999.15.21.4 |No| - | - | - | OQS_OID_P384_QRUOV3Q31L3AES|
| qruov3q31l10shake | 1.3.6.1.4.1.22554.2.17.7.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_QRUOV3Q31L10SHAKE|
| p384_qruov3q31l10shake | 1.3.9999.15.7.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P384_QRUOV3Q31L10SHAKE|
| qruov3q31l10aes | 1.3.9999.15.22.3 |No| - | - | - | OQS_OID_QRUOV3Q31L10AES|
| p384_qruov3q31l10aes | 1.3.9999.15.22.4 |No| - | - | - | OQS_OID_P384_QRUOV3Q31L10AES|
| qruov3q7l10shake | 1.3.6.1.4.1.22554.2.17.8.3 |No| - | - | - | OQS_OID_QRUOV3Q7L10SHAKE|
| p384_qruov3q7l10shake | 1.3.9999.15.8.4 |No| - | - | - | OQS_OID_P384_QRUOV3Q7L10SHAKE|
| qruov3q7l10aes | 1.3.9999.15.23.3 |No| - | - | - | OQS_OID_QRUOV3Q7L10AES|
| p384_qruov3q7l10aes | 1.3.9999.15.23.4 |No| - | - | - | OQS_OID_P384_QRUOV3Q7L10AES|
| qruov5q127l3shake | 1.3.6.1.4.1.22554.2.17.9.3 |No| - | - | - | OQS_OID_QRUOV5Q127L3SHAKE|
| p521_qruov5q127l3shake | 1.3.9999.15.9.4 |No| - | - | - | OQS_OID_P521_QRUOV5Q127L3SHAKE|
| qruov5q127l3aes | 1.3.9999.15.24.3 |No| - | - | - | OQS_OID_QRUOV5Q127L3AES|
| p521_qruov5q127l3aes | 1.3.9999.15.24.4 |No| - | - | - | OQS_OID_P521_QRUOV5Q127L3AES|
| qruov5q31l3shake | 1.3.6.1.4.1.22554.2.17.10.3 |No| - | - | - | OQS_OID_QRUOV5Q31L3SHAKE|
| p521_qruov5q31l3shake | 1.3.9999.15.10.4 |No| - | - | - | OQS_OID_P521_QRUOV5Q31L3SHAKE|
| qruov5q31l3aes | 1.3.9999.15.25.3 |No| - | - | - | OQS_OID_QRUOV5Q31L3AES|
| p521_qruov5q31l3aes | 1.3.9999.15.25.4 |No| - | - | - | OQS_OID_P521_QRUOV5Q31L3AES|
| qruov5q31l10shake | 1.3.6.1.4.1.22554.2.17.11.3 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_QRUOV5Q31L10SHAKE|
| p521_qruov5q31l10shake | 1.3.9999.15.11.4 |Yes| oqsprovider | oqsprovider | oqsprovider | OQS_OID_P521_QRUOV5Q31L10SHAKE|
| qruov5q31l10aes | 1.3.9999.15.26.3 |No| - | - | - | OQS_OID_QRUOV5Q31L10AES|
| p521_qruov5q31l10aes | 1.3.9999.15.26.4 |No| - | - | - | OQS_OID_P521_QRUOV5Q31L10AES|
| qruov5q7l10shake | 1.3.6.1.4.1.22554.2.17.12.3 |No| - | - | - | OQS_OID_QRUOV5Q7L10SHAKE|
| p521_qruov5q7l10shake | 1.3.9999.15.12.4 |No| - | - | - | OQS_OID_P521_QRUOV5Q7L10SHAKE|
| qruov5q7l10aes | 1.3.9999.15.27.3 |No| - | - | - | OQS_OID_QRUOV5Q7L10AES|
| p521_qruov5q7l10aes | 1.3.9999.15.27.4 |No| - | - | - | OQS_OID_P521_QRUOV5Q7L10AES|
| qruov1q127l10shake | 1.3.6.1.4.1.22554.2.17.13.3 |No| - | - | - | OQS_OID_QRUOV1Q127L10SHAKE|
| p256_qruov1q127l10shake | 1.3.9999.15.13.4 |No| - | - | - | OQS_OID_P256_QRUOV1Q127L10SHAKE|
| qruov1q127l10aes | 1.3.9999.15.28.3 |No| - | - | - | OQS_OID_QRUOV1Q127L10AES|
| p256_qruov1q127l10aes | 1.3.9999.15.28.4 |No| - | - | - | OQS_OID_P256_QRUOV1Q127L10AES|
| qruov3q127l10shake | 1.3.6.1.4.1.22554.2.17.14.3 |No| - | - | - | OQS_OID_QRUOV3Q127L10SHAKE|
| p384_qruov3q127l10shake | 1.3.9999.15.14.4 |No| - | - | - | OQS_OID_P384_QRUOV3Q127L10SHAKE|
| qruov3q127l10aes | 1.3.9999.15.29.3 |No| - | - | - | OQS_OID_QRUOV3Q127L10AES|
| p384_qruov3q127l10aes | 1.3.9999.15.29.4 |No| - | - | - | OQS_OID_P384_QRUOV3Q127L10AES|
| qruov5q127l10shake | 1.3.6.1.4.1.22554.2.17.15.3 |No| - | - | - | OQS_OID_QRUOV5Q127L10SHAKE|
| p521_qruov5q127l10shake | 1.3.9999.15.15.4 |No| - | - | - | OQS_OID_P521_QRUOV5Q127L10SHAKE|
| qruov5q127l10aes | 1.3.9999.15.30.3 |No| - | - | - | OQS_OID_QRUOV5Q127L10AES|
| p521_qruov5q127l10aes | 1.3.9999.15.30.4 |No| - | - | - | OQS_OID_P521_QRUOV5Q127L10AES|

If [OQS_KEM_ENCODERS](CONFIGURE.md#OQS_KEM_ENCODERS) is enabled the following list is also available:

|Algorithm name |    default OID    | environment variable |
|---------------|:-----------------:|----------------------|
| efrodo640aes | NULL | OQS_OID_EFRODO640AES
| p256_efrodo640aes | NULL | OQS_OID_P256_EFRODO640AES
| x25519_efrodo640aes | NULL | OQS_OID_X25519_EFRODO640AES
| efrodo640shake | NULL | OQS_OID_EFRODO640SHAKE
| p256_efrodo640shake | NULL | OQS_OID_P256_EFRODO640SHAKE
| x25519_efrodo640shake | NULL | OQS_OID_X25519_EFRODO640SHAKE
| efrodo976aes | NULL | OQS_OID_EFRODO976AES
| p384_efrodo976aes | NULL | OQS_OID_P384_EFRODO976AES
| x448_efrodo976aes | NULL | OQS_OID_X448_EFRODO976AES
| efrodo976shake | NULL | OQS_OID_EFRODO976SHAKE
| p384_efrodo976shake | NULL | OQS_OID_P384_EFRODO976SHAKE
| x448_efrodo976shake | NULL | OQS_OID_X448_EFRODO976SHAKE
| efrodo1344aes | NULL | OQS_OID_EFRODO1344AES
| p521_efrodo1344aes | NULL | OQS_OID_P521_EFRODO1344AES
| efrodo1344shake | NULL | OQS_OID_EFRODO1344SHAKE
| p521_efrodo1344shake | NULL | OQS_OID_P521_EFRODO1344SHAKE
| frodo640aes | NULL | OQS_OID_FRODO640AES
| p256_frodo640aes | NULL | OQS_OID_P256_FRODO640AES
| x25519_frodo640aes | NULL | OQS_OID_X25519_FRODO640AES
| frodo640shake | NULL | OQS_OID_FRODO640SHAKE
| p256_frodo640shake | NULL | OQS_OID_P256_FRODO640SHAKE
| x25519_frodo640shake | NULL | OQS_OID_X25519_FRODO640SHAKE
| frodo976aes | NULL | OQS_OID_FRODO976AES
| p384_frodo976aes | NULL | OQS_OID_P384_FRODO976AES
| x448_frodo976aes | NULL | OQS_OID_X448_FRODO976AES
| frodo976shake | NULL | OQS_OID_FRODO976SHAKE
| p384_frodo976shake | NULL | OQS_OID_P384_FRODO976SHAKE
| x448_frodo976shake | NULL | OQS_OID_X448_FRODO976SHAKE
| frodo1344aes | NULL | OQS_OID_FRODO1344AES
| p521_frodo1344aes | NULL | OQS_OID_P521_FRODO1344AES
| frodo1344shake | NULL | OQS_OID_FRODO1344SHAKE
| p521_frodo1344shake | NULL | OQS_OID_P521_FRODO1344SHAKE
| mlkem512 | 2.16.840.1.101.3.4.4.1 | OQS_OID_MLKEM512
| SecP256r1MLKEM512 | NULL | OQS_OID_SECP256R1MLKEM512
| x25519_mlkem512 | NULL | OQS_OID_X25519_MLKEM512
| bp256_mlkem512 | NULL | OQS_OID_BP256_MLKEM512
| mlkem768 | 2.16.840.1.101.3.4.4.2 | OQS_OID_MLKEM768
| p384_mlkem768 | NULL | OQS_OID_P384_MLKEM768
| x448_mlkem768 | NULL | OQS_OID_X448_MLKEM768
| bp384_mlkem768 | NULL | OQS_OID_BP384_MLKEM768
| X25519MLKEM768 | NULL | OQS_OID_X25519MLKEM768
| SecP256r1MLKEM768 | NULL | OQS_OID_SECP256R1MLKEM768
| mlkem1024 | 2.16.840.1.101.3.4.4.3 | OQS_OID_MLKEM1024
| p521_mlkem1024 | NULL | OQS_OID_P521_MLKEM1024
| SecP384r1MLKEM1024 | 1.3.6.1.4.1.42235.6 | OQS_OID_SECP384R1MLKEM1024
| bp512_mlkem1024 | NULL | OQS_OID_BP512_MLKEM1024
| bikel1 | NULL | OQS_OID_BIKEL1
| p256_bikel1 | NULL | OQS_OID_P256_BIKEL1
| x25519_bikel1 | NULL | OQS_OID_X25519_BIKEL1
| bikel3 | NULL | OQS_OID_BIKEL3
| p384_bikel3 | NULL | OQS_OID_P384_BIKEL3
| x448_bikel3 | NULL | OQS_OID_X448_BIKEL3
| bikel5 | NULL | OQS_OID_BIKEL5
| p521_bikel5 | NULL | OQS_OID_P521_BIKEL5
| hqc1 | NULL | OQS_OID_HQC1
| p256_hqc1 | NULL | OQS_OID_P256_HQC1
| x25519_hqc1 | NULL | OQS_OID_X25519_HQC1
| hqc3 | NULL | OQS_OID_HQC3
| p384_hqc3 | NULL | OQS_OID_P384_HQC3
| x448_hqc3 | NULL | OQS_OID_X448_HQC3
| hqc5 | NULL | OQS_OID_HQC5
| p521_hqc5 | NULL | OQS_OID_P521_HQC5
<!--- OQS_TEMPLATE_FRAGMENT_OIDS_END -->

