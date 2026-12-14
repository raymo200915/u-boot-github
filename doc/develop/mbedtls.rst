.. SPDX-License-Identifier: GPL-2.0+

Mbed TLS
========

U-Boot uses Mbed TLS for X.509, PKCS#7 and TLS, and TF-PSA-Crypto for
cryptographic operations. The host signing tools retain their own providers.
Each boot phase selects its own backend. With MBEDTLS_LIB_HASHING_ALT the
built-in hash primitives use the U-Boot contexts in lib/mbedtls/port/alt.
Keep these definitions consistent for all translation units that use PSA.

Call psa_crypto_init() before using the library, including when parsing a
certificate. The call is idempotent. Each image has its own state, and a
caller after relocation can initialize a fresh BSS. No persistent key store
is configured. Hashing and public-key verification do not require entropy.
For operations that need randomness the external RNG uses the DM RNG device
and reports insufficient entropy on failure. The void hash API cannot signal
a failure to its caller, so an unexpected PSA failure stops boot instead of
returning an invalid digest.

TF-PSA-Crypto 1.x removed support for curves of 224 bits and below. The
existing FIT ECDSA decoder uses P-256, P-384 and P-521. The TLS client uses
TLS 1.2 with ephemeral ECDH for certificate-based connections. Legacy static
RSA and static ECDH key exchange are unavailable.

Updating the subtree
--------------------

Use a clean checkout. The Mbed TLS tag identifies the exact TF-PSA-Crypto
commit. For 4.1.2 the source revisions are:

* Mbed TLS 4.1.2, 8808d31cdffb1a2c82645a531a96a0f26dd3e8c3
* TF-PSA-Crypto 1.1.2, 6315e1554bc28fddeb1d8ef7646fc06a5da6aa8e

Download the full release archive from
https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-4.1.2.
The automatically generated source snapshots omit the generated files.
Verify the archive and run the existing subtree script from the U-Boot
root. The example uses Bash and an absolute archive path::

    tag=mbedtls-4.1.2
    archive=/path/to/mbedtls-4.1.2.tar.bz2
    sha=392215e5e4846df04e2f4c4516079303bd73edde837d8f3e68fb4d4d7ddf0126
    echo "$sha  $archive" | sha256sum -c -
    tools/update-subtree.sh pull mbedtls "$tag"

During conflict resolution, keep the upstream deletions of obsolete
projects, data files and crypto sources. Drop the framework gitlink as
in f9edd081b11. Replace the tf-psa-crypto gitlink with the contents of
the pinned commit, excluding its test framework. For an existing vendored
copy, first save any local changes and remove the old tracked copy from
the merge result so that deleted files do not survive the update::

    m=lib/mbedtls/external/mbedtls
    p=$m/tf-psa-crypto
    rev=$(git rev-parse 'FETCH_HEAD^{commit}')
    crypto=$(git rev-parse "$rev:tf-psa-crypto")
    git fetch --no-tags https://github.com/Mbed-TLS/TF-PSA-Crypto.git "$crypto"
    git rm -f --ignore-unmatch "$m/framework"
    git rm -rf --ignore-unmatch "$p"
    mkdir -p "$p"
    git archive "$crypto" | tar -x -C "$p"
    tar -xjf "$archive" -C "$m" --strip-components=1 \
        "$tag"/library/{mbedtls_config_check_{before,user,final}.h,ssl_debug_helpers_generated.c} \
        "$tag"/tf-psa-crypto/core/{psa_crypto_driver_wrappers.h,psa_crypto_driver_wrappers_no_static.c,tf_psa_crypto_config_check_{before,user,final}.h}
    git add -f "$p" "$m"/library/mbedtls_config_check_*.h \
        "$m"/library/ssl_debug_helpers_generated.c

Review the local changes before completing the merge. Keep both LICENSE
files. The framework and its test data are unnecessary for Kbuild.

* 9acdd5339a0 and 540bd26b828 retain Authenticode content and authenticated
  attributes for EFI verification.
* 6e7acd36de4 and 6b0d26caf11 support multiple certificates and update the
  corresponding PKCS#7 test expectation.
* U-Boot consumes signer fields, the X.509 signature and signing time.
  Review the local public declarations when these types change upstream.
* The RISC-V port uses portable byte swaps without Zbb to avoid a libgcc
  dependency. The old hex-case edit in ecp_curves_new.c was cosmetic.

Run the sandbox library tests and the verified boot, EFI secure boot and
capsule suites. Also build sandbox64_lwip with WGET_HTTPS, and sandbox_vpl
with the desired phase-specific MBEDTLS_LIB options.
