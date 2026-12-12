# INSECURE development keys

`INSECURE-ec-p256-private.pem` and `INSECURE-ec-p256-public.pem` are an ECDSA P-256 keypair
(`key_id` = `dev-ec-p256-01`) that is committed to this repository on purpose.

**The private key is public. Anyone who can read this repository can forge a valid signature.**

Why it exists: the committed checkpoints and the web demo must rebuild byte for byte, and ECDSA
signing needs a stable key to do that. These keys let the lab demonstrate the signing and
verification code. They prove nothing about who wrote a record, and they provide no
non-repudiation (see T11 in `docs/THREAT_MODEL.md`).

What the signatures do show: a party who edits or recomputes a log and does NOT hold the private
key cannot produce signatures that verify.

Production custody is outside this repository and is simulated here. The `Signer` interface in
`src/signing.py` is the seam a TPM, HSM or cloud KMS would implement. This lab makes no claim of
HIPAA compliance and no claim of production key management.

Never reuse these keys for anything else.
