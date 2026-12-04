# Upgrade from v2.0.0

v3 is a new protocol, not an in-place reader for v2. Do not delete the old
environment, old keys, or backups during migration. The old source is at the
[v2.0.0 tag](https://github.com/mcodersir/Q-HybridCrypt/tree/v2.0.0).

1. Build v3 and generate a new recipient keypair. Securely back up its private key.
2. In your existing v2 environment, decrypt a known test record with the v2
   API and its original key and AAD. Use the corresponding v2 stream API for
   v2 stream-format records.
3. On a trusted machine, pass verified plaintext to v3 and encrypt to the new
   public key. Prefer an in-memory integration or restricted temporary storage
   on an encrypted volume. Do not pass keys or plaintext through shell
   arguments, logs, or untrusted cloud services.
4. Decrypt the new record with v3 and compare it to the original plaintext.
   Only then repeat for real records. Keep backups until the complete migration
   is verified.

Do not reuse v2 password records as v3 records. Verify with the original
system during password entry, then rehash the entered password with v3, or
require a password reset if legacy verification cannot be safely supported.
There is no v3 wrapper for the old Python Migration SDK.
