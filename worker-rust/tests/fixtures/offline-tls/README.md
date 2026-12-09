# Offline certificate fixture

Public DER certificates only: a disposable P-256 CA, one server-auth leaf
for fixture.invalid signed by that CA, and an unrelated disposable CA.
Generated with installed OpenSSL 4.1.1 in a fresh ignored target directory.
The ephemeral synthetic private keys and CSRs were removed immediately;
no production state, credentials, CA store or network was used.
not-before.txt records the leaf validity start in Unix seconds. Tests verify
inside the fixture validity interval and outside it, independent of wall clock.
These certificates are not trust anchors for any live connection.
