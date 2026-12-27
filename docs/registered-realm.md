# Registered device login transfer

A service link can change a reviewed identity provider only on an empty phone.
The managed debug pilot has a separate operator flow for an existing registration.
It requires an explicit installation, a stopped VPN, a retained encrypted policy
and a fresh browser sign-in. On a stopped pilot, a valid transfer file can
request this sign-in at startup before session expiry. The browser only opens
when the user chooses to sign in again. There is no exported activity for the transfer.

The operator first reserves the exact new subject and existing proof key on the server.
The app-private, no-backup file `registered-realm.jws` carries a canonical ES256
document of type `syn443-registered-realm+jws` signed by the current installation
authority. Its fields are `sourceAuthority`, `sourceOwner`, `generation`,
`deviceId`, `thumbprint`, `targetIssuer`, `targetOwner`, `issuedAt` and `expires`.
Times are Unix seconds. The maximum authorization window is fifteen minutes.
Owner tags bind the service, issuer and subject. Never use an email as a binding.
Keep these files private and exclude them from diagnostics, logs and support tickets.

Reauthentication checks both logins, proof of possession and the exact device on the
server. A fresh signed policy must respect the prior epoch and revision floors.
The login receipt selects the encrypted assignment slot. Interruption before this
commit retains the old registration. Reissue an expired authorization, or restore
the previous server mapping and remove the unconsumed file before retrying.
After commit, use a fresh signed transfer for any reverse change. Check the ID,
key, policy revision, route and user privileges on both sides.
