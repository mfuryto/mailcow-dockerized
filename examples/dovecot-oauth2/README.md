# Dovecot OAuth2 for mailcow

This example adds XOAUTH2 and OAUTHBEARER for IMAP and SMTP using
mailcow's OAuth2 provider. A separate Lua `passdb` checks the token,
client ID, mailbox and protocol permissions before calling `/oauth/profile`.
PLAIN and LOGIN continue to use mailcow's default authentication.

**Use dedicated OAuth2 clients.** Allowing a client gives its valid
`profile` tokens access to mail, including tokens issued earlier.
The standard consent screen only describes profile access. Inform users
before enabling a client and use TLS for all connections.

## Setup

1. In `data/conf/dovecot/dovecot.conf`, check for the following line
   before the first active `passdb` block. Add it once if missing.
   This example branch does not include the proposed mailcow change.

   ```conf
   !include_try /etc/dovecot/auth-extra.conf
   ```

2. Copy [oauth-verify.lua](oauth-verify.lua) to `data/conf/dovecot/auth/oauth-verify.lua`
   and [auth-extra.conf.example](auth-extra.conf.example) to
   `data/conf/dovecot/auth-extra.conf`. Back up any existing files first.
3. Replace `REPLACE_WITH_CLIENT_IDS` with public client IDs separated by
   commas without spaces. Keep client secrets out of Dovecot.
4. Configure the mail client to request the `profile` scope and use
   `email` as the username. Dovecot must be able to reach
   `https://<MAILCOW_HOSTNAME>/oauth/profile` with a trusted certificate.

## Verify and enable

Run these commands from the mailcow directory. Check that the OAuth2
`passdb` comes first and that all four mechanisms appear.

```sh
docker compose exec -T dovecot-mailcow doveconf -n
docker compose exec -T dovecot-mailcow doveconf -h auth_mechanisms
```

If both checks pass, run `docker compose restart dovecot-mailcow`.
This disconnects active sessions. Test IMAP and SMTP with a dedicated
account and confirm that an unlisted client is rejected.

To disable the example, rename `auth-extra.conf` to `auth-extra.conf.disabled`
and restart Dovecot. The optional include can stay in place.

## Mail client examples

- [Roundcube with XOAUTH2 for IMAP and SMTP](clients/roundcube/)
