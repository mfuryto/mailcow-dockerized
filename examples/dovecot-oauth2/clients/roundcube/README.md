# Roundcube with mailcow OAuth2

This example redirects users to mailcow for sign-in and uses XOAUTH2 over
STARTTLS for IMAP and SMTP submission. Roundcube must be able to resolve
and reach `dovecot-mailcow` and `postfix-mailcow` on the mailcow Docker network.

## Register Roundcube

1. Register a dedicated OAuth2 client in mailcow. For Roundcube at
   `https://webmail.example.org/`, register the exact redirect URI
   `https://webmail.example.org/index.php/login/oauth`. Include any installation
   subdirectory before `index.php`. Roundcube generates this URL automatically.
2. Follow the [Dovecot setup](../../README.md) and include Roundcube's public
   client ID in `OAUTH_CLIENT_IDS`. Keep the secret on the Roundcube server.

**Inform users before enabling access.** The consent screen describes profile
access only. Valid `profile` tokens for this client also grant mail access,
including tokens issued before the client was added to the list.

## Configure Roundcube

Back up `config/config.inc.php`. Merge the settings from
[config.inc.php.example](config.inc.php.example) into the existing PHP file.
Keep a single opening `<?php` tag and preserve your database and encryption settings.

- Replace every occurrence of `mail.example.org` with your mailcow hostname.
  Roundcube must trust the certificates for HTTPS, IMAP and SMTP. The
  `peer_name` setting lets PHP verify the public certificate name while
  connecting to the internal Docker hosts.
- Replace both credential placeholders locally. Keep the populated file
  out of version control and restrict read access to the service and administrators.
- The example forces XOAUTH2 for both protocols. Setting `oauth_login_redirect`
  to `false` displays the login page but does not enable password authentication
  with these forced mechanisms.

## Verify

Open Roundcube in a private browser window. Confirm that mailcow redirects
you back to the expected mailbox, open a message and send a test message.
If TLS verification fails, check the certificate name and CA trust chain.
To roll back the client changes, restore the previous Roundcube configuration.

See [Roundcube's OAuth2 documentation](https://github.com/roundcube/roundcubemail/wiki/Configuration:-OAuth2).
