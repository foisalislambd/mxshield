# mxshield integration with mailox

In the full [mailox](https://github.com/foisalislambd/mailox) stack, mailox generates mxshield's config and wires it to mxwire — you do not edit it by hand.

- **Scanning:** mxwire's `[mxshield] base_url` points at mxshield; every inbound/submitted message is POSTed to `/v1/scan` and the verdict is applied at SMTP time.
- **Admin:** the mailox panel lists/releases quarantined mail and trains Bayes from user actions through the token-guarded API (`MXSHIELD_API_TOKEN`).
- **Persistence:** Bayes + quarantine live on the `/var/lib/mxshield` volume (or Valkey/Redis), so learning survives restarts and updates.
- **Health:** the mailox watchdog polls `GET /v1/health`.

Standalone: point any MTA at the HTTP scan endpoint or the Milter listener, and manage quarantine/Bayes through the API or CLI.

## The mailox suite

| Engine | Role |
| :--- | :--- |
| [mailox](https://github.com/foisalislambd/mailox) | Control plane: admin panel, webmail, provisioning, ACME TLS, watchdog, backup |
| [mxwire](https://github.com/foisalislambd/mxwire) | SMTP MTA: reception, submission, queue, DKIM signing, MTA-STS/DANE |
| [mxshield](https://github.com/foisalislambd/mxshield) | Anti-spam, SPF/DKIM/DMARC/ARC, Bayes, MIME/macro inspection |
| [dovecrate](https://github.com/foisalislambd/dovecrate) | Mail store: IMAP, POP3, LMTP, ManageSieve, JMAP, full-text search |
| [davbay](https://github.com/foisalislambd/davbay) | CalDAV, CardDAV, WebDAV: calendars, contacts, tasks |

See also: [protocols & API reference](protocols-or-api-reference.md) · [operations](operations.md)
