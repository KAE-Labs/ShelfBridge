# Security

## What ShelfBridge accesses

ShelfBridge is a Calibre plugin that **reads** your library and exports it to:

- **Goodreads / StoryGraph** — a local CSV file (no account or credentials).
- **Google Sheets** — via the Sheets API, using an OAuth client you register.
- **OneDrive** — via Microsoft Graph, using an app registration you create.

The plugin never modifies your Calibre library, and it only talks to the
service endpoints listed above.

## Credential storage

The only sensitive values ShelfBridge holds are your Google OAuth **client
secret** and the OAuth **token blobs** for Google Sheets and OneDrive. These are
stored in your operating system's secure credential store via the `keyring`
library:

- **Windows** — Credential Manager
- **macOS** — Keychain
- **Linux** — Secret Service (libsecret / GNOME Keyring / KWallet)

Non-secret settings (client IDs, spreadsheet ID, file paths) live in the plugin's
preferences file. Secrets are **never** written to that plain-text file when a
functional keyring backend is present.

### Plain-text fallback

If no functional keyring backend is available, ShelfBridge falls back to storing
tokens in the preferences file and logs a clearly-visible warning. In that mode
the tokens are **not** encrypted.

> **Linux note:** the Secret Service backend requires the `SecretStorage` and
> `jeepney` packages (and a running secret service such as GNOME Keyring). If
> they are absent, keyring has no working backend and ShelfBridge uses the
> plain-text fallback. Install/ensure a keyring backend before authorizing if
> you want tokens encrypted at rest.

## CSV output safety

Exported CSV files neutralize spreadsheet formula/DDE injection: any cell whose
value would otherwise be interpreted as a formula (starting with `=`, `+`, `-`,
`@`, a tab or a line break, including after a semicolon) is prefixed so spreadsheet apps treat it as literal
text. This protects you when book metadata originates from an untrusted source.

## Transport security

All outbound requests use HTTPS with certificate validation. When the vendored
`certifi` bundle is present it is used explicitly as the trust store. OneDrive
resumable-upload session URLs are verified to be HTTPS before any data is sent.

## Reporting

Please report security issues privately to the maintainer rather than opening a
public issue.
