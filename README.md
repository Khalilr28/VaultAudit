## Current features

- Checks whether passwords appear in the Have I Been Pwned (HIBP) Pwned Passwords dataset.
- Detects exact password reuse among vault entries.
- Shows findings by service and vault item.
- Processes the vault in the browser; no project backend is used.
- Sends only five-character hash prefixes to the HIBP range API for breach checks.

## Planned reports

These reports are planned but are **not implemented yet**:

- Weak passwords
- Unsecured websites
- Inactive two-factor authentication (2FA)

## Run locally

JavaScript modules may not work if you open the HTML file directly. Start a local web server from the project folder instead:

```text
python -m http.server 8000
```

Then open `http://localhost:8000`.

## Project structure

```text
vault-audit/
├── index.html
├── audit.html
└── assets/
    ├── css/
    │   └── styles.css
    └── js/
        ├── app.js
        ├── vault.js
        ├── pwned.js
        └── reuse.js
```

## Privacy and safety

- A Bitwarden JSON export is unencrypted. Keep it private and delete it when you finish.
- The vault is processed in the browser; this project has no backend.
- For breach checks, the browser sends five-character hash prefixes to HIBP and compares the returned suffixes locally. Passwords and full hashes should not be sent by the app.
- The project does not create `hashes.txt` or `hash-map.csv`.
- Clearing results removes them from the page, but browsers cannot guarantee secure erasure from memory.
- Use only a copy of the code you trust. Review the source before selecting a real vault export.

## Understanding results

- **Found:** the password hash appears in the HIBP dataset. This does not prove that the particular account was accessed.
- **Not found:** no match was found in that dataset. This does not prove that a password has never been exposed.
- **Reused:** the same password appears in more than one vault entry.
- **Could not check:** the breach lookup failed, so the result is unknown—not safe.

## Limitations

This prototype is not a complete security audit and cannot guarantee that accounts or passwords are safe. Change exposed or reused passwords on the affected services, and use a different unique password for each account.