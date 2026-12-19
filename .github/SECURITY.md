# Security policy

## Supported versions

The `main` branch and the current vault format are supported. Archived formats under `archive/` are kept for reference and are not supported.

## Reporting a vulnerability

Please report security issues privately. Do not open a public issue or disclose the details before they have been addressed.

- **Preferred:** use GitHub's private vulnerability reporting on the repository's **Security** tab, if it is available.
- **Otherwise:** email **marc@twosecondsites.com** with a description, affected files or commit, reproduction steps, and the impact.

I aim to acknowledge reports within 5 business days and will coordinate a disclosure timeline with you. Please allow up to 90 days for a fix before public disclosure. There is no monetary bug bounty, but I am happy to credit you in the README hall of fame if you would like.

## Scope

Good-faith research against local copies of this repository is welcome. The following are out of scope:

- Attacks on GitHub accounts, email accounts, computers, or infrastructure.
- Social engineering, spam, or attempts to access someone else's data.
- Denial-of-service or resource-exhaustion testing.
- Brute-forcing the generated 80-bit passwords or 128-bit flags.
- The limitations already documented in the README, including fresh-state rollback, decoy-password write access, recovery-share power, and visible file metadata.

If you are unsure whether something is in scope, ask before testing.
