# Security policy

## What counts as a security problem here

- `verify-site` or `verify-headers` answers YES for a policy that lets a page send data to another site.
- `inspect-pdf` reports a file as clean (or LOW risk) while it contains JavaScript, a launch action, a
  GPS position or other data the README says it finds.
- The CLI or the GitHub Action can be made to run commands or read files it should not.

## Reporting

Please report privately first, so a fix can ship before the details are public:

- use **Report a vulnerability** on this repository's Security tab, or
- email **support@pdftrusted.com**.

Include the command you ran, the Node.js version, and a way to reproduce it. If a PDF is needed, send a
blank or made-up file, never a real private document.

We read every report and reply as soon as we can. When a report is confirmed, the fix and a changelog
entry are published, and the reporter is credited if they wish.

## Supported versions

Only the latest release is supported.
