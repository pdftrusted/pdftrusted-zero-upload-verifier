# Contributing

Thank you for helping make privacy claims checkable.

## Ways to help

- Report a wrong answer: a header set that gets YES but should not (or the other way round), or a PDF
  where something hidden is missed. Use a made-up file, never a private one.
- Improve the checks in `src/csp-auditor.mjs` or `src/pdf-inspector.mjs`.
- Add tests to `test/verifier.test.mjs`. PDF test files are built inside the tests, so no binary
  fixtures are needed.

## Local development

Node.js 20 or newer, nothing to install:

```bash
npm test
node ./bin/cli.mjs --help
```

## Rules

- Keep the package free of dependencies, so anyone can read every line.
- Every new check needs a test and a row in the README table.
- Reports must say what was not checked. A tool that only checks part of a file must not print a pass.
- Contributions are accepted under the Apache License 2.0 (see `LICENSE`).
