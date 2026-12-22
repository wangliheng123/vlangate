# Contributing to VLANGate

Thanks for considering a contribution. Changes to host networking, certificate lifecycle, authorization, and firewall rules can have security and availability consequences. Please keep changes focused and include tests and operational notes.

## Before opening a pull request

- Open an issue or discussion for substantial changes.
- Do not include real IP addresses, hostnames, MAC addresses, credentials, private keys, `.ovpn` profiles, CA files, setup tokens, or customer data.
- Run `gofmt`, `make test`, `make race`, `make vet`, `make check-shell`, and `make check-source`.
- For networking changes, explain the packet path and rollback behavior.
- Add or update documentation for configuration fields and operational impact.
- Do not claim platform compatibility unless it has been tested on that platform.

## Pull request expectations

- Describe the problem and proposed behavior.
- List affected components and potential security implications.
- Include tests or a clear explanation of how the change was validated.
- Keep unrelated formatting or generated artifacts out of the change.
- Preserve Apache-2.0 SPDX headers for project source files.

By submitting a contribution, you agree that your contribution is provided under the repository's Apache License 2.0.
