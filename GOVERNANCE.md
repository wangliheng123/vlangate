# Governance

The repository owner is the initial project maintainer and is responsible for releases, repository settings, security response, and accepting contributions. Maintainers may be added as the project grows.

Technical changes should be proposed through pull requests. Changes affecting certificate issuance, authorization, network namespaces, VLANs, routing, nftables, or privilege boundaries require explicit review and appropriate tests.

The maintainer may reject changes that weaken tenant isolation, bypass authorization, expose secrets, or make host networking behavior unsafe. Project direction and release decisions are documented in issues, discussions, pull requests, and release notes.
