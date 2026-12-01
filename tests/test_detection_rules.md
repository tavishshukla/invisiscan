# Detection rule test matrix

Executable cases are in the Python unit tests. This matrix describes the synthetic behavior reviewers should expect.

| Rule family | Positive case | Negative case / limitation |
| --- | --- | --- |
| PEM private-key block/header | Complete block or header-only fixture | Ordinary prose; incomplete blocks only expose the header |
| GitHub token | Recognised gh* or github_pat prefix with a body | Short prefix-only string |
| GitLab token | glpat prefix and sufficient body | Short prefix-only string |
| AWS access key | AKIA or ASIA plus 16 uppercase alphanumeric characters | Incomplete identifier |
| AI-service key | sk- prefix and sufficiently long body | Short placeholder |
| Google API key | AIza prefix and long body | Short prefix |
| Slack token | Recognised xox token prefix | Ordinary prose |
| Stripe key | sk_live, sk_test, rk_live, or rk_test shape | Short body |
| npm token | npm_ prefix and long body | Short prefix |
| JWT | Three-part JWT-like shape | Two-part value; signature is not verified |
| Bearer token | Bearer followed by a token-like value | Ordinary prose without a bearer value |
| Database URI | Password portion of a supported database URI | URI without a password |
| Cloud secret assignment | AWS/Azure/client secret field and value | Placeholder assignment |
| Generic credential assignment | Password/token/secret/API-key field with value | Common placeholders and ordinary prose |
| Email | Address-shaped text | Text without an address |
| Indian mobile | Ten-digit number beginning 6–9, optionally +91 | Incomplete number |
| IPv4 address | Four decimal octets in range | Out-of-range octets |

All examples are synthetic. A shape match is not proof that a credential is real or active. A rule can still produce false positives and false negatives.
