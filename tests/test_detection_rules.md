# Detection rule test matrix

The executable unit tests live in `test_detector.py`. This matrix records the intended test coverage for reviewers.

| Rule | Positive case | Negative case |
| --- | --- | --- |
| GitHub token | Known `ghp_` prefix with sufficient body length | Short prefix-only string |
| GitLab token | `glpat-` with sufficient body length | Short prefix-only string |
| AWS access-key ID | `AKIA` followed by 16 uppercase alphanumeric characters | Incomplete identifier |
| AI-service-style key | `sk-` with a sufficiently long body | Short placeholder |
| Bearer token | `Bearer` followed by a token-like value | Ordinary prose without a bearer value |
| Credential assignment | Password/API-key field with a value | Ordinary unrelated sentence |
| Email | Address-shaped text | Text without an address |
| Indian mobile | 10-digit number beginning 6–9, optionally +91 | Non-matching short number |
| Private-key header | Common PEM private-key header | Ordinary prose |

All examples are synthetic. A shape match is not proof that a credential is real or active.
