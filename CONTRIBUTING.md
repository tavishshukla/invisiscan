# Contributing

Thanks for considering a contribution to PromptFence.

## Development setup

Requires Python 3.10 or newer.

~~~powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install -e ".[dev]"
~~~

On systems where PowerShell script activation is restricted, use the Python executable inside the environment directly or follow the platform's virtual-environment activation instructions.

## Before opening a pull request

~~~powershell
py -m compileall -q src tests
ruff check src tests
py -m unittest discover -s tests -v
~~~

For changes to a detection rule, include positive and negative synthetic examples. Never add real credentials, real personal data, or copied production logs to tests. Avoid tests that rely on external network access.

## Design guidance

- Keep the default installation dependency-free.
- Do not add telemetry or remote scanning.
- Do not include raw matched values in normal reports or error messages.
- Preserve character-offset semantics and test Unicode inputs.
- Keep custom configuration bounded and validated.
- Do not claim that a clean scan proves content is safe.
- Keep PromptFence and SecretShield distinct projects; do not imply official collaboration.

## Pull requests

Describe the security or user-facing behavior changed, the tests added, and any limitations. Keep changes grouped into meaningful commits and avoid unrelated formatting churn.
