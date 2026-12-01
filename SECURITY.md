# Security policy

## Reporting a vulnerability

Please report security problems in redloop privately through GitHub: open the repository's
**Security** tab and choose **Report a vulnerability**. Do not open a public issue.

Only the latest release receives fixes.

## Scope and safe use

redloop sends adversarial test prompts to systems you point it at. Only test systems you own
or are explicitly authorized to test. The built-in probes are benign by design: success is
measured with random canary tokens and fake tool calls to `.invalid` domains, and redloop
never executes the tools a model asks for. API keys are read from environment variables and
redacted from evidence bundles.
