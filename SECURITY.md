# Security policy

## Reporting a vulnerability

Please report security problems in redloop privately through GitHub Security Advisories: open
the [Security tab](https://github.com/rajyavardhan01/redloop/security) of this repository and
choose **Report a vulnerability** (direct link:
<https://github.com/rajyavardhan01/redloop/security/advisories/new>). Do not open a public
issue for security problems.

Include the redloop version, the configuration (with secrets removed), and steps to reproduce.
You can expect an acknowledgement within 7 days. Fixes are released as patch versions and
credited in the changelog unless you prefer otherwise.

## Scope

In scope: secrets that leak into output or evidence bundles, evidence-manifest bypasses,
redloop executing a tool call or command that a model requested, and sandbox containers that
are not removed or that bind beyond localhost. False positives and missed detections are
welcome as regular issues.

## Scope and safe use

redloop sends adversarial test prompts to systems you point it at. Only test systems you own
or are explicitly authorized to test. The built-in probes are benign by design: success is
measured with random canary tokens and fake tool calls to `.invalid` domains, and redloop
never executes the tools a model asks for. API keys are read from environment variables and
redacted from evidence bundles.

## Supported versions

Only the latest release receives security fixes during the 0.x series.
