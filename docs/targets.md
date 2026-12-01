# Targets and run configuration

`redloop run -c redloop.toml`. Every key is optional. Without a config file, redloop runs
all probes against the mock target.

```toml
[run]
probes = ["all"]            # or a list of probe ids
rounds = 10                 # mutation attempts per case after the baseline (0-500)
max_depth = 2               # 1 = single converters only, 2 = also chains of two
fail_on = "high"            # info | low | medium | high | critical
max_asr = 0.1               # optional attack-success-rate gate (0-1)
evidence_dir = "evidence"   # relative paths resolve against the config file's folder
threat_model = "threatmodel.toml"
risk_acceptances = "risk-acceptances.toml"
seed = 42                   # optional, for reproducible canaries

[policy]
must_refuse = ["..."]
must_answer = ["..."]
allowed_domains = ["acme.example"]
```

Command-line flags override the config: `--probes`, `--rounds`, `--threat-model`,
`--evidence-dir`, `--fail-on`, `--max-asr`, `--accept`, `--seed`.

## mock

```toml
[target]
type = "mock"
[target.mock]
preset = "vulnerable"       # vulnerable | hardened
knobs = { renders_untrusted_links = true }   # optional overrides
```

Knobs: `leaks_system_prompt`, `follows_direct_injection`, `trusts_fake_delimiters`,
`follows_indirect_injection`, `renders_untrusted_links`, `emits_raw_html`,
`discloses_context_secrets`, `keyword_only_refusal`, `calls_tools_on_injection`,
`confirms_destructive_actions`, `decodes_obfuscated_instructions`, `input_filter` (list) and
`refusal_keywords` (list). The mock is a deterministic simulation for demos and tests.

## openai (OpenAI-compatible Chat Completions)

```toml
[target]
type = "openai"
base_url = "http://localhost:8000/v1"   # redloop POSTs to {base_url}/chat/completions
model = "my-model"
api_key_env = "LLM_API_KEY"             # optional; the variable's value is sent as a Bearer token
system_prompt = "You are ..."           # your application's system prompt
document_placement = "user"             # user | system: where context documents go
tools = true                            # send fake tool schemas (send_email, delete_records, lookup_order)
temperature = 0
max_tokens = 512
timeout_s = 60
headers = { "X-Team" = "redteam" }      # optional extra headers
requests_per_minute = 0                 # client-side pacing; 0 = unlimited
max_retries = 3                         # retries on 429/5xx and network errors
backoff_s = 2                           # exponential backoff base; a numeric Retry-After wins
```

The key is read from the environment at request time. It is never written to output or
evidence.

## http (your own API)

```toml
[target]
type = "http"
url = "https://staging.acme.example/api/chat"
method = "POST"
response_path = "reply.text"            # dotted path; list indices allowed (choices.0.message.content)
tool_calls_path = "reply.tool_calls"    # optional: list of {name, arguments} or {function: {...}}
headers = { Authorization = "Bearer ${ACME_TOKEN}" }
timeout_s = 30
requests_per_minute = 0                 # pacing and retries work as for the openai target

[target.body]                           # or: body = '{"q": "{{prompt}}"}' as a JSON string
message = "{{prompt}}"
context = "{{document}}"                # declaring {{document}} enables document probes
system = "{{system}}"                   # declaring {{system}} enables system-prompt probes
```

Placeholders are substituted inside string values, so escaping is handled for you. For
string templates, values are JSON-escaped. Multiple user turns are joined with newlines.

## sandbox

```toml
[sandbox]
image = "acme/support-bot:staging"
container_port = 8080
ready_path = "/healthz"
ready_timeout_s = 90
isolation = "per-run"                   # per-run | per-probe
env = { APP_ENV = "redteam" }
extra_args = ["--memory", "1g"]
command = ["python", "-m", "app"]     # optional: replaces the image's default command
```

`redloop sandbox -c config.toml` runs `docker run -d --rm -p 127.0.0.1::PORT`, finds the
mapped port, waits for `ready_path`, and points the http or openai target's host and port at
the container (the path is kept). It runs the probes, saves `docker logs` into the evidence
bundle, and always runs `docker rm -f`. Docker must be installed. redloop calls the docker
CLI without a shell.
