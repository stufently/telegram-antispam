# Operations

Operational details for maintainers and coding agents. User-facing deployment
steps are in [`README.md`](README.md) ("Deploy to Kubernetes (Helm)"); the
short rules are in [`AGENTS.md`](AGENTS.md).

## Release

- The Helm chart under `deploy/helm` is part of the delivery surface. Its image
  tag comes from `Chart.appVersion` and the CI image job publishes that exact
  semver, so a release is: bump `appVersion` + `version`, then push a `v*` tag.
  The pod template's `checksum/config` annotation is load-bearing — the config
  watcher cannot see ConfigMap updates, so removing it silently strands config
  changes.

`CHANGELOG.md` entries start under **Unreleased** and move under the version
heading when `Chart.appVersion` is bumped and the `v*` tag is pushed.

## Probes and monitoring

- `/healthz` is about the PROCESS and backs readiness; `/livez` is about
  reaching Telegram and backs liveness. Never move readiness onto `/livez`: a
  not-ready pod leaves the Service, and its `/metrics` stops being scraped —
  blinding monitoring exactly when something is wrong. The liveness window is
  wide on purpose (a restart fixes a wedged process, not a Telegram outage,
  and costs a full blocklist re-fetch).
- Every exported metric name starts with `tg_antispam_`. These land in a shared
  Prometheus/VictoriaMetrics instance where a bare `updates_total` would collide
  with someone else's series, and renaming after dashboards and alerts exist is
  far more expensive than getting it right here.

## Runtime image

- The runtime image is distroless: no shell, no tar, no sqlite3. Anything an
  operator needs to run inside the pod must be a subcommand of the bot binary
  and stream to stdout (`backup -`), because `kubectl cp` and shell pipelines
  do not exist there.

## Configuration rollout

- Unknown config keys are WARNED about at startup (`config.UnknownKeys`), never
  fatal: yaml.v3 drops them silently, so a values file running ahead of its
  image looks applied and does nothing. Refusing to start would turn a
  rollback (older binary, newer config) into an outage, so the deploy pipeline
  is the place that treats the warning as an error.

## Secrets

- Do not commit `config.yaml`, `.env`, database files, bot tokens, or LLM API
  keys. `BOT_TOKEN` overrides the YAML token and is the preferred secret path;
  `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` / `JEV_TOKEN` do the same for the LLM providers.

## Host Go toolchain

The supported path is Docker (`make test`, `./scripts/dev.sh ...`). If a
matching host Go toolchain is used in a restricted environment, set
`GOPATH=$PWD/.gopath` and `GOCACHE=$PWD/.gopath/cache`. Go may still attempt a
toolchain or module download, so the Docker script is the reproducible path.
