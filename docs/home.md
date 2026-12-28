# Caphe documentation

Caphe turns repository and workflow inputs into repeatable security audits with evidence you can inspect. Run it locally, use it in CI, or submit work to a self-hosted cluster. Scanner output stays distinct from optional, unverified AI hypotheses.

**New here?** Start with [Getting started](getting-started.md), then see the [README](https://github.com/andrew-ships-stuff/caphe#readme) for the project overview and quick start.

## First audit

After installing Caphe, set up the managed tools and audit the current repository:

```bash
caphe setup --install
caphe audit .
```

See [Getting started](getting-started.md) for platform-specific installation, output details, and the safe demo fixture.

## Find your way

| I want to... | Start here |
| --- | --- |
| Install Caphe and run my first audit | [Getting started](getting-started.md) |
| Understand audit coverage and reports | [The audit command](audit.md) |
| Look up a command or flag | [CLI reference](cli.md) |
| Define a workflow or inspect a lockfile | [Workflows and lockfiles](workflows.md) |
| Deploy a self-hosted service | [Cluster execution](cluster.md) · [Deployment guides](deployments.md) |
| Run workers on AWS or use an external queue | [AWS deployment](aws.md) · [SQS and Lambda workers](aws-lambda.md) · [Temporal](temporal.md) |
| Set up pull-request security review | [GitHub CI](github-ci.md) |
| Review a new AI model | [AI model security review](model-review.md) |
| Understand the limits and trust boundaries | [Security model](security.md) |
| Contribute, release, or see what is planned | [Contributing rules](rules-contributing.md) · [Releasing](releasing.md) · [Roadmap](roadmap.md) |

## How an audit becomes evidence

```mermaid
flowchart LR
    A["Workflow and target"] --> B["Compile and validate"]
    B --> C["Run fixed scanner DAG"]
    C --> D["Preserve raw artifacts"]
    C --> E["Normalize and correlate"]
    D --> F["SQLite evidence store"]
    E --> F
    F --> G["Digest-pinned reports"]
    H["Optional CPU inference"] -. "hypotheses only" .-> G
```

The deterministic workflow and scanner observations remain authoritative. Optional inference can suggest priorities, but its output is always labeled `hypothesis` and never changes execution or policy.

## Explore the docs

### Core concepts

- [Architecture](architecture.md) · [Scanner adapters](adapters.md) · [Platform support](platform-support.md)
- [Audit bundles](audit.md) · [Workflows and lockfiles](workflows.md) · [CLI reference](cli.md)
- [CPU inference](inference.md) · [Compiled AI boundary](compiled-ai.md) · [Security model](security.md)
- [AI model security review](model-review.md)

### Run Caphe as a service

- [Cluster execution](cluster.md) · [Distributed execution](distributed.md) · [Local deployments](deployments.md)
- [AWS deployment](aws.md) · [AWS Lambda and ECS workers](aws-lambda.md) · [SQS queue](sqs.md) · [Temporal worker](temporal.md)
- [Cloudflare edge proxy](cloudflare.md)

### GitHub, rules, and operations

- [GitHub CI integration](github-ci.md) · [Caphe Opengrep rules](standalone-rules.md) · [Rule contribution guide](rules-contributing.md)
- [Standalone data review](standalone-data-review.md) · [Rule research](rule-research-1.2.md) · [Scanner expansion plan](scanner-expansion-plan.md)
- [Signed bundle proposal](signed-bundles.md) · [Benchmarking](benchmarking.md) · [Roadmap](roadmap.md)
- [Releasing](releasing.md) · [Documentation and wiki sync](documentation.md)

## Project links

- [GitHub repository](https://github.com/andrew-ships-stuff/caphe)
- [GitHub Pages](https://andrew-ships-stuff.github.io/caphe/)
- [Open an issue](https://github.com/andrew-ships-stuff/caphe/issues)
