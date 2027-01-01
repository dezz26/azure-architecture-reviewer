# Azure Architecture Reviewer

Review Bicep files for security, reliability and cost problems before you deploy. Every finding gives the exact line, why it matters and how to fix it.

It works in two layers:

1. **Built-in checks** run on your computer, need no AI and give the same answer every time.
2. **An optional Grok review** looks for design problems that simple checks miss. Each AI finding must quote the line it is about. If the quote is not on that line, the finding is thrown out.

## Try it

You need Python 3.11 or newer.

```
pip install -e .
```

```
azure-architecture-reviewer examples/risky.bicep
```

```
examples/risky.bicep
  HIGH   line 3  Secret parameter is not marked secure (sqlPassword) [SEC101]
         Why: Its value is saved in the deployment history in plain text.
         Fix: Add @secure() above the parameter.
  HIGH   line 15  Blobs can be made public (storage) [SEC001]
  ...
Total: 5 high, 3 medium, 0 low
```

Give it a folder to review every `.bicep` file inside.

## Add the Grok review

Use one of these:

- **Grok in your Azure subscription.** Set `AZURE_ENDPOINT` and `DEPLOYMENT_NAME`, then sign in with `az login`. No key is needed. Your account needs the Cognitive Services User role.
- **The Grok API.** Set `XAI_API_KEY`.

```
azure-architecture-reviewer infra --ai
```

`--ai` sends the full text of each file to the AI service. Values whose names look like secrets are hidden first, but a secret with an ordinary name would still be sent.

## Use it in GitHub

This adds findings to the **Security** tab and to pull requests:

```yaml
name: Review Bicep
on: pull_request
permissions:
  contents: read
  security-events: write
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: actions/setup-python@v6
        with:
          python-version: '3.13'
      - run: pip install git+https://github.com/dezz26/azure-architecture-reviewer
      - run: azure-architecture-reviewer infra --format sarif --fail-on never > review.sarif
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: review.sarif
```

Code scanning is free for public repositories. Private ones need a GitHub plan that includes it.

## Options

| Option | What it does |
|---|---|
| `--ai` | Adds the Grok review |
| `--format text\|json\|sarif` | Picks the output format |
| `--fail-on low\|medium\|high\|never` | Exits with 1 at this severity or above. The default is `high` |

Exit code 2 means a file could not be read or an AI review failed.

To accept a finding, put a comment on that line or the line above it:

```bicep
// reviewer:ignore SEC001 public website files
allowBlobPublicAccess: true
```

## What it checks

Storage, Key Vault, AI services, web apps, App Service plans, container registries, network security groups, AKS, SQL, virtual machines, Log Analytics, and secrets in parameters, variables, resources and outputs. The full list is in [`reviewer/rules.py`](reviewer/rules.py).

## Limits

- It reads Bicep only, not Terraform or ARM JSON.
- It reviews one file at a time. It does not follow values into modules or read parameter files.
- When a value depends on an expression, the built-in checks stay silent instead of guessing. A clean result does not prove that a design is safe.
- It does not replace the Bicep linter, Defender for Cloud or a human review.

The Bicep reader was tested on the 1,178 Bicep files in [Azure Quickstart Templates](https://github.com/Azure/azure-quickstart-templates) in January 2027 and read all of them.

## Test it

```
pip install -e '.[dev]'
```

```
pytest
```

The tests need no AI key.

## License

MIT
