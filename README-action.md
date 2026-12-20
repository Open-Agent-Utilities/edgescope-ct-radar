# EdgeScope PCI DSS 4.0.1 GitHub Action

Run automated **PCI DSS 4.0.1 Requirements 6.4.3 (script SRI/inventory) & 11.6.1 (HTTP header integrity)** checks against your checkout or payment page on every deploy, with cryptographic **Ed25519 QSA receipts**.

## Quickstart (Zero Setup)

```yaml
name: PCI DSS 4.0.1 Checkout Check
on:
  push:
    branches: [main]
  schedule:
    - cron: "0 6 * * *"

jobs:
  pci-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: Open-Agent-Utilities/edgescope-ct-radar@live
        with:
          url: "https://shop.example.com/checkout"
          api_key: ${{ secrets.EDGESCOPE_API_KEY }} # optional for preview
          fail_on: "CRITICAL_GAPS"
```

## Outputs
- `verdict`: `PASS_BASELINE`, `ACTION_REQUIRED`, or `CRITICAL_GAPS`
- `score`: deterministic `0-100` PCI baseline score
- `receipt_id`: Ed25519 signed receipt ID
- `issuer_key_pinned`: `true` when verified against `https://edge-compliance-node.org/.well-known/edgescope-signing-key.json`

Docs & keyless MCP server: https://edge-compliance-node.org/docs
