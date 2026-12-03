# BRAINIAC Wallet Security Address

Check a wallet address for malicious-activity indicators via BRAINIAC API.

## Usage

```yaml
name: BRAINIAC Wallet Security Address
on:
  pull_request:

permissions:
  contents: read

jobs:
  brainiac:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dmytropaduchak/brainiac-wallet-security-address@v0.1.0
        with:
          api-key: ${{ secrets.BRAINIAC_API_KEY }}
          wallet-address: "0x21c3de23d98caddc406e3d31b25e807addf33633"
```

Create an API key yourself at https://www.brainiac.software/pricing (self-serve). Quota and billing are enforced on the BRAINIAC server; this Action only surfaces the result or an out-of-use message.

Docs: https://www.brainiac.software/api/wallet-intelligence/security-address
