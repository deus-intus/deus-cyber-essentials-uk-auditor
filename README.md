# `deus-cyber-essentials-uk-auditor`

**Read-Only UK Cyber Essentials Technical Host Checker for Local AI & MCP Servers**

[![License: MIT](https://img.shields.io/badge/License-MIT-33CFFF.svg)](https://opensource.org/licenses/MIT)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B%20(Zero%20Deps)-0A57D6.svg)](https://www.python.org/)
[![Sovereign AI](https://img.shields.io/badge/Deus%20Intus-Sovereign%20AI-4ade80.svg)](https://deusintus.co.uk/blog/sovereign-ai-uk-guide)

Zero-dependency, read-only technical verifier for UK CTOs, small businesses, and self-hosters running local AI or MCP servers. Runs 5 real local checks (LAN AI/DB port exposure, legacy Telnet/SMB/VNC port exposure, non-root privilege check, deterministic path-traversal containment, and Python >= 3.9 runtime + SHA-256 receipt) with zero external packages.

## 5-Second Quickstart (Zero Dependencies)

```bash
git clone https://github.com/deus-intus/deus-cyber-essentials-uk-auditor.git
cd deus-cyber-essentials-uk-auditor
python3 deus_cyber_essentials_uk_auditor.py --demo
python3 -m unittest -v test_auditor.py
```

## What It Actually Checks (No Mocked Passes)

| Control | Live Read-Only Check |
| :--- | :--- |
| `CE-PILLAR-1` | Probes the host LAN IP across common AI/DB ports (`8000`, `8010`, `11434`, `5432`, `6379`) to verify they are not exposed beyond loopback. |
| `CE-PILLAR-2` | Probes the host LAN IP across legacy ports (`23` Telnet, `445` SMB, `5900` VNC) to verify they are closed. |
| `CE-PILLAR-3` | Verifies the AI worker process is not running as `root` (`UID 0`). |
| `CE-PILLAR-4` | Tests deterministic path-traversal containment (`../../etc/passwd` rejected; workspace paths permitted). |
| `CE-PILLAR-5` | Verifies Python `>= 3.9` runtime support and seals the output with a deterministic SHA-256 receipt ID. |

*Scope note: This open-source CLI is a rapid technical readiness pre-check for local hosts, not a formal NCSC certification audit.*

---

## Support Sovereign AI (Buy Me a Drink)

All core developer utilities in this suite are free and MIT-licensed so anyone can run local-first, private AI without monthly SaaS rent.

- **Buy Me a Drink / Support Open-Source:** [Buy Deus Intus a Drink (Stripe — choose any amount from £3)](https://donate.stripe.com/eVqcN4a7L2UEfQSe6ceME0o) · [Deus Pay (`deusintus.co.uk/pay`)](https://deusintus.co.uk/pay)
- **Read the UK Sovereign AI Guide:** [deusintus.co.uk/blog/sovereign-ai-uk-guide](https://deusintus.co.uk/blog/sovereign-ai-uk-guide)
- **Explore Sovereign Culture & Unite:** [deusintus.com](https://deusintus.com)
- **Founding Early Adopters & Turnkey Business Packs:** [deusintus.co.uk/private-access](https://deusintus.co.uk/private-access)

---

## License

MIT License — Copyright (c) 2026 **Deus Intus Ltd** (Company No. 17209569, Registered in England & Wales). UK Registered Trade Mark No. `UK00004416539`.
