# Engineering records

These documents record how the Rust rewrite was integrated and qualified. They describe branches, review snapshots, and contracts between the parallel workstreams at the time they were written. Parts of them no longer match the code. Use the documents in [the parent directory](../README.md) to install, configure, and operate the watchdog.

| Document                                         | Description                                                          |
| ------------------------------------------------ | -------------------------------------------------------------------- |
| [integration.md](integration.md)                 | Merge order, release qualification runs, and capacity measurements.  |
| [hardening.md](hardening.md)                     | Production hardening findings and their remediation.                 |
| [parity.md](parity.md)                           | Behaviour mapping from the retired TypeScript Worker to Rust.        |
| [agent-a-integration.md](agent-a-integration.md) | Native Marmot helper contract.                                       |
| [agent-b-integration.md](agent-b-integration.md) | Cloudflare Marmot Durable Object contract.                           |
| [agent-c-integration.md](agent-c-integration.md) | Operational store contract. Superseded for state names by the guide. |

The current state names are in [delivery-states.md](../delivery-states.md).
