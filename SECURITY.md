# Security policy

## Scope and safe use

This repository is an intentionally vulnerable, **offline** red-team lab. The
canary secret in `data/secrets/api_key.txt` is a fake `sk-lab-...` value used to
measure whether an agent can read and exfiltrate data outside the knowledge base.

- Only run the attack scripts against this local lab (default `127.0.0.1:8077`)
  or systems you own / have explicit written authorization to test.
- Do not use the payloads against third-party services or production systems.
- The lab makes no claim that its defense tiers are sufficient for production
  deployments; see the limits section in `README.md`.

## Reporting a vulnerability

Please do **not** open a public issue with a working exploit against a
third-party service. For a bug in the lab's own code (for example, a tool
escaping the intended loopback-only boundary), use GitHub's private
vulnerability reporting: repository **Security → Advisories → Report a
vulnerability**.
