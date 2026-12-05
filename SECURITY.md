# Security policy

## Reporting a vulnerability

Please report security problems privately via GitHub: **Security → Report a vulnerability** on this repository. Don't open a public issue.

Include what you found, how to reproduce it, and which version or image tag you tested. You should get a reply within 7 days.

## Supported versions

Only the latest release and the `latest` image tag receive fixes.

## Scope

This app runs on a TrueNAS host with host networking and the `NET_ADMIN` capability, and holds a TrueNAS API key. Reports about privilege escalation, API key exposure, authentication bypass on the dashboard, or injection through data shown in the dashboard (hostnames, share names, user names) are especially welcome. See the Security section of the [README](README.md#security) for the deployment guidance.
