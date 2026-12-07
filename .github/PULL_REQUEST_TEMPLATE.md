## What changes

<!-- One topic per PR. Link related issues if any. -->

## Isolation / security impact

<!-- Does this touch backends, profiles, network modes, permissions, or
     report contents? If isolation is weakened anywhere, it must be
     explicit, opt-in, and flagged in the report. Say "none" if not
     applicable. -->

## Testing

- [ ] `./scripts/ci_local.sh` green (ruff, format, tests with coverage gate, build)
- [ ] New behaviour has tests, including negative tests for security failure paths
- [ ] `sandboxlab vm selftest` run if the microVM changed (and KVM exists)
- [ ] Docs updated (README / docs / CHANGELOG) if behaviour or flags changed

## Notes

<!-- Anything reviewers should look at first: risky areas, follow-ups,
     platforms not validated. -->
