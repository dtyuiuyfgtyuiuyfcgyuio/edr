# EDR reliable delivery baseline implementation plan

Approved specification: the 2026-11-14 review and plan in this chat. Existing audited dirty checkout is the input; never reset, clean, stage or commit unrelated changes.

## Decisions

- Keep all audit originals; three native ledger streams each default to 4 GiB including archives/metadata, warn at 80%, block new admission before capacity exhaustion. Manifest warns at 80% and blocks admission before 90% of its 4 MiB hard limit. Reserve response outcome capacity before accepting attempts.
- Reuse existing segmented writers, retained_range/checkpoint and WFP controller. Keep one hot sealed segment plus active by default; never archive across an unresolved response attempt.
- Wire pre-termination isolation with Confirmed/Rejected/Unknown and preserve dry-run, durable attempt and identity checks. No nested response ledger attempt.
- Fix tray address/security behavior; defer installer integration. Keep official MCP SDK and update compatible vulnerable transitive dependencies.
- Main owns shared main/config/Event/CMake/native_tests and documentation integration; workers have explicit disjoint ownership. All subagents use GPT-6 Luna.
- No publishing, commits or host driver/service/network changes. Prepare and inspect VM acceptance; execution requiring machine isolation/reboot stays gated on a recoverable dedicated VM and actual prerequisites.

## Tasks and acceptance

- T00: preserve initial source snapshot, file backup and status; maintain evidence/progress ledger and ownership.
- T01: initialize all dispatch pointers before EventBus starts. Test startup order.
- T02: separate hash integrity and response semantic integrity; align native record_type attempt/outcome pairing, maintain distinct console phase execution identities; reject real blank physical lines consistently; shared fixtures and regression tests.
- T03: incident open/update/merged/closed lifecycle; victim->survivor identity, update after bridge folded; expiry/eviction/shutdown terminal states regardless of significance threshold. Timed advancement on consumer thread, including idle/busy operation. Keep legacy records readable.
- T04: validate auto-isolation config before startup, wire WFP with configured management policy; Confirmed continues, Rejected/Unknown block termination with accurate outcome; test ordering and dry-run.
- T05: configure hot retention and byte quota; reserve response outcome capacity; expose coherent ledger storage/manifest/quota health. Small-limit and restart tests preserve originals and pending identity.
- T06: tray loopback-only HTTP, no invalid-URL fallback, launcher passes resolved URL; independent .NET tests/build.
- T07: upgrade compatible Hono transitive lock entries to fixed versions, run clean install/MCP tests/audit.
- T08: reuse load runner quick/baseline(1800s)/overload/disconnect, add slow durable spool coverage; save raw measurements and a production-path coverage matrix. Optimize only if measured defect.
- T09: freeze source, run current CI including native probes, produce matching provenance; enumerate skips and required integration failures.
- T10: same-artifact dedicated VM isolation/restart/Sysmon/install-maintenance evidence. Keep Production blocked until full four-variant Verifier, signatures and remote matrix pass.

## Verification and delivery

Each behavior change gets a failing regression before implementation and a passing run after. Reuse project tests and platform APIs. Update README, CODE_WIKI for internal changes, build notes when warranted. Run readme_sync_check without --fix only after documentation is correct. Record source/local/field/published independently; no skip or old binary proves current field acceptance.
