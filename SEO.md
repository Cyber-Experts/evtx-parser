# evtxparser.com SEO log

Plan and conventions live in `content/SEO-PLAN.md`. This file is the dated changelog with baselines so each change can be read and rolled back.

## Changelog

### 2026-11-30: CTR push (owner lifted all holds and approval gates)

Data: Google Search Console, Nov 2 to Nov 29 (28 days) unless noted. Most event-page impressions are desktop rank trackers (78 to 93% desktop, zero clicks), so read mobile CTR as the real signal.

Nov 17 test read-out (Security titles lead with the official message, other channels as control), Oct 6 to Nov 16 vs Nov 19 to Nov 29, mobile only: Security 0.10% to 0.22% CTR (6 to 4 clicks), other channels 0.87% to 1.11%. Too few clicks to call; nothing broke. Security entries still sit at about 0% CTR at positions 7 to 9, because the title reads exactly like the Microsoft Learn and Ultimate Windows Security results above it.

1. Security event titles (EN only) now append what the page adds when it still fits in 60 characters: " (fields, Sigma)", " (Sigma rules)" or " (fields explained)", dropping the " | EVTX parser" suffix. Events whose official message is too long keep the Nov 17 title. Examples: "Event ID 4625: An account failed to log on (fields, Sigma)", "Event ID 4688: A new process has been created (Sigma rules)". Other channels unchanged and stay the control. Baselines (28d, all devices): 4688 pos 7.0, 4,093 impr, 0.0% CTR; 4625 pos 7.9, 3,808 impr, 0.2%; 4740 pos 7.1, 2,309 impr, 0.1%; 4634 pos 7.7, 2,249 impr, 0.1%. Security entries combined, mobile, Nov 19 to 29: 1,791 impr, 0.22% CTR. Rollback: remove `titleExtras` from the EN dictionary in `src/dict/events.ts`.
2. `/en/blog/event-id-description-cannot-be-found`: seoTitle "Description for Event ID Cannot Be Found: Cause and Fix" (H1 unchanged). Baseline: pos 3.7, 2,490 impr, 61 clicks, 2.4% CTR (expected about 8% at that position). Rollback: delete the `seoTitle` line.

Left alone on purpose: `/en` (337 clicks, 8.6% CTR, above expected), `/en/events/system/104` (61 clicks in 90 days, control channel), the 1102 post (retitled Nov 17, 22 clicks in 90 days), `/en/events/ntlm/8004` (4.9% at pos 4.3, earning clicks). The 4688, 4625 and 4740 entries already cover fields, logging policy, attacker use, investigation and Sigma; their position 7 to 8 gap against Microsoft Learn is authority, not missing content, so no content was added.

Read on or after 2026-12-28.
