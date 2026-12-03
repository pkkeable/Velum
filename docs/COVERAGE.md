# Coverage and evidence

Five email contracts exist at **automated simulation**; four are live in the simulation.
Hunter is paused pending owner decision [#5](https://github.com/pkkeable/Velum/issues/5). No route is pilot-tested
or maintained live coverage. A simulated provider receipt proves only the local
execution path. Source dates and the complete templates live in
[`contracts.py`](../privacy_cleanup/contracts.py); official links are below.

| Route | Encoded scope | Official source | Remaining limit |
| --- | --- | --- | --- |
| Apollo deletion | Policy-based name/email request, no encoded residence restriction | [Privacy policy](https://www.apollo.io/privacy-policy) | Broker acceptance, matching and verification untested |
| Cognism deletion | CA, CO, CT, FL, MT, OR, TX, VA, UT | [US notice](https://www.cognism.com/en/us-privacy-policy) | Only named states encoded; actual processing untested |
| Lusha erasure | California | [Privacy notice](https://www.lusha.com/legal/privacy-notice/) | Other residence channels not encoded |
| ContactOut erasure | General rights section without an explicit residency condition | [Data-subject policy](https://contactout.com/privacy_data_subjects) | This reading does not establish worldwide entitlement or accepted removal |
| Hunter deletion | 15 named US states; California excluded; owner-marked professional email | [Policy](https://hunter.io/privacy-policy), [CA notice](https://hunter.io/privacy-policy/california) | Provisional: actual email processing versus redirection to the Claim page is untested |

Apollo, Cognism, Lusha and ContactOut were re-checked December 3, 2026. Hunter and
Epsilon keep their October dates and stay paused because their sources changed, pending
owner decisions [#5](https://github.com/pkkeable/Velum/issues/5) and [#6](https://github.com/pkkeable/Velum/issues/6); see
the [source reviews](SOURCE_REVIEWS.md). The 30-day freshness policy pauses individual
expired routes; dates must not be advanced without re-reading the source.
Do not infer live permission from code presence or a shared privacy address.

Epsilon has a local US manual-preparation flow, paused pending [#6](https://github.com/pkkeable/Velum/issues/6). PeopleConnect, Acxiom, Whitepages,
PeopleFinders, Spokeo and BeenVerified have incomplete guidance/tracking evidence.
TruePeopleSearch, FastPeopleSearch and Nuwber remain research candidates. No suitable
automatic household route is established. Challenges/blocked retrieval and explicit
automation restrictions are different evidence; neither authorizes a bypass.

California residents can use [official DROP](https://privacy.ca.gov/drop/) directly.
Velum neither transfers identity to it nor claims its coverage as Velum automation.
Non-California users retain whatever individual routes their own information qualifies
for. User-reported external requests participate in duplicate/overlap review.

## Capability matrix

| Route | Level | Checked | Review by |
| --- | --- | --- | --- |
| Epsilon | Local preparation | 2026-10-07 | 2026-11-06 |
| Apollo | Automated simulation | 2026-12-03 | 2027-01-02 |
| Cognism | Automated simulation | 2026-12-03 | 2027-01-02 |
| Lusha | Automated simulation | 2026-12-03 | 2027-01-02 |
| ContactOut | Automated simulation | 2026-12-03 | 2027-01-02 |
| Hunter | Automated simulation | 2026-10-09 | 2026-11-08 |
| PeopleConnect | Research only | 2026-10-07 | 2026-11-06 |
| Acxiom | Research only | 2026-10-07 | 2026-11-06 |
| Whitepages | Research only | 2026-10-07 | 2026-11-06 |
| PeopleFinders | Research only | 2026-10-07 | 2026-11-06 |
| Spokeo | Research only | 2026-10-07 | 2026-11-06 |
| BeenVerified | Research only | 2026-10-07 | 2026-11-06 |
| TruePeopleSearch | Research only | — | — |
| FastPeopleSearch | Research only | — | — |
| Nuwber | Research only | — | — |
