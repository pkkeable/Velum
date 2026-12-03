# Source reviews

Each route's `checked` date in [`contracts.py`](../privacy_cleanup/contracts.py) and
[`routes.py`](../privacy_cleanup/routes.py) moves only when its official source is
re-read and still matches every field the route relies on. A changed, moved or
unreachable source keeps its old date, so the 30-day freshness policy keeps that
route paused. This log records what each review compared. A matching source is
not broker acceptance, verified processing or a tested submission.

Reviewed recipient addresses appear only in `contracts.py`; this log calls them
the pinned recipient.

## 2026-12-03

Performed by an AI coding agent at the owner's request. **This is not an
independent review.** Each cited source was fetched on December 3, 2026 (UTC) and
returned HTTP 200 without redirects. Addresses the page encodes for browsers were
decoded the same way. Raw pages were kept outside Git.

Epsilon's terms prohibit automated monitoring or copying of its site. This review
nevertheless fetched its pages automatically and used a headless browser to select
the country and request type, without entering or submitting anything. Review
Epsilon manually in a normal browser in future.

| Route | Result | Date |
| --- | --- | --- |
| Apollo | Matched | 2026-12-03 (contract v3) |
| Cognism | Matched | 2026-12-03 (contract v2) |
| Lusha | Matched | 2026-12-03 (contract v2) |
| ContactOut | Matched | 2026-12-03 (contract v2) |
| Hunter | Changed: removal guide edited 2026-11-19 | Unchanged, 2026-10-09 (paused) |
| Epsilon | Changed: deletion form fields differ | Unchanged, 2026-10-07 (paused) |

### Apollo: matched

[Privacy policy](https://www.apollo.io/privacy-policy), "Last Updated: August 10,
2026", the contract's source date. Entity: ZenLeads, Inc. d/b/a Apollo.io. Section 5
still accepts privacy requests through the Privacy Center or by email to the pinned
recipient and may verify identity and authority. The Right to Delete carries no
jurisdiction qualifier, unlike correction and portability ("to the extent required
by applicable law"); state, EEA, UK and Swiss rights are still described as
additional. Suppression-list retention and the Privacy Center alternative are
unchanged, and the policy still lists no required request fields.

### Cognism: matched

[US State-Specific Privacy Notice](https://www.cognism.com/en/us-privacy-policy),
"Version: October 6, 2026", the contract's source date. Entity: Cognism Limited
and its U.S. affiliates. California residents still have a right to deletion. The
other-state section still names exactly Colorado, Connecticut, Florida, Montana,
Oregon, Texas, Virginia and Utah, with a right to delete. Both sections still
direct requests to the Privacy Center, alternatively to the pinned recipient. The
general mention of "other comparable state laws" is unchanged and still not
encoded. Verification wording and the "denied" definition are unchanged.

### Lusha: matched

[Privacy Notice](https://www.lusha.com/legal/privacy-notice/), "Last Updated:
September 2026", the contract's source month. For Contacts, Lusha Systems Inc.
and Lusha Systems Ltd. are still named joint controllers. Section 10 still lists
emailing the Privacy Team at the pinned recipient for California residents.
Section 8's "Privacy Team" links resolve to a Privacy Center page, not an email
address, so the route remains California only. The erasure right with retention
for legal or legitimate reasons, the email verification link, the separate
suppression list and the "Business Contact Card" term are unchanged.

### ContactOut: matched

[Privacy Data Subjects policy](https://contactout.com/privacy_data_subjects), "Last
updated: June 25, 2024", the contract's source date. Entity: ContactOut Limited.
The right to erasure is still listed without a jurisdiction limit, followed by the
pinned recipient for every listed right; the California section names the same
address. The verification and description requirements and "one month to respond"
are unchanged.

### Hunter: changed, not refreshed

- [Privacy policy](https://hunter.io/privacy-policy), "Last updated: April 13,
  2026": matches. Section 9 names the same 15 states; the right to delete covers
  data "collected from you"; requests go to the pinned recipient; Business Profiles
  are defined; EEA and UK profiles are directed to the Claim feature.
- [California notice](https://hunter.io/privacy-policy/california), "January 3rd,
  2023": matches. Deletion requests use a "Do Not Sell My Information" link or a
  toll-free number.
- [Removal guide](https://help.hunter.io/en/articles/2020343-remove-your-data-from-hunter):
  **modified 2026-11-19** according to its page metadata, after the October review.
  It still documents the Claim page and says webmail addresses are not listed. Its
  FAQ now answers a California resident's question with "The fastest way is still
  to claim your email yourself, or to email us at" the pinned recipient.

What differs: contract v2 excludes California because the California notice "lists
only a web link or telephone for deletion requests". A cited source now offers
California residents the email route. Whether that re-admits California, and on
what basis, is a contract content decision for the owner. The repository keeps no
copy of the October page, so whether this answer existed then is unknown.

### Epsilon: changed, not refreshed

- [DSR form](https://legal.epsilon.com/dsr): the US telephone alternative, the
  United States branch, the "Delete my Personal Information" request type, a
  reCAPTCHA element and the cookie-ID notice ("Submitting your request below will
  attempt to access your device to read your cookie ID.") match.
- [Products privacy policy](https://legal.epsilon.com/us/NA-products-privacy-policy):
  identity is still verified by clicking an emailed confirmation link. Matches.
- [Terms](https://legal.epsilon.com/us/terms-and-conditions): the prohibition on
  robots, spiders and other automatic devices is unchanged. Matches.

What differs:

1. The US deletion branch now displays first name, last name, email, address, city,
   state and ZIP code, with **no birth date**. The form's own script renders its Date
   of Birth block only for access requests. The route records birth date as displayed
   on this form (observed 2026-10-07) and offers it as an optional draft field.
2. A Consumer / Authorized Agent selector appears after the country is chosen. The
   route's fixed fields do not record it.

Observation limits: the cookie-consent script, Google reCAPTCHA and an Epsilon
analytics endpoint were blocked by network policy during rendering. None of them
supplies form fields. The form exposed no required markers, so each field's
mandatory status remains unknown.
