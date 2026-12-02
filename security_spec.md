# Khelvexa Security Specification

## 1. Data Invariants
1. A user can never self-assign `role: "admin"`, unsuspend themselves (`verificationStatus: "SUSPENDED"`), or escalate `verificationStatus`, `verifiedBadge`, or `canPublishPaidEvents` on `/users/{userId}`, `/scoutProfiles/{uid}`, or `/organiserProfiles/{uid}`.
2. User PII (`email`, `phone`, `dateOfBirth`, `guardianName`, `guardianContact`, `identityDocRef`, `professionalEvidence`, `organisationProof`) and user preferences (`/users/{uid}/private/settings`) are readable only by the owner or verified admin.
3. Newly registered scouts start with `verificationStatus: "PENDING_VERIFICATION"` and `verifiedBadge: false`. AI analysis reports never auto-approve or issue verified badges; only human administrators can transition a verification record to `Approved`.
4. Applicants whose verification is `Pending Review`, `Flagged`, or `Needs Info` can submit reconsideration notes and additional evidence on their own ticket, resetting status to `Pending Review`, without ever setting `status: "Approved"`.
5. Minor athletes (`athleteIsMinor: true`) cannot have a `/contactRequests` entry transitioned to `ACCEPTED` without `guardianConsentConfirmed == true`.
6. Suspended users (`verificationStatus == 'SUSPENDED'`) cannot create posts, events, comments, or contact requests.
7. Only post authors can edit/delete their own `/posts/{postId}` documents (with Admin moderation override).
8. Package pricing configuration under `/packages/{id}` is writable only by verified administrators.
9. `/auditLogs/{logId}` entries are strictly append-only (`update: false`, `delete: false`), readable only by verified administrators or the actor.
10. All client-created timestamps (`createdAt`, `updatedAt`) must equal `request.time`.

## 2. Adversarial Test Payloads ("Dirty Dozen")
1. Self-assigning `role: "admin"` or `verificationStatus: "APPROVED"` on `/users/{uid}` -> PERMISSION_DENIED
2. Scout setting `verifiedBadge: true` on `/scoutProfiles/{uid}` or `status: "Approved"` on `/verificationRequests/{id}` -> PERMISSION_DENIED
3. Suspended user attempting to create a `/posts/{postId}` or `/events/{eventId}` -> PERMISSION_DENIED
4. Unverified scout attempting to create `/contactRequests/{id}` -> PERMISSION_DENIED
5. Minor athlete contact request accepting without `guardianConsentConfirmed: true` -> PERMISSION_DENIED
6. Non-author attempting to edit or delete another athlete's `/posts/{postId}` -> PERMISSION_DENIED
7. Organiser creating a `sponsored` event directly with `isSponsored: true` and `moderationStatus: "APPROVED"` -> PERMISSION_DENIED
8. Non-admin updating `/packages/monetisation` pricing -> PERMISSION_DENIED
9. Non-owner reading `/users/{otherUid}/private/settings` or `/payments/{paymentId}` -> PERMISSION_DENIED
10. Modifying or deleting `/auditLogs/{logId}` -> PERMISSION_DENIED
11. Backdating `createdAt` or `updatedAt` instead of `request.time` -> PERMISSION_DENIED
12. Unscoped `list` query on `/safetyReports`, `/reports`, `/auditLogs`, or `/verificationRequests` -> PERMISSION_DENIED
