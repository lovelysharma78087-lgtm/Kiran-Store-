# Kiran Store Firestore Security Specification

## 1. Data Invariants
1. Default-deny catch-all at root `match /{document=**}` blocks any unmatched collection or subcollection.
2. Public profiles (`/users/{userId}`) NEVER store PII (`phone`, `email`, `address`). All PII resides in `/users/{userId}/private/{docId}` readable only by the owner (`request.auth.uid == userId`) or verified Admin (`isAdmin()`).
3. Users creating `/users/{userId}` MUST lock `role == 'customer'` and CANNOT self-assign `role: 'owner'` or `role: 'delivery_boy'`. Only `isAdmin()` can modify RBAC/roles or admin markers.
4. All document path IDs (`userId`, `docId`, `categoryId`, `orderId`, `riderId`) match `^[a-zA-Z0-9_-]{1,128}$`.
5. Every string field enforces `.size()` bounds; every number validates type and non-negative limits.
6. Every timestamp (`createdAt`, `updatedAt`) MUST equal `request.time`; `createdAt` is immutable on update.
7. Every `allow update` validates `isValid[Entity](incoming())` first, partitions edits into action branches with `affectedKeys().hasOnly(...)`, and enforces terminal locks on `'Delivered'` / `'Cancelled'` orders unless overridden by `isAdmin()`.
8. Customer reads of `/riderLocations/{riderId}` are permitted ONLY when `existing().activeCustomerUid == request.auth.uid && existing().dutyStatus == 'On Delivery'`, preventing rider fleet enumeration.
9. All `allow list` rules explicitly evaluate `resource.data` against `request.auth.uid` or `isAdmin()` — zero client-trusted blanket lists.
10. Payment profile documents never store raw card numbers, CVVs, or UPI PINs; only masked references (`XXXX1234`) and wallet balances.

## 2. The "Dirty Dozen" Adversarial Test Payloads
1. **Privilege Escalation (Role Self-Assignment)**: Authenticated user tries creating `/users/u1` with `{ uid: 'u1', displayName: 'Attacker', role: 'owner', createdAt: serverTimestamp, updatedAt: serverTimestamp }` -> `PERMISSION_DENIED`.
2. **Ghost Field Shadow Write**: Authenticated user adds `{ ..., isAdmin: true }` to `/users/u1` -> `PERMISSION_DENIED` (`keys().hasOnly(...)`).
3. **Cross-User PII Read**: Customer `u2` calls `get` on `/users/u1/private/info` -> `PERMISSION_DENIED`.
4. **Blanket Rider Fleet Scrape**: Customer `u2` calls `list` on `/riderLocations` without active assignment -> `PERMISSION_DENIED`.
5. **Unassigned Rider GPS Read**: Customer `u2` calls `get` on `/riderLocations/r1` where `activeCustomerUid == 'u1'` -> `PERMISSION_DENIED`.
6. **Admin Marker Spoof**: Non-admin authenticated user creates `/admins/u1` -> `PERMISSION_DENIED`.
7. **Timestamp Forgery**: User submits `createdAt: '2020-01-01T00:00:00Z'` instead of `request.time` -> `PERMISSION_DENIED`.
8. **ID Poisoning**: User writes `/orders/` with a 1.5KB junk document ID -> `PERMISSION_DENIED` (`isValidId`).
9. **Terminal Order Tampering**: Customer attempts to revert an order from `status: 'Delivered'` back to `'Pending'` -> `PERMISSION_DENIED`.
10. **Customer Price Tampering**: Customer updates `totalAmount` on `/orders/o1` during cancellation -> `PERMISSION_DENIED` (`affectedKeys().hasOnly(['status', 'updatedAt'])`).
11. **Wallet Balance Self-Inflation**: Customer updates `walletBalance` directly via client SDK on `/customerPaymentProfiles/u1` -> `PERMISSION_DENIED` (`affectedKeys().hasOnly(['refundPreference', 'defaultMaskedBank', 'defaultUpiId', 'updatedAt'])`).
12. **Unverified Admin Email Spoof**: Token carries `email: 'kundan111978@gmail.com'` with `email_verified: false` -> `PERMISSION_DENIED`.
