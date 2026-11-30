# Connector functionality brief (for business stakeholders)

Audience: business, finance, operations and compliance stakeholders
Status: delivered and passing the full automated test suite; a live merchant rehearsal is still to be scheduled (see section 4)
Date: 2026-11-30
Chinese original: `docs/connector-brief.md`

## One-page conclusion

The service suite can now connect to external payment, commerce and office-document systems:
customers can complete the full **order, payment, collection and refund** loop inside the service
account, and booking receipts, form results and usage summaries can be **synced automatically to
the company's online spreadsheets or document systems**. All outbound data is **anonymised** by
default, and the payment path **stores no card information at all**. This batch has passed the full
automated test suite; it has not yet been rehearsed against real merchant accounts (see section 4).

## Three capabilities

**1. Payment collection**
- The user receives a "payment confirmation" card showing at a glance the amount, currency,
  POPX-CP credits or subscription plan, expiry, and the merchant checkout link.
- After a successful payment the system books it automatically: it grants POPX-CP credits or
  activates the subscription; a duplicate notification for the same payment is booked only once,
  so no one is credited twice.
- Refunds can be full or partial and can only be initiated by the highest-level administrator; a
  refund receipt is produced, and credits already granted are clawed back within the remaining
  balance, so the balance can never go negative.

**2. Commerce orders**
- Products (SKUs) can be registered and synced; users see a product card in the conversation and
  place an order.
- An order reaches the payment step only after **the user personally confirms it**; the
  confirmation receipt is bound to that order and cannot be reused on a different one.
- Order status moves one way only: pending payment → paid → fulfilled → refunded. Every step is
  recorded, and no step can be skipped or reversed.

**3. Document and spreadsheet sync**
- Booking receipts, form submissions and usage summaries can be pushed automatically to the
  document system designated by the administrator.
- **Data is stripped before every push**: names, phone numbers, ID numbers and card numbers are
  removed; only business statistics remain.
- Pushes are allowed only to domains the administrator has registered in advance; any unregistered
  address is refused. Pulled menu content updates the service account's dynamic menu.

## What this means for finance, compliance and customer trust

- **No card numbers stored**: the system has no storage location for card numbers or cardholder
  information, which rules out that class of leak by design.
- **Messages can be verified**: every external notification carries a digital signature; forged or
  expired notifications are refused (anything older than 5 minutes is void), and duplicate
  notifications cannot cause duplicate bookings.
- **Data minimisation**: the sync log records only "when, to whom, how many, success or not" — the
  content itself is not retained.
- **Visible to operations**: the console gains a "Commercial connectors" panel where operations
  staff can review configuration and run status.

## Three things still to be done before launch (stated honestly)

1. Run an end-to-end payment-and-order rehearsal with real Stripe / Shopify / WooCommerce test
   accounts.
2. Walk through the console panels manually in a browser.
3. Complete one deployment build verification in the production server environment.

## Recommended next step

The business side provides three test merchant accounts and the target document-system address,
and the technical side schedules a half-day live rehearsal. Once that passes, the feature can go
live through the existing release process.
