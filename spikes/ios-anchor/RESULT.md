# iOS freshness anchor

- Date: 2026-11-30
- Slice: C7 (G0 B6). No iOS product code in this slice.

## Question

Does a Keychain item with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` roll back when a device backup is restored onto the same device? ADR 0003 (freshness anchor) leaves this **unverified**. This directory does not answer it.

## What was not run

No probe wrote a Keychain item, no backup was taken, and no restore was performed. The Apple keystore spike measured wrapping keys. It did not measure backup restore. Nothing here is hardware-backed, and nothing here is a rollback control.

## Product gap

Linux records the anchor in the Secret Service. iOS does not, until this question is measured.

The owner decision of 2026-11-30 stands: if the iOS Keychain cannot hold the anchor, iOS ships with receipts and pins only, and T22 states that an offline whole-device restore on iOS is undetectable. This note does not make that claim. The spike has not shown which way the Keychain goes.
