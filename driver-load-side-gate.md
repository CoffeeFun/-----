# Driver Load-Side Gate

## Why Gate the Image Open, Not the Loader Process

It is tempting to gate on file access by `sc.exe` or `services.exe`. Those processes never open the driver image:

- `sc start` performs **no file I/O** on the driver — it sends an RPC to the SCM.
- `services.exe` receives the RPC and calls `NtLoadDriver`, but does not open the image in its own context either.
- `NtLoadDriver` transitions into the kernel and calls **`MmLoadSystemImage`**, and *that* is what opens the `.sys` file — as a **kernel-mode open** (`OBJ_KERNEL_HANDLE`), attributed to the **System process (PID 4)** / a system worker thread, not to `sc.exe` or `services.exe`.

The consequence is that gating on the loader process catches nothing and also misses every other loader (direct `NtLoadDriver` callers, PnP-initiated loads, etc.). The correct target is the image open itself. **Every kernel driver load — regardless of who triggered it — funnels through the same `MmLoadSystemImage` kernel-mode image open.** Gating that single chokepoint covers "any process that loads drivers" without enumerating loaders.

## Filesystem-Layer Events

A driver load produces, in order, at the filesystem layer:

1. **`IRP_MJ_CREATE`** on the image — `Data->RequestorMode == KernelMode`, and the desired access requests **execute** (`FILE_EXECUTE`), because the file is being opened to back an image section (`SEC_IMAGE` requires the backing handle to have `FILE_EXECUTE`).
2. **`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`** — the memory manager acquiring the file to create the **image** section (`SyncType == SyncTypeCreateSection`, `PageProtection` in the `PAGE_EXECUTE` family). This is the definitive "about to be mapped as an image" event.
3. Paging reads that pull the image into memory.

The cheap discriminator is the create itself: `RequestorMode == KernelMode` **and** `DesiredAccess & FILE_EXECUTE`. A user-mode read/copy/AV-scan of a `.sys` is a user-mode open without execute intent, so it is filtered out. This combination fires on driver loads and almost nothing else, so the gate does not inspect every `.sys` access — only genuine load attempts.

## `IRP_MJ_CREATE` Flow

```
IRP_MJ_CREATE arrives
    │
    ├─ RequestorMode == KernelMode?
    │   NO ──> SUCCESS_NO_CALLBACK (user-mode open, not a loader)
    │   YES
    │
    ├─ DesiredAccess & FILE_EXECUTE?
    │   NO ──> SUCCESS_NO_CALLBACK (not an image-backing open)
    │   YES ──> arm PostCreate
    │
    └─

PostCreate (file object now valid; section not yet created)
    │
    ├─ Read first 4096 bytes via FltReadFile (non-cached)
    │   read fails / < 512 bytes ──> ALLOW (fail-open; alert — see limitations)
    │
    ├─ InspectPeHeader() on the buffer
    │   Not a valid PE / not IMAGE_SUBSYSTEM_NATIVE ──> ALLOW (not a kernel image)
    │
    ├─ CheckBlocklistFingerprint()  [same Stage 1 + Stage 2 as write side]
    │   No match ──> ALLOW. Log for telemetry.
    │   Match ──> FltCancelFileOpen()
    │             Set STATUS_ACCESS_DENIED
    │             MmLoadSystemImage fails → driver never maps
    │             Alert: driver name + CVE + ImagePath + trigger PID
    └─
```

Reading in **PostCreate** (rather than PreCreate) is required because the file object is not valid until the create completes. At this point the create has succeeded but `MmLoadSystemImage` has not yet created or mapped the section, so vetoing here is genuinely *before* the load. `FltCancelFileOpen` tears down the handle the loader was about to receive, causing `MmLoadSystemImage` to fail with the returned status.

Both callbacks are registered against `IRP_MJ_CREATE` in the same `FLT_OPERATION_REGISTRATION` array already used by the write-side gate; the load-side path is distinguished purely by the PreCreate discriminator, so no new operation registration is required.

## Optional Refinement: Veto at Section Synchronization

`FltCancelFileOpen` in PostCreate is sufficient in practice. For a more surgical veto that fires only when the image is actually being mapped (not merely opened), register a pre-operation callback for **`IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`**:

- In PostCreate, instead of cancelling immediately, cache the `CheckBlocklistFingerprint` result in a stream context (reuse `DRIVER_DROP_STREAM_CONTEXT`, adding an `IsBlacklistedForLoad` flag).
- In the acquire-for-section pre-op, if the cached decision says block and `SyncType == SyncTypeCreateSection` with an execute page protection, complete the operation with `STATUS_ACCESS_DENIED`. The section is never created, so the image is never mapped.

This narrows the veto to the exact map event at the cost of one extra callback and a stream context; the PostCreate `FltCancelFileOpen` remains the simpler default.

## Reused Components

The load-side gate introduces no new detection logic. It calls the same `InspectPeHeader` (Appendix B) and the same Stage 1 (20-byte fingerprint) + Stage 2 (first-page SHA-256) `CheckBlocklistFingerprint` matcher (Appendix D) against the first 4 KB of the image. The blocklist fingerprint argument from the write side holds here as well, and more strongly: at load time the gate runs in the same window as kernel Code Integrity, which verifies the Authenticode signature during `MmLoadSystemImage`. A blocklisted driver cannot alter its header to evade the fingerprint without breaking the signature that makes it loadable. One fingerprint database, enforced at two moments — the write moment and the load moment.

## Limitations

**Cached image sections.** If an image section for the target already exists — the driver was mapped earlier this boot, or was loaded and unloaded without the section being trimmed — the memory manager can reuse the cached `SEC_IMAGE` section and **skip the create/acquire path entirely**. No `IRP_MJ_CREATE` is issued for the image, so the load-side gate does not fire. This is precisely why Code Integrity validates inside `MmLoadSystemImage` (consulted on every load, cache or not) rather than at the filesystem layer. For the BYOVD case this is usually acceptable: the attacker's vulnerable driver is freshly dropped and loaded once, so first-map interception catches it. For cache-proof load enforcement, the WDAC layer is required — which reinforces the recommended deployment order (minifilter first for immediate, no-reboot coverage; WDAC as the comprehensive, every-load backstop).

**Fail-open vs. fail-closed.** The implementation above allows the load when `FltReadFile` fails or returns fewer than 512 bytes. On a load-side gate this fail-open default avoids bricking legitimate driver loads on a transient read error, but a read an attacker can force to fail is a bypass surface. At minimum, alert loudly whenever a kernel-mode image open cannot be read; sites with a higher risk tolerance for false positives may choose to fail closed on driver-load opens specifically.

**IRQL and re-entrancy.** `FltReadFile` requires `PASSIVE_LEVEL`. Driver-load opens are synchronous kernel opens and normally satisfy this, but if PostCreate ever runs at `DPC_LEVEL`, defer the read to a work item rather than skipping the check. Target the next-lower instance and use non-cached reads so the inspection read does not re-enter the filter.

**Relationship to the write-side gate.** The load-side gate is a second net, not a replacement. The write-side gate remains primary: if the file never lands, there is nothing to cache-load and no load to intercept. The load-side gate exists to catch what the write side structurally could not observe — pre-existing on-disk drivers and TRUSTED-writer deliveries — subject to the cached-section limitation above.
