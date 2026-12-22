# Cooperative trusted release publication (source-only contract)

No bootstrap, installation, publication, account creation or service operation is
performed by these source artifacts. Deployment remains separately authorized.

## Fixed control state

Before starting broker or publisher, an authorized offline bootstrap provisions
`/etc/5gpn/writer-release`, root:root 0750 under non-writable root-owned no-ACL
ancestors, with these **persistent** root:root 0640 regular single-link files:

- `publication.lock`: empty; never unlink, replace, truncate or restore while any
  participant may run. This is a different lock from the managed config lock.
- `active.json`: canonical compact JSON (no trailing newline), exactly the
  `configwriter.ReleaseState` encoding. Example schema only:
  `{"version":1,"dialect":"REVIEWED","core_sha256":"64-lowercase-hex","asset_catalog":"64-lowercase-hex","asset_generation":"UNIQUE"}`.

No startup auto-creation or recovery. Broker build-time pins must match all active
fields. Broker pins directory, lock and active-state inodes; same-byte inode
replacement invalidates that lifetime. Do not bind-mount the active file alone:
atomic state replacement must remain visible through the control directory.
Broker unit exposes the directory read-only; publisher is a separate authorized
root process, not the service identity, daemon RPC, CLI option or config parser.

## Mandatory publisher protocol

Reuse `AcquireReleasePublication(ctx, expected)` to take the fixed persistent
lock exclusively. There is deliberately no new publisher executable, RPC or
caller-selected path. Root caller supplies independently authenticated release
metadata, never values forwarded from daemon requests. This API is coordination,
not origin authentication, package verification, rollback management or install.

1. Stop/quiesce any nonparticipating release/resource publisher or runtime cache
   refresher first. Every authority-changing resource update must participate.
2. Acquire the exclusive lease **before changing any runtime, worker image or
   asset resource**. Do not acquire the config transaction lock first. Global
   order is release lease, then config lock; publishers must obey the same order.
3. Verify origin and stage/freeze the reviewed release; make all actual resource
   changes and required durability operations while exclusive lock is held.
4. Call `Publish(ctx, next)` to atomically replace and fsync active metadata.
   Generation must differ and must never be reused (global anti-rollback/unique
   generation provenance remains publisher responsibility). Retain the lease
   until all release changes are complete, then Close. No auto-unlock finalizer.
5. A failure before successful state publication requires restoring old resources
   before unlock, or keeping broker stopped. Any post-rename error is uncertain;
   inspect/reconcile offline rather than blindly rolling back or resuming.
6. Start a newly built matching broker after coordinated publication. Running
   broker never adopts a new generation; its following requests fail closed.

Broker takes shared generation lease before its config lock and retains it
through exact worker validation, pre-rename checks, rename, directory fsync and
readback. Read-only check and preview also lease their validation lifetimes.
Account admission checks additionally observe release state with a bounded wait.
An exclusive publisher cannot rotate participating resources mid-transaction.
Metadata, directory and lock inode/content checks reject observed bypasses.

## Publication errors and cancellation

A returned error, including context cancellation, does **not** mean publication
was not attempted. Before `active.json` rename the previous metadata remains;
after rename the next metadata may already be visible even if directory fsync,
readback or a subsequent check has not completed. A successful metadata readback
is not evidence that all external resources were installed durably.

`Publish` does not release its exclusive lease on failure. The trusted caller
must retain it while inspecting/reconciling the exact metadata and resources, or
keep every broker stopped under an external maintenance fence before Close. Do
not blindly retry `Publish`, roll resources back, restore the lock inode or resume
an old broker from an error alone. A post-rename failed lease deliberately keeps
its old expected-state/inode pin: it cannot silently adopt the uncertain update.
A newly admitted broker must have matching independently authenticated pins.

Disposable tests inject failure/cancellation at staged fsync, before rename,
after rename, directory fsync and readback. They assert lease retention, old/new
metadata boundaries, unchanged configuration bytes, no staging-file leak, and
old-broker rejection. These are interruption tests, not simulated power-loss,
real filesystem fsync-failure or end-to-end resource-publication proofs.

## Limits

This is stronger than immutable startup pins **only under publisher cooperation**.
Arbitrary root can replace control state/locks/resources immediately after a
check, mutate hidden assets, change namespaces, or ignore flock. Such bypass is
not atomic/fenced by metadata checks. Account administration still lacks a shared
coordination protocol and retains its documented observed-change race. Existing
unmigrated installers/cache publishers, runtime consumer release provenance,
worker sandbox proof and complete semantic validation remain deployment gates.
