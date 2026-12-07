# `:custody-android` — shared Android device custody for relying-party apps

Published as **`one.rarebit.voidwhichbinds:void-which-binds-custody-android`** (GitHub Packages,
same registry as `void-which-binds-client`), cut by the same `v*` tag and at the same version as
the client. It depends on `void-which-binds-client` at that version, so an app takes one version
for both.

It is the device custody that heyarr's and Mnemosyne's Android apps each carried a copy of (#156):

| Class | What it is |
|-------|------------|
| `CustodyProfile` | The four device-local names that make an app's enrolment this phone's. Named, explicit: `CustodyProfile.HEYARR`, `CustodyProfile.MNEMOSYNE`. |
| `DeviceKeyring` | The device's Ed25519 signing key (the client's hardware `DeviceKeyStore`), the X25519 key sealed at rest (AES-GCM in the AndroidKeyStore, StrongBox else TEE), and the admission + membership replica on disk. The only way into custody state. |
| `CustodyLostException` | What every keyring call that needs a key throws when it cannot be used: a `reason`, and whether to retry or offer a reset. |
| `BiometricGate` / `AndroidBiometricGate` | The user-presence prompt the keystore asks for. |
| `SpaceCrypto` / `DeviceEncKey` / `KeyringDeviceEncKey` | The space-key crypto seam over the client's `VoidbindEncryption`. |
| `PairDeepLink` / `PairInvite` / `CruciformPairCallback` | The Cruciform same-phone pairing URIs: `<scheme>://pair…` in, `cruciform://pair-joined` out. |

What stays in each app: enrolment controllers and pairing state machines, foreground services,
HTTP transports, UI, the manifest, and the space-fold orchestrator (`SpaceSession`), whose two
copies differ on the wire (see "Not shared" below).

## The identity invariant

Each value below is what the app's enrolled phones already hold. Change one and an updated app
opens to an unprovisioned device and must pair in again, leaving the old member on the identity.
`CustodyProfileTest` pins them; the installed-layout tests open files written with these literal
paths; the on-device `InstalledSecretTest` unseals a secret sealed under these aliases.

| | heyarr | Mnemosyne |
|---|---|---|
| State dir (under `Context.filesDir`) | `heyarr-device.vwb` | `mnemosyne-device.vwb` |
| Signing-key alias | `heyarr-device.authorising` | `mnemosyne-device.authorising` |
| Secret-wrap alias prefix | `heyarr.device.vwb.wrap.` | `mnemosyne.device.vwb.wrap.` |
| Pairing scheme | `heyarr-mobile` | `mnemosyne` |

The client library adds its own, unchanged since 0.11.0: the sealed seed at
`filesDir/void-which-binds/<alias>.key` under the keystore alias `void-which-binds.wrap.<alias>`.
`Context.filesDir` is the app's, so the `applicationId` must not change either.

The app keeps its manifest `<intent-filter>` for the scheme and its
`one.rarebit.voidwhichbinds.rp.pair_scheme` metadata, and pins both to its profile in its own
tests: the library cannot see an app's manifest.

## Using it

```kotlin
// app/build.gradle.kts
implementation("one.rarebit.voidwhichbinds:void-which-binds-custody-android:<version>")

// The app's own profile, never derived from the package name.
val keyring = DeviceKeyring(context, AndroidBiometricGate(activity), CustodyProfile.HEYARR)
when (val link = PairDeepLink.route(CustodyProfile.HEYARR, intent.action, intent.dataString)) { … }
```

The public API is listed in [`api/public-api.txt`](api/public-api.txt), which `PublicApiTest`
checks, so a change to it shows up in review.

## Custody fails closed

A device key is minted only on a **fresh install**, decided from what the filesystem says is
absent (a stat that fails is never "absent"): the signing key when there is no sealed seed and no
admission, the X25519 key when there is no sealed secret, no stored public key and no admission
(and the signing key is not itself lost). A first provisioning never replaces a file. When an
app's state is on the phone but a key cannot be used, every call that needs it throws
`CustodyLostException`, and nothing on disk or in the keystore changes.

**Retry or reset:** `e.retryable` (the same as `e.reason.retryable`) says which.

| `reason` | Retryable | What is on the phone |
|---|---|---|
| `SIGNING_KEY_UNAVAILABLE` | yes | The signing key could not be read or used right now (an I/O or keystore error, a stat that could not answer, a keystore failure not known to be permanent, or no secure lock screen when the key is first made). |
| `ENCRYPTION_KEY_UNAVAILABLE` | yes | The same for the X25519 key. |
| `STATE_UNAVAILABLE` | yes | The admission, replica or recovery recipient could not be read or checked right now, including on a platform that cannot verify Ed25519 at all. |
| `SIGNING_KEY_MISSING` | no | An admission, but no sealed signing key. |
| `SIGNING_WRAP_KEY_MISSING` | no | The sealed signing key, but not its keystore wrapping key: app data restored onto another phone, a wiped keystore, or a removed lock screen (keystore2 deletes auth-bound keys then). |
| `SIGNING_KEY_CORRUPT` | no | A sealed signing key file that is not a sealed key. |
| `SIGNING_KEY_UNDECRYPTABLE` | no | The keystore refuses the sealed signing key for good when signing: `KeyPermanentlyInvalidatedException`, a keystore `ERROR_KEY_CORRUPTED`, or a failed GCM tag. A plain "Keystore operation failed" is retryable, not this. |
| `ENCRYPTION_KEY_MISSING` | no | The X25519 public key or an admission, but no sealed secret. |
| `ENCRYPTION_WRAP_KEY_MISSING` | no | The sealed X25519 key, but not its wrapping key. |
| `ENCRYPTION_KEY_CORRUPT` | no | A sealed X25519 key file that is not a frame. |
| `ENCRYPTION_KEY_UNDECRYPTABLE` | no | The keystore refuses the sealed X25519 key for good: a failed GCM tag (a tampered frame, a wrapping key that does not match), `KeyPermanentlyInvalidatedException`, or `ERROR_KEY_CORRUPTED`. |
| `ENCRYPTION_KEY_MISMATCH` | no | A stored X25519 public key that is not the sealed private key's. |

`peek()`, `info()`, `encryptionKey()`, `identity()` and its signer, `certToken()`,
`userId()`, `knownOps()`, `saveOps()`, `saveAdmission()` and `recoveryRecipient()` can all throw
it. Match on `reason` with an `else` branch, or on `retryable`: a later release may add a reason.

- **Retryable:** nothing is known to be lost (an I/O error, a busy or failing secure element, a
  locked phone, a keystore that answered "operation failed"). Retry later (the app may say "can't
  reach this phone's device key right now"). Do not offer a reset for it: a reset would destroy a
  device that may be healthy.
  - **The bounded way out:** if the same retryable failure persists across at least 3 app starts
    and for longer than 24 hours, the app may offer an advanced "reset this device" option, behind
    an explicit confirmation that the device will have to pair in again. Never reset automatically.
  - Some permanent keystore states are only reported as retryable, because the platform's public
    API cannot tell them from a busy one: a corrupt KeyMint key blob arrives as the same flagless
    `ERROR_KEYMINT_FAILURE` as "too many operations". The bounded way out is how such a device
    recovers.
  - A keystore that keeps demanding authentication after a successful prompt (a persistent
    "locked" or "not authenticated") surfaces as `AuthenticationRequiredException`, not as this
    exception, so the way out above does not count it. Keystore2 deletes such keys instead, so it
    is not expected; if an app sees it persist, the same bounded, confirmed reset applies.
- **Not retryable:** tell the user this phone's device key is gone and offer to set the device up
  again. Only on their choice call **`DeviceKeyring.resetCustody()`**, the one call that deletes or
  replaces a key. It removes both sealed keys with their wrapping keys, then the admission, the
  replica and the recovery recipient, and the next `info()` provisions a new device to pair in.
  It throws `IOException` if something could not be removed: the admission goes last, so the phone
  still reads as lost, and calling it again finishes the job. Rebuild anything built from the old
  keys (a `KeyringDeviceEncKey`, a `DeviceIdentity`). The identity keeps listing the old device
  until a member removes it.

A stored admission counts (`certToken()`, `knownOps()`, `DeviceKeyInfo.isEnrolled`) only while it
verifies as an add of this device's current signing and encryption keys. A truncated file, or an op
for other keys, reads as not enrolled and is left on disk.

Key creation and every state write hold one lock per `filesDir` within the process, never while a
biometric prompt is showing; the stored X25519 public key is checked against the private key on
load; and every file is written atomically (a synced temp file renamed into place).

### Keep custody out of backups

The keystore keys never leave the phone, so restoring `<stateDir>/` or `void-which-binds/` onto
another phone can only surface as `SIGNING_WRAP_KEY_MISSING` / `ENCRYPTION_WRAP_KEY_MISSING`. An app
MUST exclude both from cloud backup and device-to-device transfer, with explicit rules:

- **Android 12+:** `android:dataExtractionRules`, excluding both under `<cloud-backup>` **and**
  `<device-transfer>`.
- **Android 11 and below:** `android:fullBackupContent`, with the same excludes.

`android:allowBackup="false"` is not enough on its own. From Android 12 it no longer stops
device-to-device transfer reliably (on some devices the transfer still copies app data), so an app
that sets it still needs the `<device-transfer>` excludes. Exclude any file the app keeps about
custody too (a failure log, say), for the same reason:

```xml
<!-- res/xml/data_extraction_rules.xml; "example-device.vwb" stands for the CustodyProfile's stateDir -->
<data-extraction-rules>
    <cloud-backup>
        <exclude domain="file" path="example-device.vwb" />
        <exclude domain="file" path="void-which-binds" />
    </cloud-backup>
    <device-transfer>
        <exclude domain="file" path="example-device.vwb" />
        <exclude domain="file" path="void-which-binds" />
    </device-transfer>
</data-extraction-rules>
```

### Threat notes

The X25519 key's wrapping key is not user-authentication-gated and does not require an unlocked
device: background work (a backup worker unwrapping a space key) must open it while the phone is
locked. So any code running in the app's process can unseal it, and the confidentiality of every
space wrapped to the device rests on the app sandbox as well as the keystore. The wrapping keys on
installed phones were created this way and cannot be changed in place.

## Release and cutover order

1. Merge the library PR. The `test` workflow's `custody-android` and `custody-android-device`
   jobs must be green, beside the existing jobs.
2. Tag `v<version>` on main (the owner's call). `publish.yml` re-runs the tests, checks the
   publication (`scripts/check-custody-publication.sh`: the custody POM names the client at the
   same version) and publishes both artifacts.
3. In each app, take the published artifact: its PR deletes the app's custody copy, bumps
   `void-which-binds-client` to the same version and changes no identity value. Merge only once
   that PR's CI is green against the published artifact: unit tests, instrumented tests where
   the app has them, the APK, and the app's desktop/daemon jobs.
4. Ship each app's next release as usual. Nothing on the phone moves, so there is no migration
   step and no ordering between the two apps.

## Rollback for already-enrolled phones

The library reads and writes exactly the files and aliases the apps' own copies did, so state is
interchangeable in both directions:

- **An app release built on the library misbehaves:** revert the app's switch-over PR and ship
  that build with a HIGHER versionCode (Android refuses a downgrade). It reads the same state,
  so enrolled phones stay enrolled.
- **A library release misbehaves:** pin the app back to the previous library version, or revert
  to the app copy as above. Do not "fix" a profile value in a patch release: a changed value is a
  re-enrolment, not a fix.
- If an enrolled phone does come up unprovisioned after an update, a profile value or the
  `applicationId` has moved: restore it rather than asking users to re-pair, because the old state
  is still on the phone.

## Not shared: `SpaceSession`

The two apps' space-fold orchestrators differ on the wire, so neither app's copy is moved here:
heyarr's pushes a change through its own personal-state client WITHOUT a key epoch and folds four
fixed string-typed CRDTs; Mnemosyne's is generic over a byte-typed `Kind`, sits on spaces-kmp's
`VaultSpaceClient` and pushes WITH the write key's epoch. Converging them changes what heyarr
sends, and it would make this protocol library depend on spaces-kmp. Its natural home is
spaces-kmp, once heyarr's personal state moves onto `VaultSpaceClient`.
