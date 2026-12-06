# `:custody-android` — shared Android device custody for relying-party apps

Published as **`one.rarebit.voidwhichbinds:void-which-binds-custody-android`** (GitHub Packages,
same registry as `void-which-binds-client`), cut by the same `v*` tag and at the same version as
the client. It depends on `void-which-binds-client` at that version, so an app takes one version
for both.

It is the device custody that heyarr's and Mnemosyne's Android apps each carried a copy of (#156):

| Class | What it is |
|-------|------------|
| `CustodyProfile` | The four device-local names that make an app's enrolment this phone's. Named, explicit: `CustodyProfile.HEYARR`, `CustodyProfile.MNEMOSYNE`. |
| `DeviceKeyring` | The device's Ed25519 signing key (the client's hardware `DeviceKeyStore`), the sealed X25519 key, and the admission + membership replica on disk. |
| `SealedSecretStore` | AES-GCM at-rest sealing of the X25519 private key in the AndroidKeyStore (StrongBox, else TEE). |
| `DeviceStateFiles` | The gen2 on-disk layout under `filesDir` (pure `java.io`). |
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
