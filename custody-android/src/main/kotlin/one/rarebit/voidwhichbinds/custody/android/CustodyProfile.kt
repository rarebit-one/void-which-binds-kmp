package one.rarebit.voidwhichbinds.custody.android

/**
 * The four device-local names that make an installed relying-party app's enrolment THIS phone's:
 * where its state lives under `filesDir`, the alias of its hardware-sealed signing key, the
 * AndroidKeyStore alias prefix of its sealed secrets, and the URI scheme Cruciform hands it a
 * pairing invite on.
 *
 * Every one is load-bearing on phones already enrolled: change any and the app opens to an
 * unprovisioned device (a new sealed seed, an unreadable X25519 key, no admission) and has to pair
 * in again, while the old member lingers on the identity. So each app names its profile
 * EXPLICITLY ([HEYARR], [MNEMOSYNE]) and the values are pinned by tests; nothing is derived from
 * the package name or applicationId, which an app may rename without meaning to move its keys.
 *
 * The scheme must also match the app's manifest `<intent-filter>` and its
 * `one.rarebit.voidwhichbinds.rp.pair_scheme` metadata (how Cruciform learns where to send the
 * invite); those stay in the app's manifest, and each app pins them to its profile in its own tests.
 */
class CustodyProfile(
    /** A short label for logs and test names; not stored anywhere. */
    val name: String,
    /** The app-owned gen2 state dir under `filesDir` (void-which-binds-go ADR-0022). */
    val stateDir: String,
    /**
     * The signing key's alias in the root library's `DeviceKeyStore`, which keeps its sealed seed
     * at `filesDir/void-which-binds/<alias>.key` under the keystore alias
     * `void-which-binds.wrap.<alias>`. The `.authorising` suffix is the library's convention for
     * a long user-auth window ([DeviceKeyring.USER_AUTH_VALIDITY_SECONDS]).
     */
    val deviceAlias: String,
    /** The AndroidKeyStore alias prefix of a [SealedSecretStore] wrapping key: `<prefix><name>`. */
    val secretWrapPrefix: String,
    /** The scheme of `<scheme>://pair?invite=…` and `<scheme>://pair-done?…` ([PairDeepLink]). */
    val pairScheme: String,
    /** How the app is named in a message that tells the user which Cruciform button to press. */
    val appLabel: String,
) {
    init {
        require(name.isNotBlank()) { "a custody profile needs a name" }
        require(isFileName(stateDir)) { "stateDir must be one directory name: '$stateDir'" }
        require(isFileName(deviceAlias)) { "deviceAlias must be a file-name-safe alias" }
        require(secretWrapPrefix.isNotBlank()) { "secretWrapPrefix must not be blank" }
        require(pairScheme.isNotBlank() && pairScheme.all(::isSchemeChar)) { "not a URI scheme: '$pairScheme'" }
    }

    override fun toString(): String = "CustodyProfile($name)"

    companion object {
        /**
         * heyarr's Android app (`heyarr-kmp` androidApp). The `.authorising` alias is the 1-hour
         * window key heyarr-core#444 moved to; the original `heyarr-device` alias and the gen1
         * `heyarr-device/` dir and `heyarr.device.wrap.` prefix are never read (ADR-0022).
         */
        val HEYARR = CustodyProfile(
            name = "heyarr",
            stateDir = "heyarr-device.vwb",
            deviceAlias = "heyarr-device.authorising",
            secretWrapPrefix = "heyarr.device.vwb.wrap.",
            pairScheme = "heyarr-mobile",
            appLabel = "heyarr",
        )

        /** Mnemosyne's Android app (`mnemosyne-kmp` androidApp): gen2-only from its first build. */
        val MNEMOSYNE = CustodyProfile(
            name = "mnemosyne",
            stateDir = "mnemosyne-device.vwb",
            deviceAlias = "mnemosyne-device.authorising",
            secretWrapPrefix = "mnemosyne.device.vwb.wrap.",
            pairScheme = "mnemosyne",
            appLabel = "Mnemosyne",
        )
    }
}

// RFC 3986 scheme characters, ASCII only (the leading-letter rule is the manifest's to enforce).
// Top-level, so it is initialised before the companion's profiles are constructed.
private val SCHEME_CHARS = (('a'..'z') + ('A'..'Z') + ('0'..'9') + listOf('+', '-', '.')).toSet()

private fun isSchemeChar(c: Char): Boolean = c in SCHEME_CHARS

// One path segment: not `.` or `..` (which would put state in or above filesDir), no separator or
// control character.
private fun isFileName(s: String): Boolean =
    s.isNotBlank() && s != "." && s != ".." && '/' !in s && s.none { it.isISOControl() }
