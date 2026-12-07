package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import one.rarebit.voidwhichbinds.AuthenticationRequiredException
import one.rarebit.voidwhichbinds.DeviceIdentity
import one.rarebit.voidwhichbinds.DeviceKeyStore
import one.rarebit.voidwhichbinds.DeviceKeyStoreException
import one.rarebit.voidwhichbinds.KeyRef
import one.rarebit.voidwhichbinds.MembershipOp
import one.rarebit.voidwhichbinds.VoidbindAndroid
import one.rarebit.voidwhichbinds.custody.android.CustodyLostException.Reason
import one.rarebit.voidwhichbinds.net.Admission
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.security.GeneralSecurityException
import java.security.ProviderException

/** The honest hardware tier of the device signing key's wrapping key (never over-stated). */
enum class KeyTier { STRONGBOX, TEE, SOFTWARE }

/**
 * What this device holds, for the enrol screen and the read-only banner. A plain class (not a data
 * class), so fields can be added without breaking binary compatibility; [toString] leaves out the
 * credential token and the replica.
 */
class DeviceKeyInfo(
    /** `ed25519:<hex>` — the key an operator names to authorise this device. */
    val deviceKey: String,
    /** `x25519:<hex>` — the encryption key a pairing add op binds as `denc`. */
    val deviceEncKey: String,
    val tier: KeyTier,
    /**
     * This device's **admitting op** — the membership op (ADR-0005) that added it, presented as the
     * credential token in the `Device` scheme. A v1/v2 cert from an earlier pairing IS a genesis
     * add and is kept as-is.
     */
    val certToken: String?,
    /** The identity (`ed25519:<hex>`, the genesis key) the admitting op belongs to. */
    val userId: String? = null,
    /** The membership ops this device knows — its replica (the admission's `ops`, plus what the node served). */
    val knownOps: List<String> = emptyList(),
) {
    val isEnrolled: Boolean get() = certToken != null

    override fun equals(other: Any?): Boolean = other is DeviceKeyInfo &&
        deviceKey == other.deviceKey && deviceEncKey == other.deviceEncKey && tier == other.tier &&
        certToken == other.certToken && userId == other.userId && knownOps == other.knownOps

    override fun hashCode(): Int = listOf(deviceKey, deviceEncKey, tier, certToken, userId, knownOps).hashCode()

    override fun toString(): String = "DeviceKeyInfo(deviceKey=$deviceKey, deviceEncKey=$deviceEncKey, tier=$tier, " +
        "enrolled=$isEnrolled, userId=$userId)"
}

/**
 * This phone's Void-Which-Binds device keys for one relying-party app ([profile]), persisted
 * **sealed** (ADR-0001):
 *
 *  - the **Ed25519 signing key** lives in the root library's hardware [DeviceKeyStore] — a software
 *    seed sealed by a non-extractable, user-auth-gated AES-GCM key in the AndroidKeyStore
 *    (StrongBox where present, TEE otherwise). Generated on first run and never exported; every
 *    possession proof is signed through it.
 *  - the **X25519 encryption key** (which no secure element can hold) is sealed at rest by
 *    [SealedSecretStore]; its public half is stored plain. It is what unseals an admission
 *    delivered over the pairing relay, and what unwraps a space key.
 *  - the **admission** (ADR-0005): the public, member-signed **add op** that admitted this device
 *    (the credential token) and the **ops** that authorise it (this device's replica of the
 *    identity's membership log), both stored plain once pairing completes. The replica grows as
 *    the node serves more ops (`GET /membership/{usr}`), which is how the device learns it was
 *    removed.
 *
 * Each app is its own relying party (heyarr ADR-0107): its keyring is app-private key material
 * under its own [CustodyProfile], and an enrolment with one app does not enrol another.
 *
 * **Custody fails closed.** A key is provisioned only on a fresh install, decided from what the
 * filesystem says is absent (a failed stat is never "absent"): the signing key when there is no
 * sealed seed and no admission, the X25519 key when there is no sealed secret, no public key and no
 * admission (and the signing key is not itself lost). A first provisioning never replaces a file.
 * Any other state whose key cannot be used makes every call that needs it throw
 * [CustodyLostException] and change nothing: [CustodyLostException.retryable] tells a temporary
 * read failure (retry, never reset) from a real loss. [resetCustody] is the only path that deletes
 * or replaces a key. Key creation and every state write hold one lock per `filesDir`, never across
 * a biometric prompt, and a stored admission counts only while it binds this device's current keys
 * ([certToken]).
 *
 * The app MUST keep `<stateDir>/` and `void-which-binds/` out of cloud backup and device-to-device
 * transfer: the keystore keys never travel, so restored files can only surface as custody lost.
 *
 * Keystore calls that need a fresh user authentication (first provisioning, and every signature)
 * go through the [BiometricGate]; run this off the main thread.
 */
@Suppress("TooManyFunctions") // One small accessor per piece of device state the apps read.
class DeviceKeyring internal constructor(
    context: Context,
    private val gate: BiometricGate,
    val profile: CustodyProfile,
    private val signing: SigningKeys,
    wrapKeys: WrapKeys,
    private val platformVerifiesEd25519: () -> Boolean = Ed25519Check::platformVerifies,
) {
    constructor(context: Context, gate: BiometricGate, profile: CustodyProfile) :
        this(context, gate, profile, SigningKeys.Android, WrapKeys.Android)

    private val app = context.applicationContext
    private val secrets = SealedSecretStore(app, profile, wrapKeys)

    init {
        VoidbindAndroid.init(app)
    }

    // The on-disk layout, gen2 namespace only (ADR-0022): see [DeviceStateFiles].
    private val files = DeviceStateFiles(app.filesDir, profile)
    private val custody = ProfileCustody.of(app.filesDir, profile)
    private val alias get() = profile.deviceAlias

    /**
     * True once the sealed signing key's file exists on this phone (no prompt, no keystore call).
     * A quick probe only: a stat that fails reads false here, and nothing decides custody from it.
     */
    fun isProvisioned(): Boolean = files.isProvisioned()

    /**
     * The device info WITHOUT provisioning a signing key and without a prompt: null on a fresh
     * install. Opening sealed keys needs no user presence (only signing and first creation do), so
     * this is safe at start-up. Not read-only: when the signing key exists but no X25519 key was
     * ever made, it makes one (no prompt), as [info] would. Throws [CustodyLostException].
     */
    fun peek(): DeviceKeyInfo? = custody.locked {
        if (isFreshForSigning()) null else snapshot(openSigningKey(), encryptionKey())
    }

    /**
     * Open (or on a fresh install, provision) the signing key. May prompt for user presence; the
     * prompt is shown with no custody lock held, so other threads' custody calls carry on while it
     * waits. Throws [CustodyLostException] rather than provisioning over a key it cannot open.
     * Internal: the [DeviceKeyStore] it returns signs without the keyring's failure classification,
     * so apps sign through [identity], whose signer names every failure.
     *
     * Provisioned with a **1-hour** user-authentication window ([USER_AUTH_VALIDITY_SECONDS], the
     * root library's `setUserAuthenticationParameters` timeout): one biometric authorises this key
     * to sign silently for the next hour, so the app mints short possession proofs and re-mints per
     * request/batch without a fingerprint every couple of minutes (the cadence heyarr-core#444
     * restored). The window is baked in at creation and cannot be changed on an existing key: a
     * different window means a new alias, a new public key and a re-enrolment. A relying-party app
     * never signs an *authorising* act (it is only ever the joining device in a pairing, mints
     * possession proofs, and enrols), so no separate strict-window alias is needed.
     */
    internal fun keyStore(): DeviceKeyStore =
        // The gate catches the keystore's demand for authentication outside the lock, prompts,
        // and retries; the retry takes the lock again and re-decides from what is on disk.
        gate.gated("Set up this device", "Confirm it's you to create the device key") {
            custody.locked { if (isFreshForSigning()) createSigningKey() else openSigningKey() }
        }

    /**
     * The sealed X25519 keypair, generated on a fresh install and opened ever after. The public
     * half is recomputed from the sealed private key and must match the stored copy; a stored copy
     * that is missing (a crash between the two writes) is written back. Throws
     * [CustodyLostException] when the key cannot be used.
     */
    fun encryptionKey(): DeviceIdentity.EncryptionKey = custody.locked {
        val priv = secrets.unseal(ENC_SECRET) ?: return@locked provisionEncryptionKey()
        val key = DeviceIdentity.encryptionKeyOf(priv)
        val pubFile = files.encPubFile()
        if (files.encPubStored()) {
            val stored = try {
                pubFile.readBytes()
            } catch (e: IOException) {
                throw CustodyLostException(Reason.ENCRYPTION_KEY_UNAVAILABLE, "cannot read ${pubFile.name}", e)
            }
            if (!stored.contentEquals(key.publicKey)) {
                throw CustodyLostException(
                    Reason.ENCRYPTION_KEY_MISMATCH,
                    "${pubFile.name} is not the sealed private key's public key",
                )
            }
        } else {
            writeOrRetry { files.saveNewEncPub(key.publicKey) }
        }
        key
    }

    /**
     * The full device identity: hardware signer + enc keypair, both opened under one lock. Its
     * signer prompts through the gate when the window has lapsed, and maps a key the keystore
     * refuses to [CustodyLostException]. Rebuild it after [resetCustody].
     */
    fun identity(): DeviceIdentity = withProvisionedKeys { ks, enc ->
        DeviceIdentity(ks.publicKey().bytes, enc.publicKey, enc.privateKey) { message ->
            gate.gated("Sign with device key", "Confirm it's you to prove possession") { sign(ks, message) }
        }
    }

    /** The honest tier of the wrapping key backing the signing key. */
    internal fun tier(ks: DeviceKeyStore): KeyTier = signing.tier(ks)

    /**
     * This device's admitting op (the credential token), once paired in: the stored op, but only
     * while it verifies as an add of THIS device's current signing and encryption keys. A truncated
     * file, an op for another device, or an admission for keys this phone no longer holds reads as
     * not enrolled (null); the file is left where it is. Throws [CustodyLostException] when an
     * admission is stored but the keys it should be checked against cannot be used.
     */
    fun certToken(): String? = custody.locked { admission()?.token }

    /** The identity the admitting op claims (`ed25519:<hex>`), or null when not enrolled. */
    fun userId(): String? = custody.locked { admission()?.op?.user }

    /**
     * The membership ops this device knows, in hash order, while it is enrolled ([certToken]);
     * empty otherwise, as [DeviceKeyInfo.knownOps] is. Always includes the admitting op itself,
     * so a replica written by an older build (cert only) still presents.
     */
    fun knownOps(): List<String> = custody.locked {
        admission()?.let { files.knownOps(own = it.token) } ?: emptyList()
    }

    /** Replace the replica (merged with the admitting op so it can never be dropped). */
    fun saveOps(ops: List<String>) = custody.locked { files.saveOps(ops, own = certToken()) }

    /**
     * Persist a delivered [Admission] after checking its op names THIS device's keys — an op for
     * another device would be refused by the server anyway, but storing it would wedge the app
     * into a Device credential that never works. Both halves are kept: [Admission.op] is the
     * credential token, [Admission.ops] the replica.
     */
    fun saveAdmission(admission: Admission) = custody.locked {
        val parsed = MembershipOp.verify(admission.op)
        val keys = checkNotNull(publicKeys()) { "this device holds no keys to admit" }
        require(parsed.kind == MembershipOp.Kind.ADD) { "admission is a ${parsed.kind.wire}, not an add" }
        require(parsed.device == keys.deviceKey) { "admission binds a different device key" }
        require(parsed.deviceEnc == keys.deviceEncKey) { "admission binds a different encryption key" }
        files.saveCert(admission.op)
        files.saveOps(admission.ops, own = admission.op)
    }

    /**
     * The identity's recovery encryption **public** key (`x25519:<hex>`), persisted PLAIN from the
     * enrolment response, or null if none was provisioned. It is a recipient a new space is also
     * wrapped for, so state survives losing every device; a public key only — no secret here.
     */
    fun recoveryRecipient(): String? = files.recovery()

    /** Persist the recovery encryption public key delivered by enrolment (a blank value clears it). */
    fun saveRecoveryRecipient(key: String) = custody.locked {
        val trimmed = key.trim()
        if (trimmed.isEmpty()) files.recoveryFile().delete() else files.saveRecovery(trimmed)
        Unit
    }

    /** Forget the admission (the keys stay — re-pairing re-uses them). */
    fun clearCert() = custody.locked {
        files.certFile().delete()
        files.opsFile().delete()
        files.recoveryFile().delete()
        Unit
    }

    /**
     * Deliberately discard this app's device custody on this phone, so it can pair in afresh: the
     * sealed X25519 key and its wrapping key, the sealed signing key and its wrapping key, then the
     * admission, the replica and the recovery recipient. The next [info] or [keyStore] provisions a
     * new device with new public keys.
     *
     * This is the ONLY path that deletes or replaces a device key, and it cannot be undone: call it
     * only when the user chooses to re-enrol after a [CustodyLostException] that is not
     * [CustodyLostException.retryable]. The identity still lists the old device until a member
     * removes it. Objects built from the old keys (a [KeyringDeviceEncKey], a [DeviceIdentity], a
     * [DeviceKeyStore]) keep them: rebuild them after a reset.
     *
     * Throws [IOException] when something could not be removed. What was removed stays removed, the
     * admission goes last (so an interrupted reset still reads as custody lost, never as a healthy
     * device), and calling it again finishes the job.
     */
    @Suppress("TooGenericExceptionCaught") // Every step is attempted; the failures are reported together.
    fun resetCustody() = custody.locked {
        custody.opened = null
        val failures = mutableListOf<Exception>()
        fun attempt(step: () -> Unit) = try {
            step()
        } catch (e: Exception) {
            failures += e
        }
        attempt { secrets.delete(ENC_SECRET) }
        attempt { deleteFile(files.encPubFile()) }
        attempt { signing.delete(alias) }
        files.strayTempFiles().forEach { attempt { deleteFile(it) } }
        if (failures.isEmpty()) {
            // The admission goes last of all, so an interrupted reset never leaves a stale recovery
            // recipient or replica beside a fresh install.
            for (f in listOf(files.recoveryFile(), files.opsFile(), files.certFile())) attempt { deleteFile(f) }
        }
        if (failures.isNotEmpty()) {
            throw IOException(
                "custody reset incomplete; call resetCustody() again: " +
                    failures.joinToString { it.message ?: it.javaClass.simpleName },
                failures.first(),
            )
        }
    }

    /** Snapshot for the UI. Provisions the keys on a fresh install; any prompt is shown outside the lock. */
    fun info(): DeviceKeyInfo = withProvisionedKeys { ks, enc -> snapshot(ks, enc) }

    /**
     * Provision on a fresh install (any prompt outside the lock), then open both keys under one
     * lock and run [block]. The open re-decides from disk: a [resetCustody] that lands in between
     * leaves a fresh install, which is provisioned again rather than reported as a missing key.
     */
    private inline fun <T> withProvisionedKeys(block: (DeviceKeyStore, DeviceIdentity.EncryptionKey) -> T): T {
        repeat(PROVISION_ATTEMPTS) {
            keyStore()
            custody.locked { if (!isFreshForSigning()) return block(openSigningKey(), encryptionKey()) }
        }
        throw CustodyLostException(Reason.SIGNING_KEY_UNAVAILABLE, "custody kept being reset while it was opened")
    }

    /** A fresh install as far as the signing key goes: no sealed seed and no admission to bind it. */
    private fun isFreshForSigning(): Boolean =
        signing.custody(alias) == DeviceKeyStore.Custody.NONE && !files.admissionStored()

    /** Provision the signing key on a fresh install; a seed that appears meanwhile is retryable. */
    private fun createSigningKey(): DeviceKeyStore = try {
        signing.create(alias, USER_AUTH_VALIDITY_SECONDS)
    } catch (e: AuthenticationRequiredException) {
        throw e
    } catch (e: DeviceKeyStoreException) {
        throw CustodyLostException(Reason.SIGNING_KEY_UNAVAILABLE, "a new signing key could not be written", e)
    } catch (e: GeneralSecurityException) {
        throw CustodyLostException(Reason.SIGNING_KEY_UNAVAILABLE, "the keystore could not create a signing key", e)
    } catch (e: ProviderException) {
        throw CustodyLostException(Reason.SIGNING_KEY_UNAVAILABLE, "the keystore could not create a signing key", e)
    } catch (e: IllegalStateException) {
        // What some releases throw for an auth-bound key when no secure lock screen is set.
        throw CustodyLostException(
            Reason.SIGNING_KEY_UNAVAILABLE,
            "the keystore could not create a signing key (is a secure lock screen set?)",
            e,
        )
    }

    private fun openSigningKey(): DeviceKeyStore = signingStateOrNull(signing.custody(alias))?.let { throw it }
        ?: try {
            signing.open(alias)
        } catch (e: DeviceKeyStoreException) {
            throw CustodyLostException(Reason.SIGNING_KEY_UNAVAILABLE, "the signing key could not be opened", e)
        }

    /** The loss a signing [state] means, or null when it is [DeviceKeyStore.Custody.PRESENT]. */
    private fun signingStateOrNull(state: DeviceKeyStore.Custody, cause: Throwable? = null): CustodyLostException? =
        when (state) {
            DeviceKeyStore.Custody.PRESENT -> null

            DeviceKeyStore.Custody.NONE -> if (files.admissionStored()) {
                CustodyLostException(
                    Reason.SIGNING_KEY_MISSING,
                    "an admission is stored, but there is no sealed signing key",
                    cause,
                )
            } else {
                // No key and nothing binding one: a reset (or a first run) is in progress.
                CustodyLostException(
                    Reason.SIGNING_KEY_UNAVAILABLE,
                    "there is no signing key (custody was reset, or is being set up): rebuild the identity and retry",
                    cause,
                )
            }

            DeviceKeyStore.Custody.WRAP_KEY_MISSING -> CustodyLostException(
                Reason.SIGNING_WRAP_KEY_MISSING,
                "the signing key is sealed, but its wrapping key is not in the keystore",
                cause,
            )

            DeviceKeyStore.Custody.CORRUPT -> CustodyLostException(
                Reason.SIGNING_KEY_CORRUPT,
                "the sealed signing key's file is not a sealed key",
                cause,
            )

            DeviceKeyStore.Custody.UNAVAILABLE -> CustodyLostException(
                Reason.SIGNING_KEY_UNAVAILABLE,
                "the sealed signing key could not be read",
                cause,
            )
        }

    /**
     * Sign with [ks], naming any failure ([classifyKeystoreFailure]). A demand for authentication,
     * or a locked phone, goes to the gate. Otherwise custody is re-read first: a seed that is no
     * longer [DeviceKeyStore.Custody.PRESENT] says why. Then a refusal the keystore marks permanent
     * (invalidated, corrupted, a failed tag) is [Reason.SIGNING_KEY_UNDECRYPTABLE], a seed the
     * cipher cannot use is [Reason.SIGNING_KEY_CORRUPT], and anything else, including a plain
     * `InvalidKeyException` from a busy secure element, is retryable.
     */
    @Suppress("TooGenericExceptionCaught")
    private fun sign(ks: DeviceKeyStore, message: ByteArray): ByteArray = try {
        signing.sign(ks, message)
    } catch (e: AuthenticationRequiredException) {
        throw e
    } catch (e: Exception) {
        val verdict = classifyKeystoreFailure(e, signing.errors)
        if (verdict ==
            KeystoreVerdict.AUTHENTICATE
        ) {
            throw AuthenticationRequiredException("device authentication required to sign", e)
        }
        throw custody.locked { signingStateOrNull(signing.custody(alias), e) } ?: when (verdict) {
            KeystoreVerdict.LOST -> CustodyLostException(
                Reason.SIGNING_KEY_UNDECRYPTABLE,
                "the keystore refuses the sealed signing key for good",
                e,
            )

            KeystoreVerdict.CORRUPT -> CustodyLostException(
                Reason.SIGNING_KEY_CORRUPT,
                "the sealed signing key is unusable",
                e,
            )

            else -> CustodyLostException(Reason.SIGNING_KEY_UNAVAILABLE, "signing failed; retry", e)
        }
    }

    /** Provision the X25519 key on a fresh install, writing nothing over an existing file. */
    private fun provisionEncryptionKey(): DeviceIdentity.EncryptionKey {
        if (files.encPubStored() || files.admissionStored()) {
            throw CustodyLostException(
                Reason.ENCRYPTION_KEY_MISSING,
                "the encryption key's public half or an admission is stored, but its sealed secret is not",
            )
        }
        // Never add a key beside a signing key that is lost: the device has to be reset anyway.
        val signingState = signing.custody(alias)
        if (signingState != DeviceKeyStore.Custody.NONE) signingStateOrNull(signingState)?.let { throw it }
        val fresh = DeviceIdentity.generateEncryptionKey()
        writeOrRetry {
            secrets.sealNew(ENC_SECRET, fresh.privateKey)
            files.saveNewEncPub(fresh.publicKey)
        }
        return fresh
    }

    /** A write that failed, or found its target already there, is retryable: nothing was replaced. */
    private inline fun writeOrRetry(write: () -> Unit) = try {
        write()
    } catch (e: IOException) {
        throw CustodyLostException(Reason.ENCRYPTION_KEY_UNAVAILABLE, "the encryption key could not be written", e)
    }

    private fun deleteFile(f: File) {
        Files.deleteIfExists(f.toPath())
    }

    /** The device's public keys, opened once and cached per profile; null on a fresh install. */
    private fun publicKeys(): ProfileCustody.PublicKeys? = custody.opened
        ?: if (isFreshForSigning()) null else opened(openSigningKey(), encryptionKey())

    private fun opened(ks: DeviceKeyStore, enc: DeviceIdentity.EncryptionKey): ProfileCustody.PublicKeys =
        ProfileCustody.PublicKeys(ks.publicKey().render(), KeyRef.x25519(enc.publicKey).render())
            .also { custody.opened = it }

    private class Admitted(val token: String, val op: MembershipOp)

    /**
     * The stored admitting op, if it verifies as an add of this device's keys ([keys], else opened
     * now); never deletes it. With no admission stored, no key is opened.
     */
    private fun admission(keys: ProfileCustody.PublicKeys? = null): Admitted? {
        // An unreadable or non-add op is refused before any key is opened.
        val stored = files.certToken()?.let { token ->
            verifiedOrNull(token)?.takeIf { it.kind == MembershipOp.Kind.ADD }?.let { Admitted(token, it) }
        } ?: return null
        val own = keys ?: publicKeys()
        return stored.takeIf {
            own != null && it.op.device == own.deviceKey && it.op.deviceEnc == own.deviceEncKey
        }
    }

    /**
     * [token] verified, or null when it is not a valid op (a truncated or foreign file reads as not
     * enrolled). A platform that cannot verify Ed25519 at all ([Ed25519Check]) is not a verdict on
     * the admission: that, and any other failure to check, is [Reason.STATE_UNAVAILABLE].
     */
    @Suppress("TooGenericExceptionCaught")
    private fun verifiedOrNull(token: String): MembershipOp? = try {
        MembershipOp.verify(token)
    } catch (e: MembershipOp.OpException) {
        if (e.failure == MembershipOp.Failure.BAD_SIGNATURE && !platformVerifiesEd25519()) {
            throw CustodyLostException(Reason.STATE_UNAVAILABLE, "this phone cannot verify Ed25519 signatures", e)
        }
        null
    } catch (e: Exception) {
        throw CustodyLostException(Reason.STATE_UNAVAILABLE, "the admission could not be checked", e)
    }

    private fun snapshot(ks: DeviceKeyStore, enc: DeviceIdentity.EncryptionKey): DeviceKeyInfo {
        val keys = opened(ks, enc)
        val admitted = admission(keys)
        return DeviceKeyInfo(
            deviceKey = keys.deviceKey,
            deviceEncKey = keys.deviceEncKey,
            tier = tier(ks),
            certToken = admitted?.token,
            userId = admitted?.op?.user,
            knownOps = if (admitted != null) files.knownOps(own = admitted.token) else emptyList(),
        )
    }

    companion object {
        /**
         * The user-authentication validity window for the signing key's wrapping key (seconds).
         * 1 hour: one biometric covers an hour of short possession-proof minting. Both apps' keys
         * were created with it, and it cannot change on an existing key — see [keyStore].
         */
        const val USER_AUTH_VALIDITY_SECONDS = 60 * 60

        /** The sealed-secret name of the X25519 private key (`<stateDir>/secret.enc`). */
        internal const val ENC_SECRET = "enc"

        private const val PROVISION_ATTEMPTS = 3
    }
}
