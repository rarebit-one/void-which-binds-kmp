package one.rarebit.voidwhichbinds.custody.android

import android.content.Context
import one.rarebit.voidwhichbinds.DeviceIdentity
import one.rarebit.voidwhichbinds.DeviceKeyStore
import one.rarebit.voidwhichbinds.KeyRef
import one.rarebit.voidwhichbinds.MembershipOp
import one.rarebit.voidwhichbinds.VoidbindAndroid
import one.rarebit.voidwhichbinds.net.Admission
import java.io.IOException

/** The honest hardware tier of the device signing key's wrapping key (never over-stated). */
enum class KeyTier { STRONGBOX, TEE, SOFTWARE }

/** What this device holds, for the enrol screen and the read-only banner. */
data class DeviceKeyInfo(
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
 * **Custody fails closed.** A key is provisioned only on a fresh install: the signing key when
 * there is no sealed seed and no admission, the X25519 key when there is no sealed secret, no
 * public key and no admission. When this profile's state is on the phone but a key cannot be
 * recovered (its keystore wrapping key is gone, its file cannot be read, or the stored X25519
 * public key is not the sealed private key's), every call that needs the key throws
 * [CustodyLostException] and changes nothing. [resetCustody] is the only path that deletes or
 * replaces a key. Key creation and every state write hold one lock per profile, and a stored
 * admission counts only while it binds this device's current keys ([certToken]).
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

    /** True once the sealed signing key exists on this phone (no prompt to check). */
    fun isProvisioned(): Boolean = files.isProvisioned()

    /**
     * The device info WITHOUT provisioning a signing key: null on a fresh install. Opening existing
     * sealed keys needs no user presence (only signing and first creation do), so this is safe to
     * call at start-up without surfacing a biometric prompt. Throws [CustodyLostException] when the
     * device's state is here but its keys cannot be recovered.
     */
    fun peek(): DeviceKeyInfo? = custody.locked {
        if (isFreshForSigning()) null else snapshot(openSigningKey(), encryptionKey())
    }

    /**
     * Open (or on a fresh install, provision) the signing key. May prompt for user presence.
     * Throws [CustodyLostException] rather than provisioning over a key it cannot open.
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
    fun keyStore(): DeviceKeyStore = custody.locked {
        if (isFreshForSigning()) {
            gate.gated("Set up this device", "Confirm it's you to create the device key") {
                signing.create(alias, USER_AUTH_VALIDITY_SECONDS)
            }
        } else {
            openSigningKey()
        }
    }

    /**
     * The sealed X25519 keypair, generated on a fresh install and opened ever after. The public
     * half is recomputed from the sealed private key and must match the stored copy; a stored copy
     * that is missing (a crash between the two writes) is written back. Throws
     * [CustodyLostException] when the key cannot be recovered.
     */
    fun encryptionKey(): DeviceIdentity.EncryptionKey = custody.locked {
        val priv = secrets.unseal(ENC_SECRET)
        if (priv == null) {
            if (files.encPubFile().exists() || files.admissionStored()) {
                throw CustodyLostException(
                    CustodyLostException.Reason.SECRET_MISSING,
                    "the encryption key's public half or an admission is stored, but its sealed secret is not",
                )
            }
            val fresh = DeviceIdentity.generateEncryptionKey()
            secrets.seal(ENC_SECRET, fresh.privateKey)
            files.saveEncPub(fresh.publicKey)
            return@locked fresh
        }
        val key = DeviceIdentity.encryptionKeyOf(priv)
        val pubFile = files.encPubFile()
        if (pubFile.exists()) {
            val stored = try {
                pubFile.readBytes()
            } catch (e: IOException) {
                throw CustodyLostException(
                    CustodyLostException.Reason.SECRET_UNREADABLE,
                    "cannot read ${pubFile.name}",
                    e,
                )
            }
            if (!stored.contentEquals(key.publicKey)) {
                throw CustodyLostException(
                    CustodyLostException.Reason.ENCRYPTION_KEY_MISMATCH,
                    "${pubFile.name} is not the sealed private key's public key",
                )
            }
        } else {
            files.saveEncPub(key.publicKey)
        }
        key
    }

    /** The full device identity: hardware signer + enc keypair. */
    fun identity(): DeviceIdentity {
        val ks = keyStore()
        val enc = encryptionKey()
        return DeviceIdentity(ks.publicKey().bytes, enc.publicKey, enc.privateKey) { message ->
            gate.gated("Sign with device key", "Confirm it's you to prove possession") { ks.sign(message) }
        }
    }

    /** The honest tier of the wrapping key backing the signing key. */
    fun tier(ks: DeviceKeyStore): KeyTier = signing.tier(ks)

    /**
     * This device's admitting op (the credential token), once paired in: the stored op, but only
     * while it verifies as an add of THIS device's current signing and encryption keys. A truncated
     * file, an op for another device, or an admission for keys this phone no longer holds reads as
     * not enrolled (null); the file is left where it is. Throws [CustodyLostException] when an
     * admission is stored but the keys it should be checked against cannot be recovered.
     */
    fun certToken(): String? = custody.locked { admission()?.token }

    /** The identity the admitting op claims (`ed25519:<hex>`), or null when not enrolled. */
    fun userId(): String? = custody.locked { admission()?.op?.user }

    /**
     * The membership ops this device knows, in hash order. Always includes the admitting op
     * itself, so a replica written by an older build (cert only) still presents.
     */
    fun knownOps(): List<String> = custody.locked { files.knownOps(own = certToken()) }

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
    fun recoveryRecipient(): String? = files.recoveryFile().takeIf { it.exists() }?.readText()?.trim()?.ifEmpty { null }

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
     * Deliberately discard this app's device custody on this phone, so it can pair in afresh:
     * the admission, the replica and the recovery recipient, the sealed X25519 key and its
     * wrapping key, and the sealed signing key and its wrapping key. The next [info] or
     * [keyStore] provisions a new device with new public keys.
     *
     * This is the ONLY path that deletes or replaces a device key, and it cannot be undone: call
     * it only when the user chooses to re-enrol, typically after a [CustodyLostException]. The
     * identity still lists the old device until a member removes it.
     */
    fun resetCustody() = custody.locked {
        custody.opened = null
        files.certFile().delete()
        files.opsFile().delete()
        files.recoveryFile().delete()
        secrets.delete(ENC_SECRET)
        files.encPubFile().delete()
        signing.delete(alias)
        files.strayTempFiles().forEach { it.delete() }
    }

    /** Snapshot for the UI. Provisions the keys on a fresh install. */
    fun info(): DeviceKeyInfo = custody.locked { snapshot(keyStore(), encryptionKey()) }

    /** A fresh install as far as the signing key goes: no sealed seed and no admission to bind it. */
    private fun isFreshForSigning(): Boolean =
        signing.custody(alias) == DeviceKeyStore.Custody.NONE && !files.admissionStored()

    private fun openSigningKey(): DeviceKeyStore = when (signing.custody(alias)) {
        DeviceKeyStore.Custody.PRESENT -> signing.open(alias)

        DeviceKeyStore.Custody.NONE -> throw CustodyLostException(
            CustodyLostException.Reason.SIGNING_KEY_MISSING,
            "an admission is stored, but there is no sealed signing key",
        )

        DeviceKeyStore.Custody.WRAP_KEY_MISSING -> throw CustodyLostException(
            CustodyLostException.Reason.SIGNING_WRAP_KEY_MISSING,
            "the signing key is sealed, but its wrapping key is not in the keystore",
        )

        DeviceKeyStore.Custody.UNREADABLE -> throw CustodyLostException(
            CustodyLostException.Reason.SIGNING_KEY_UNREADABLE,
            "the sealed signing key cannot be read",
        )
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
            runCatching { MembershipOp.verify(token) }.getOrNull()
                ?.takeIf { it.kind == MembershipOp.Kind.ADD }
                ?.let { Admitted(token, it) }
        } ?: return null
        val own = keys ?: publicKeys()
        return stored.takeIf {
            own != null && it.op.device == own.deviceKey && it.op.deviceEnc == own.deviceEncKey
        }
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

        /** The [SealedSecretStore] name of the X25519 private key (`<stateDir>/secret.enc`). */
        const val ENC_SECRET = "enc"
    }
}
