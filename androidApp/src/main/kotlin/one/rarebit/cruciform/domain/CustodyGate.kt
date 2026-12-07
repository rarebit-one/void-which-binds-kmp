package one.rarebit.cruciform.domain

/**
 * [DeviceVoidbindEngine]'s one way to the device key, which fails closed (#161): a key that
 * cannot be used is never replaced behind the user's back. Opening is all that loading,
 * signing and background work ever do; a key is provisioned only for a device that holds no
 * key file and no identity; and only [reset], after the user confirmed it, deletes one.
 *
 * [log] is the bounded way out of a retryable failure: [state] counts it, a signature ends it.
 * [hasRecoveryCopy] says whether the custody screens can offer the kept recovery secret.
 */
internal class CustodyGate(
    private val deviceKeys: DeviceKeys,
    private val hasIdentity: () -> Boolean,
    private val log: CustodyFailureLog,
    private val hasRecoveryCopy: () -> Boolean = { false },
) {
    /**
     * The last signature's failure, until a signature succeeds. A key can open and still refuse
     * to sign (invalidated, or a keystore that keeps failing); loading only opens, so without this
     * a reset re-check would read such a phone as healthy and refuse the reset it was offered.
     */
    @Volatile
    private var signingFailure: CustodyLostException? = null

    /**
     * This device's existing signing key; never a new one. A key that cannot be used throws
     * [CustodyLostException]. A signature it makes ends any run of unavailable custody.
     */
    fun key(): DeviceSigningKey {
        val key = deviceKeys.open()
        return object : DeviceSigningKey by key {
            override fun sign(message: ByteArray): ByteArray = try {
                key.sign(message).also {
                    signingFailure = null
                    log.clear()
                }
            } catch (e: CustodyLostException) {
                signingFailure = e
                throw e
            }
        }
    }

    /**
     * The key a device enrols with (create, restore, join): a new one only on a phone that holds
     * no key file and no identity; the existing one when it opens (a retried join, an earlier
     * attempt that stopped short); otherwise [CustodyLostException], provisioning nothing.
     */
    fun keyForNewDevice(): DeviceSigningKey = when (val custody = deviceKeys.custody()) {
        DeviceCustody.NONE -> if (hasIdentity()) {
            throw CustodyLostException(CustodyLostException.Reason.KEY_MISSING, "an identity with no device key")
        } else {
            deviceKeys.provision()
        }

        DeviceCustody.PRESENT -> key()

        else -> throw CustodyLostException(
            custody.lostReason() ?: CustodyLostException.Reason.KEY_UNAVAILABLE,
            "the device key cannot be used: $custody",
        )
    }

    /**
     * The state of a phone with no identity: [IdentityState.None], unless it holds a key file it
     * cannot use, which is still never provisioned over ([CustodyLostException]).
     */
    fun noIdentity(): IdentityState {
        val custody = deviceKeys.custody()
        if (custody != DeviceCustody.NONE) {
            custody.lostReason()?.let { throw CustodyLostException(it, "a device key that cannot be used: $custody") }
        }
        return IdentityState.None
    }

    /**
     * The custody screen for [e]: a lost key is [IdentityState.CustodyLost]; a retryable failure is
     * [IdentityState.CustodyUnavailable], which counts toward the bounded way out.
     */
    fun state(e: CustodyLostException): IdentityState = if (e.retryable) {
        IdentityState.CustodyUnavailable(offerReset = log.onFailure(), holdsRecoverySecret = hasRecoveryCopy())
    } else {
        IdentityState.CustodyLost(e.reason, holdsRecoverySecret = hasRecoveryCopy())
    }

    /**
     * The state a confirmed reset is decided on: [loaded] (what loading shows now), unless the key
     * opens but its last signature failed and none has succeeded since. Then the signing failure
     * stands: lost for good, or unavailable with a reset only past the bounded way out. A real
     * successful signature clears it, so a stale confirmation after that still resets nothing.
     */
    fun forReset(loaded: IdentityState): IdentityState {
        val failed = signingFailure
        return when {
            failed == null || loaded !is IdentityState.Active -> loaded
            failed.retryable -> IdentityState.CustodyUnavailable(log.offersReset(), hasRecoveryCopy())
            else -> IdentityState.CustodyLost(failed.reason, hasRecoveryCopy())
        }
    }

    /**
     * A step outside loading hit custody that cannot be used: a lost key replaces whatever was
     * showing ([show]) with [IdentityState.CustodyLost]. A retryable one only counts, and replaces
     * the screen only once the bounded way out is reached (a key that opens but will not sign).
     * Returns the step's failure.
     */
    fun stepFailed(e: CustodyLostException, show: (IdentityState) -> Unit): EngineFailure {
        val state = state(e)
        if (state is IdentityState.CustodyLost || IdentityState.resetAllowed(state)) show(state)
        return if (e.retryable) DEVICE_KEY_UNAVAILABLE_FAILURE else DEVICE_KEY_LOST_FAILURE
    }

    /**
     * For a reset the user confirmed on a state that offers one: delete the device key, then
     * [discard] the rest. The key goes first, so if [discard] is interrupted the phone still reads
     * as lost (an identity with no key) and resetting again finishes the job.
     */
    fun reset(discard: () -> Unit) {
        deviceKeys.delete()
        signingFailure = null
        log.clear()
        discard()
    }
}
