package one.rarebit.cruciform.domain

/**
 * [DeviceVoidbindEngine]'s one way to the device key, which fails closed (#161): a key that
 * cannot be used is never replaced behind the user's back. Opening is all that loading,
 * signing and background work ever do; a key is provisioned only for a device that holds no
 * key file and no identity; and only [reset], after the user confirmed it, deletes one.
 *
 * [log] is the bounded way out of a retryable failure: [state] counts it, a signature ends it.
 */
internal class CustodyGate(
    private val deviceKeys: DeviceKeys,
    private val hasIdentity: () -> Boolean,
    private val log: CustodyFailureLog,
) {
    /**
     * This device's existing signing key; never a new one. A key that cannot be used throws
     * [CustodyLostException]. A signature it makes ends any run of unavailable custody.
     */
    fun key(): DeviceSigningKey {
        val key = deviceKeys.open()
        return object : DeviceSigningKey by key {
            override fun sign(message: ByteArray): ByteArray = key.sign(message).also { log.clear() }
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
        IdentityState.CustodyUnavailable(offerReset = log.onFailure())
    } else {
        IdentityState.CustodyLost(e.reason)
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
        log.clear()
        discard()
    }
}
