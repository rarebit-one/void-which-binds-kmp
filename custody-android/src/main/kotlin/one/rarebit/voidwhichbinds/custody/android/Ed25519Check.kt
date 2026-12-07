package one.rarebit.voidwhichbinds.custody.android

import one.rarebit.voidwhichbinds.MembershipOp

/**
 * Whether this platform can verify a software Ed25519 signature at all. Every membership op is
 * checked through the root library's Ed25519 (cryptography-kotlin over the platform's JCA
 * providers), and `MembershipOp.verify` reports a provider that cannot do it exactly as it reports
 * a bad signature. So before an admission that fails to verify is read as "not enrolled", custody
 * verifies [VECTOR], a well-formed op signed elsewhere: if that fails too, the platform is the
 * problem, and the admission is not judged.
 *
 * A success is remembered for the process; a failure is checked again next time.
 */
internal object Ed25519Check {
    @Volatile private var works = false

    fun platformVerifies(): Boolean = works || vectorVerifies().also { if (it) works = true }

    /**
     * Only a signature that does not verify counts against the platform: any other refusal of the
     * vector (a stricter op check in a later release) says nothing about the platform's Ed25519.
     */
    @Suppress("TooGenericExceptionCaught")
    private fun vectorVerifies(): Boolean = try {
        MembershipOp.verify(VECTOR)
        true
    } catch (e: MembershipOp.OpException) {
        e.failure != MembershipOp.Failure.BAD_SIGNATURE
    } catch (_: Exception) {
        false
    }

    /** A genesis-signed add op (no secret involved): only its signature matters here. */
    const val VECTOR =
        "eyJ2IjozLCJ0eXAiOiJ2b2lkLXdoaWNoLWJpbmRzLm9wIiwidXNyIjoiZWQyNTUxOTpiNTI1MWY3YjdjMmM5OGJiYWFhNjI0" +
            "Nzg0YWNhNTc1MzEzNDVjYjQ3MGIzMTgwNTIzMTEzZmMzNTE5YWJhZGQ4Iiwib3AiOiJhZGQiLCJkZXYiOiJlZDI1NTE5OmI5" +
            "YjczNjI2NjQzNTE3MWJjMGIzNmIyOGNiZDZjZWVjMTYyNzI1MWRmY2UwOTcxNDc2MTI5Y2IyODY1YWE0YmEiLCJkZW5jIjoi" +
            "eDI1NTE5OjU4NjlhZmY0NTA1NDk3MzJjYmFhZWQ1ZTVkZjliMzBhNmRhMzFjYjBlNTc0MmJhZDVhZDRhMWE3NjhmMWE2N2Ii" +
            "LCJieSI6ImVkMjU1MTk6YjUyNTFmN2I3YzJjOThiYmFhYTYyNDc4NGFjYTU3NTMxMzQ1Y2I0NzBiMzE4MDUyMzExM2ZjMzUx" +
            "OWFiYWRkOCIsInByZXYiOltdLCJpYXQiOjE4MDAwMDAwMDAsImV4cCI6MTgwNzc3NjAwMH0.h7UC-x_7g93FYyT3VwgX9pkM" +
            "evCE-PLTG0c48DfZ9umt3lW-JpezjLTy4J1GNWyTXV6LwUp5bSzOqOF7NeeUDw"
}
