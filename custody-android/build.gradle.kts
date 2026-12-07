// ── :custody-android — the relying-party apps' shared Android device custody (#156) ──────────
// Published as `one.rarebit.voidwhichbinds:void-which-binds-custody-android`, beside
// `void-which-binds-client` and at the same version. Lifted from mnemosyne-kmp's :custody-android,
// which had been copied from heyarr-kmp's androidApp; the two copies had drifted in comments only,
// apart from the four values that pin an app's enrolled phones (state dir, signing-key alias,
// secret-wrap alias prefix, pairing scheme). Those are now a named `CustodyProfile` per app.
//
// What lives here: the hardware-sealed device keyring (`DeviceKeyring`, over the root library's
// `DeviceKeyStore`), the at-rest `SealedSecretStore` for the X25519 agreement key no secure element
// can hold, the gen2 on-disk layout (`DeviceStateFiles`), the `BiometricGate` seam, the space-key
// crypto seam (`SpaceCrypto` / `DeviceEncKey` / `KeyringDeviceEncKey`), and the Cruciform same-phone
// pairing URIs (`PairDeepLink`, `CruciformPairCallback`, `PairInvite`). What does NOT: enrolment
// controllers, foreground services, transports, UI and the space-fold orchestrator, which stay in
// each app.
//
// A plain Android library (no KMP): everything here is Android or java.*.
plugins {
    alias(libs.plugins.android.library)
    id("maven-publish")
}

group = rootProject.group
// One version stream: the custody artifact is cut by the same `v*` tag as the client.
version = rootProject.version

android {
    namespace = "one.rarebit.voidwhichbinds.custody.android"
    compileSdk = 37

    defaultConfig {
        // minSdk 33: the root library's Android variant is minSdk 33 (StrongBox + a platform Ed25519
        // provider + the modern BiometricPrompt API).
        minSdk = 33
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // The client's AAR keeps minCompileSdk = 1 so a consuming app is not forced onto
        // compileSdk 37; this one does the same.
        aarMetadata { minCompileSdk = 1 }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    // DeviceKeyStore (ADR-0001), DeviceIdentity, MembershipOp / Admission (ADR-0005), Invite and
    // VoidbindEncryption: byte-identical to void-which-binds-go. This module re-derives NO wire
    // format. `api` because the public surface names its types.
    api(project(":"))

    // The device key's hardware wrapping key is user-auth-gated: BiometricPrompt needs a
    // FragmentActivity, and a modern fragment so it still extends ComponentActivity. `api` for
    // fragment, because `AndroidBiometricGate`'s constructor takes a FragmentActivity.
    implementation(libs.androidx.biometric)
    api(libs.androidx.fragment)
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.coroutines.android)

    // Unit tests are pure JVM (no Android runtime) and JUnit4, as both apps' are.
    testImplementation(libs.junit)
    // PublicApiTest reads the compiled classes' Kotlin metadata to list the public API: neither the
    // kotlinx binary-compatibility-validator nor Kotlin's built-in ABI validation sees this module's
    // classes under AGP 9's built-in Kotlin.
    testImplementation("org.jetbrains.kotlin:kotlin-metadata-jvm:${libs.versions.kotlin.get()}")

    // On-device: the real AndroidKeyStore opening a sealed secret an installed build wrote.
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.junit)
}

// The library publication: the release AAR + sources, with a POM that names the root library
// as `one.rarebit.voidwhichbinds:void-which-binds-client` at this version.
publishing {
    publications {
        register<MavenPublication>("release") {
            artifactId = "void-which-binds-custody-android"
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("void-which-binds-custody-android")
                description.set(
                    "Void-Which-Binds Android device custody for relying-party apps: the " +
                        "hardware-sealed device keyring, sealed secret store, on-disk layout and " +
                        "Cruciform same-phone pairing URIs, behind a named per-app profile.",
                )
                url.set("https://github.com/rarebit-one/void-which-binds-kmp")
                licenses {
                    license {
                        name.set("The Apache Software License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
            }
        }
    }
    repositories {
        maven {
            name = "GitHubPackages"
            url = uri("https://maven.pkg.github.com/rarebit-one/void-which-binds-kmp")
            credentials {
                // As the root library's: CI's GITHUB_ACTOR/GITHUB_TOKEN, else gpr.* / GPR_*.
                username = System.getenv("GITHUB_ACTOR") ?: findProperty("gpr.user") as String?
                    ?: System.getenv("GPR_USER")
                password = System.getenv("GITHUB_TOKEN") ?: findProperty("gpr.token") as String?
                    ?: System.getenv("GPR_TOKEN")
            }
        }
    }
}
