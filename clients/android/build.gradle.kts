// The Android client of direct-auth (clients/android): Google and passkeys through Credential Manager, email and SMS
// codes, and the session kept encrypted on the phone and refreshed before it ends. Published from the repository's
// tags through JitPack (jitpack.yml at the root): com.github.guillecura:direct-auth:<tag>.
plugins {
    id("com.android.library") version "9.4.1"
    // AGP 9 compiles Kotlin itself; this only pins the Kotlin Gradle plugin it compiles with (as the apps' root builds).
    kotlin("jvm") version "2.4.21" apply false
    `maven-publish`
}

android {
    namespace = "io.directauth"
    compileSdk = 35
    defaultConfig {
        // The Keystore's AES keys need 23, Google's ID library 24.
        minSdk = 24
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    testOptions {
        // The tests cover the parts that never touch Android: a stray framework call answers a default, not "Stub!".
        unitTests.isReturnDefaultValues = true
    }
    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }
}

kotlin {
    jvmToolchain(17)
    // Compiled with Kotlin 2.4, but readable by apps on Kotlin 2.1 and later: a compiler reads metadata at most one
    // version ahead, so it is written as 2.2's, with 2.2's standard library (kotlinx-coroutines needs that one anyway).
    coreLibrariesVersion = "2.2.20"
    compilerOptions {
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_2)
    }
}

dependencies {
    // Part of the API: the user is a StateFlow.
    api("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    // Credential Manager: passkeys, and Google's ID token. The Play services half serves Android 13 and before.
    implementation("androidx.credentials:credentials:1.6.0")
    implementation("androidx.browser:browser:1.8.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.6.0")
    implementation("com.google.android.libraries.identity.googleid:googleid:1.2.1")
    testImplementation("junit:junit:4.13.2")
    // org.json is Android's own, but the JVM tests only see android.jar's stubs of it: the real one parses a session.
    testImplementation("org.json:json:20240303")
}

// No version here: it is the project's, from gradle.properties or JitPack's -Pversion=<tag>.
publishing {
    publications {
        register<MavenPublication>("release") {
            groupId = "com.github.guillecura"
            artifactId = "direct-auth"
            afterEvaluate { from(components["release"]) }
            pom {
                name.set("direct-auth")
                description.set("The Android client of direct-auth: Google, passkeys, email and SMS codes, and the session kept encrypted and refreshed.")
                url.set("https://github.com/guillecura/direct-auth")
                licenses {
                    license {
                        name.set("MIT")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
            }
        }
    }
}
