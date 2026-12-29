import java.io.FileInputStream
import java.util.Properties

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

val keyProperties = Properties()
val keyPropertiesFile = rootProject.file("key.properties")
if (keyPropertiesFile.isFile) {
    FileInputStream(keyPropertiesFile).use { keyProperties.load(it) }
}

fun resolveSigningValue(envName: String, propName: String): String? {
    val envVal = System.getenv(envName)?.trim()
    if (!envVal.isNullOrEmpty()) return envVal
    val propVal = keyProperties.getProperty(propName)?.trim()
    return if (!propVal.isNullOrEmpty()) propVal else null
}

val releaseStorePath = resolveSigningValue("SFTP_DRIVE_KEYSTORE_PATH", "storeFile")
val releaseStorePassword = resolveSigningValue("SFTP_DRIVE_KEYSTORE_PASSWORD", "storePassword")
val releaseKeyAlias = resolveSigningValue("SFTP_DRIVE_KEY_ALIAS", "keyAlias")
val releaseKeyPassword = resolveSigningValue("SFTP_DRIVE_KEY_PASSWORD", "keyPassword")

val signingValues = listOf(
    releaseStorePath,
    releaseStorePassword,
    releaseKeyAlias,
    releaseKeyPassword,
)
val hasCompleteReleaseSigning = signingValues.all { it != null }
val hasPartialReleaseSigning = signingValues.any { it != null } && !hasCompleteReleaseSigning
val allowDebugSignForLocalTest =
    (findProperty("allowDebugSignForLocalTest")?.toString()?.toBooleanStrictOrNull() == true)

android {
    namespace = "com.junlin.sftp_cloud_drive"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("main") {
            jniLibs.srcDirs("src/main/jniLibs")
        }
    }

    defaultConfig {
        applicationId = "com.junlin.sftp_cloud_drive"
        // Minimum supported API level matches Flutter and plugin requirements.
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    signingConfigs {
        if (hasCompleteReleaseSigning) {
            val keystoreFile = rootProject.file(releaseStorePath!!)
            if (!keystoreFile.isFile) {
                throw GradleException(
                    "Release keystore file does not exist: ${keystoreFile.path}",
                )
            }
            create("release") {
                storeFile = keystoreFile
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            when {
                hasCompleteReleaseSigning -> {
                    signingConfig = signingConfigs.getByName("release")
                }
                hasPartialReleaseSigning -> {
                    signingConfig = null
                }
                allowDebugSignForLocalTest -> {
                    logger.warn(
                        "WARNING: Signing release build with debug key because " +
                            "-PallowDebugSignForLocalTest=true was explicitly supplied.",
                    )
                    signingConfig = signingConfigs.getByName("debug")
                }
                else -> {
                    signingConfig = null
                }
            }
        }
    }
}

gradle.taskGraph.whenReady {
    val runsReleaseArtifactTask = allTasks.any { task ->
        val name = task.name
        name.contains("Release") &&
            (name.startsWith("assemble") ||
                name.startsWith("bundle") ||
                name.startsWith("package") ||
                name.startsWith("install") ||
                name.startsWith("sign") ||
                name.startsWith("validateSigning"))
    }
    if (runsReleaseArtifactTask) {
        when {
            hasPartialReleaseSigning -> {
                throw GradleException(
                    "Incomplete release signing configuration (fail-closed). " +
                        "Provide all four fields via android/key.properties (storeFile, storePassword, " +
                        "keyAlias, keyPassword) or env vars (SFTP_DRIVE_KEYSTORE_PATH, " +
                        "SFTP_DRIVE_KEYSTORE_PASSWORD, SFTP_DRIVE_KEY_ALIAS, SFTP_DRIVE_KEY_PASSWORD).",
                )
            }
            !hasCompleteReleaseSigning && !allowDebugSignForLocalTest -> {
                throw GradleException(
                    "Release signing is not configured (fail-closed). " +
                        "Refusing to silently fall back to debug signing. Configure android/key.properties " +
                        "or env vars (SFTP_DRIVE_KEYSTORE_PATH, SFTP_DRIVE_KEYSTORE_PASSWORD, " +
                        "SFTP_DRIVE_KEY_ALIAS, SFTP_DRIVE_KEY_PASSWORD), or pass " +
                        "-PallowDebugSignForLocalTest=true for local non-release testing only.",
                )
            }
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    val cameraxVersion = "1.4.2"
    implementation("androidx.camera:camera-core:$cameraxVersion")
    implementation("androidx.camera:camera-camera2:$cameraxVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraxVersion")
    implementation("androidx.camera:camera-view:$cameraxVersion")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("com.google.zxing:core:3.5.3")
}
