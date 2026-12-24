// Kraftwerk Studio for Android: the web UI in a WebView, the engine
// (libkraftwerk.so) in a process of its own. scripts/build-android.sh builds
// the engine and the web UI first and then runs this.

plugins {
    id("com.android.application")
}

val root = rootDir.parentFile
// Written by scripts/build-android.sh: jniLibs/arm64-v8a/libkraftwerk.so.
val engine = providers.gradleProperty("kraftwerk.engine").orElse("$root/build-android/apk").get()
val version = Regex("""project\(kraftwerk VERSION ([0-9.]+)""")
    .find(root.resolve("CMakeLists.txt").readText())!!.groupValues[1]
val (major, minor, patch) = version.split(".").map { it.toInt() }

android {
    namespace = "com.kraftwerk.studio"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.kraftwerk.studio"
        minSdk = 31
        targetSdk = 37
        versionCode = major * 10000 + minor * 100 + patch
        versionName = version
        ndk { abiFilters += "arm64-v8a" }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".dev"
            versionNameSuffix = "-dev"
        }
        release {
            // The key is never in the repository: a keystore and its
            // passwords in the environment. Without them the APK is unsigned
            // (app-release-unsigned.apk), and no phone installs it.
            val env = System.getenv()
            env["KRAFTWERK_KEYSTORE"]?.takeIf { it.isNotEmpty() }?.let { keystore ->
                signingConfig = signingConfigs.create("release") {
                    storeFile = file(keystore)
                    storePassword = env["KRAFTWERK_KEYSTORE_PASSWORD"]
                    keyAlias = env["KRAFTWERK_KEY_ALIAS"]
                    keyPassword = env["KRAFTWERK_KEY_PASSWORD"] ?: env["KRAFTWERK_KEYSTORE_PASSWORD"]
                }
            }
        }
    }

    buildFeatures { buildConfig = true }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets["main"].jniLibs.directories.add("$engine/jniLibs")

    // The library is stripped by the build script and stays compressed in
    // the APK: 100 MB less to download, extracted on installation.
    packaging { jniLibs { useLegacyPackaging = true } }
}

// The web UI and the proof cache, as assets/share (share/kraftwerk of a
// desktop release).
abstract class ShareAssets : DefaultTask() {
    @get:InputDirectory abstract val web: DirectoryProperty
    @get:InputFile abstract val proofs: RegularFileProperty
    @get:OutputDirectory abstract val out: DirectoryProperty

    @TaskAction fun copy() {
        val share = out.get().asFile.resolve("share")
        share.deleteRecursively()
        web.get().asFile.copyRecursively(share.resolve("web"))
        proofs.get().asFile.copyTo(share.resolve("proofs-v1.tsv"))
    }
}

val shareAssets = tasks.register<ShareAssets>("shareAssets") {
    web = root.resolve("web/dist")
    proofs = root.resolve("data/proofs-v1.tsv")
}

androidComponents.onVariants { variant ->
    variant.sources.assets?.addGeneratedSourceDirectory(shareAssets, ShareAssets::out)
}
