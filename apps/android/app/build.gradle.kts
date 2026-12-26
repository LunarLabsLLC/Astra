plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val rust = layout.buildDirectory.dir("rust")

android {
    namespace = "gg.scala.astra"
    compileSdk = 37
    compileSdkMinor = 1

    defaultConfig {
        applicationId = "gg.scala.astra"
        minSdk = 29
        targetSdk = 37
        versionCode = 10
        versionName = "0.1.0"
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    signingConfigs {
        create("release") {
            val keystore = System.getenv("ASTRA_KEYSTORE")
            if (!keystore.isNullOrBlank()) {
                storeFile = file(keystore)
                storePassword = System.getenv("ASTRA_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("ASTRA_KEY_ALIAS")
                keyPassword = System.getenv("ASTRA_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            val release = signingConfigs.getByName("release")
            signingConfig = if (release.storeFile != null) release else null
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    sourceSets.getByName("main") {
        assets.directories.add(file("../../ios/Astra/Resources/ServiceIcons").path)
        jniLibs.directories.add(rust.get().dir("jniLibs").asFile.path)
        kotlin.directories.add(rust.get().dir("uniffi").asFile.path)
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
        unitTests.all {
            it.systemProperty("jna.library.path", rust.get().dir("host").asFile.path)
            it.systemProperty("jna.tmpdir", layout.buildDirectory.dir("jna").get().asFile.path)
            it.jvmArgs("--enable-native-access=ALL-UNNAMED")
        }
    }

    packaging {
        jniLibs.useLegacyPackaging = false
    }
}

val checkRust = tasks.register("checkRustCore") {
    val bindings = rust.get().file("uniffi/gg/scala/astra/ffi/astra_ffi.kt").asFile
    doLast {
        check(bindings.exists()) { "Run apps/android/scripts/build-core.sh first" }
    }
}
tasks.named("preBuild") { dependsOn(checkRust) }

dependencies {
    implementation(platform("androidx.compose:compose-bom:2026.12.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.fragment:fragment-ktx:1.9.1")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.11.1")
    implementation("androidx.lifecycle:lifecycle-process:2.11.1")
    implementation("androidx.core:core-ktx:1.19.1")
    implementation("androidx.biometric:biometric:1.4.0")
    implementation("androidx.camera:camera-camera2:1.7.0")
    implementation("androidx.camera:camera-lifecycle:1.7.0")
    implementation("androidx.camera:camera-view:1.7.0")
    implementation("com.google.zxing:core:3.5.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    implementation("androidx.annotation:annotation:1.11.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.11.0")
    testImplementation("net.java.dev.jna:jna:5.19.1")
}
