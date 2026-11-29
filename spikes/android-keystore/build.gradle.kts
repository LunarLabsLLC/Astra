plugins {
    id("com.android.application") version "9.5.3"
}

val rust = layout.buildDirectory.dir("rust")

android {
    namespace = "gg.scala.astra.spike"
    compileSdk = 35
    buildToolsVersion = "37.0.0"

    defaultConfig {
        applicationId = "gg.scala.astra.spike"
        minSdk = 28
        targetSdk = 35
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk {
            abiFilters += "x86_64"
        }
    }

    sourceSets.getByName("main") {
        jniLibs.directories.add(rust.get().dir("jniLibs").asFile.path)
        kotlin.directories.add(rust.get().dir("uniffi").asFile.path)
    }
}

dependencies {
    implementation("net.java.dev.jna:jna:5.19.1@aar")
    implementation("androidx.annotation:annotation:1.9.1")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.3.0")
}
