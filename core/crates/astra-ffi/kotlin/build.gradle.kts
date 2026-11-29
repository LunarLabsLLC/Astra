plugins {
    kotlin("jvm") version "2.4.21"
}

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(kotlin("test"))
    testImplementation("net.java.dev.jna:jna:5.19.1")
}

val core = layout.projectDirectory.dir("../../..")
val nativeDir = core.dir("target/debug")
val nativeLibrary = nativeDir.file(System.mapLibraryName("astra_ffi"))
val bindings = layout.buildDirectory.dir("generated/uniffi")

val buildNative = tasks.register<Exec>("buildNative") {
    workingDir = core.asFile
    commandLine("cargo", "build", "--locked", "-p", "astra-ffi", "--features", "bindgen")
}

val generateBindings = tasks.register<Exec>("generateBindings") {
    dependsOn(buildNative)
    workingDir = core.asFile
    inputs.file(nativeLibrary)
    outputs.dir(bindings)
    commandLine(
        nativeDir.file("uniffi-bindgen").asFile.path,
        "generate",
        "--library", nativeLibrary.asFile.path,
        "--language", "kotlin",
        "--no-format",
        "--out-dir", bindings.get().asFile.path,
    )
}

kotlin.sourceSets.named("test") {
    kotlin.srcDir(generateBindings)
}

tasks.test {
    inputs.file(nativeLibrary)
    useJUnitPlatform()
    jvmArgs("--enable-native-access=ALL-UNNAMED")
    systemProperty("jna.library.path", nativeDir.asFile.path)
    systemProperty("jna.tmpdir", layout.buildDirectory.dir("jna").get().asFile.path)
    testLogging {
        events("passed", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
