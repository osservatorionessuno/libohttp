import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.ktlint)
}

group = "org.osservatorionessuno"
version = "1.1.0"

repositories {
    mavenCentral()
}

java {
    sourceCompatibility = JavaVersion.VERSION_1_8
    targetCompatibility = JavaVersion.VERSION_1_8
    withSourcesJar()
    withJavadocJar()
}
kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_1_8
    }
}

// HPKE is supplied by a backend (see libohttp-hpke-bc)
dependencies {
    testImplementation(libs.junit.jupiter)
    // Tests need a concrete HPKE backend; consumers still supply their own (see libohttp-hpke-bc)
    testImplementation(libs.bouncycastle)
    testRuntimeOnly(libs.junit.platform.launcher)
}

ktlint {
    version.set("1.3.1")
}

tasks.test {
    useJUnitPlatform()
}

// Reproducible archives
tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}
