import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.1.10"
    application
}

repositories {
    mavenCentral()
}

val coreJar: File = run {
    val explicitJar = providers.gradleProperty("angryscanCoreJar").orNull?.takeIf { it.isNotBlank() }
    if (explicitJar != null) {
        val jarFile = file(explicitJar)
        if (!jarFile.isFile) {
            throw GradleException(
                "Specified -PangryscanCoreJar does not exist or is not a file: ${jarFile.absolutePath}"
            )
        }
        jarFile
    } else {
        val coreDirProp = providers.gradleProperty("angryscanCoreDir").orNull?.takeIf { it.isNotBlank() }
        val coreDirEnv = providers.environmentVariable("ANGRYSCAN_CORE_DIR").orNull?.takeIf { it.isNotBlank() }
        val coreDir = when {
            coreDirProp != null -> file(coreDirProp)
            coreDirEnv != null -> file(coreDirEnv)
            else -> file("../../../angryscan-core")
        }
        val libsDir = coreDir.resolve("kotlin-lib/build/libs")
        val matchingJars = libsDir
            .listFiles { file ->
                file.isFile &&
                    file.name.startsWith("kotlin-lib-jvm-") &&
                    file.name.endsWith(".jar") &&
                    !file.name.endsWith("-sources.jar") &&
                    !file.name.endsWith("-javadoc.jar")
            }
            ?.sortedBy { it.name }
            .orEmpty()
        val regularJars = matchingJars.filterNot { it.name.endsWith("-fatjar.jar") }

        regularJars.lastOrNull() ?: matchingJars.lastOrNull()
            ?: throw GradleException(
                "angryscan-core JVM JAR (kotlin-lib-jvm-*.jar) not found in ${libsDir.absolutePath}. " +
                    "Build it read-only in angryscan-core via: " +
                    "${coreDir.resolve("gradlew").absolutePath} -p ${coreDir.absolutePath} :kotlin-lib:jvmJar " +
                    "(or specify -PangryscanCoreDir=... / -PangryscanCoreJar=... / ANGRYSCAN_CORE_DIR)."
            )
    }
}

dependencies {
    implementation(files(coreJar))
    implementation("org.jetbrains.kotlin:kotlin-stdlib:2.1.10")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.0")

    val osName = System.getProperty("os.name").orEmpty().lowercase()
    val hyperscanDep = if ("win" in osName) {
        "com.gliwka.hyperscan:hyperscan:5.4.0-2.0.0"
    } else {
        "com.gliwka.hyperscan:hyperscan:5.4.11-3.1.0"
    }
    implementation(hyperscanDep)

    testImplementation(kotlin("test"))
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

application {
    mainClass.set("org.angryscan.bench.MainKt")
}

tasks.test {
    useJUnitPlatform()
}
