import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.2.21"
    application
}

repositories {
    mavenCentral()
}

val appLibDir: File = run {
    val explicitLibDir = providers.gradleProperty("angryscanAppLibDir").orNull?.takeIf { it.isNotBlank() }
    val resolved = if (explicitLibDir != null) {
        file(explicitLibDir)
    } else {
        val appDirProp = providers.gradleProperty("angryscanAppDir").orNull?.takeIf { it.isNotBlank() }
        val appDirEnv = providers.environmentVariable("ANGRYSCAN_APP_DIR").orNull?.takeIf { it.isNotBlank() }
        val appDir = when {
            appDirProp != null -> file(appDirProp)
            appDirEnv != null -> file(appDirEnv)
            else -> file("../../../../angryscan-app")
        }
        appDir.resolve("desktop/build/compose/binaries/main/app/AngryDataScanner/lib/app")
    }

    if (!resolved.isDirectory) {
        throw GradleException(
            "Prebuilt angryscan-app v1 lib/app directory not found: ${resolved.absolutePath}. " +
                "Build read-only in angryscan-app via: " +
                "<angryscan-app>/gradlew -p <angryscan-app> :desktop:createDistributable " +
                "(or pass -PangryscanAppLibDir=... / -PangryscanAppDir=... / ANGRYSCAN_APP_DIR)."
        )
    }

    val jars = resolved.listFiles { f -> f.isFile && f.name.endsWith(".jar") }.orEmpty()
    if (jars.isEmpty()) {
        throw GradleException(
            "No JAR files found in angryscan-app v1 lib/app directory: ${resolved.absolutePath}"
        )
    }
    resolved
}

dependencies {
    implementation(
        fileTree(appLibDir) {
            include("*.jar")
            exclude("hive-jdbc-*.jar", "kotlin-stdlib-*.jar")
        }
    )
}

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_21)
    }
}

application {
    mainClass.set("org.angryscan.bench.MainKt")
}
