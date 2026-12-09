import org.gradle.api.tasks.testing.Test
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    id("com.android.library")
    id("org.jetbrains.kotlin.android")
    id("maven-publish")
}

android {
    namespace = "org.fos.aran"
    compileSdk = 36
    buildToolsVersion = "35.0.0"

    defaultConfig {
        minSdk = 26
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets.getByName("androidTest").resources.srcDir("src/test/resources")

    publishing {
        singleVariant("release") {
            withSourcesJar()
        }
    }

    testOptions {
        unitTests.all {
            it.maxHeapSize = "512m"
            it.maxParallelForks = 1
        }
    }
}

publishing {
    publications {
        register<MavenPublication>("release") {
            groupId = "org.fos.aran"
            artifactId = "aran"
            version = (findProperty("aranVersion") as String?) ?: "0.2.0"
            afterEvaluate {
                from(components["release"])
            }
            pom {
                name.set("Aran Android SDK")
                description.set("Native Kotlin/Android library for reading and writing .Aran encrypted files with local, HTTP, and UDP P2P block sources.")
                url.set("https://github.com/aran-fs/aran-core")
                licenses {
                    license {
                        name.set("MIT License")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
                scm {
                    url.set("https://github.com/aran-fs/aran-core")
                    connection.set("scm:git:https://github.com/aran-fs/aran-core.git")
                    developerConnection.set("scm:git:ssh://git@github.com/aran-fs/aran-core.git")
                }
            }
        }
    }
    repositories {
        maven {
            name = "localRepo"
            url = uri(
                (findProperty("mavenRepoDir") as String?)
                    ?: layout.buildDirectory.dir("maven-repo").get().asFile.absolutePath
            )
        }
    }
}

kotlin {
    jvmToolchain(17)
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk15to18:1.86")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.9.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}

tasks.withType<KotlinCompile>().configureEach {
    if (name.endsWith("UnitTestKotlin")) {
        compilerOptions.noJdk.set(false)
    }
}

tasks.register("printTestClasspath") {
    group = "verification"
    description = "Compiles debug unit tests and prints the runtime classpath for org.fos.aran.InteropMain."
    dependsOn("compileDebugUnitTestSources", "processDebugUnitTestJavaRes")
    dependsOn(provider { tasks.named<Test>("testDebugUnitTest").get().classpath })
    doLast {
        println(tasks.named<Test>("testDebugUnitTest").get().classpath.asPath)
    }
}
