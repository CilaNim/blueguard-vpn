import com.android.build.gradle.internal.api.BaseVariantOutputImpl

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

android {
    namespace = "org.blueguard.vpn"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.blueguard.vpn"
        minSdk = 26
        targetSdk = 35
        versionCode = 20
        versionName = "1.3.4"

        val versionJsonUrl = (System.getenv("BLUEGUARD_VERSION_JSON_URL")
            ?.takeIf { it.isNotBlank() }
            ?: "https://pub-blueguard.r2.dev/version.json")
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
        buildConfigField("String", "VERSION_JSON_URL", "\"$versionJsonUrl\"")

        ndk {
            abiFilters += "arm64-v8a"
        }

        vectorDrawables {
            useSupportLibrary = true
        }
    }

    signingConfigs {
        getByName("debug") {
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
        create("release") {
            val storePath = System.getenv("BLUEGUARD_KEYSTORE_PATH")
            if (!storePath.isNullOrBlank()) {
                storeFile = file(storePath)
                storePassword = System.getenv("BLUEGUARD_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("BLUEGUARD_KEY_ALIAS")
                keyPassword = System.getenv("BLUEGUARD_KEY_PASSWORD")
            }
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            isDebuggable = true
        }
        release {
            val hasCustomKeystore = !System.getenv("BLUEGUARD_KEYSTORE_PATH").isNullOrBlank()
            signingConfig = if (hasCustomKeystore) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += setOf(
                "/META-INF/{AL2.0,LGPL2.1}",
                "/META-INF/LICENSE*",
                "/META-INF/NOTICE*"
            )
        }
        jniLibs {
            useLegacyPackaging = true
        }
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
        disable += setOf("MissingTranslation")
    }

    applicationVariants.configureEach {
        if (buildType.name == "release") {
            outputs.configureEach {
                (this as BaseVariantOutputImpl).outputFileName = "BlueGuardVPN.apk"
            }
        }
    }
}

base {
    archivesName.set("BlueGuardVPN")
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.02.00")
    implementation(composeBom)

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.10.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")
}
