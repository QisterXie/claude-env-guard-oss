plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "io.github.qisterxie.claudeenvguard"
    compileSdk = 34

    val ciRunNumber = System.getenv("CI_BUILD_NUMBER")?.toIntOrNull()
    val rawReleaseVer = System.getenv("RELEASE_VERSION")?.trim()?.removePrefix("v")?.takeIf { it.isNotBlank() }
    val keystorePath = System.getenv("SIGNING_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
    val keystorePassword = System.getenv("SIGNING_KEYSTORE_PASSWORD")?.takeIf { it.isNotBlank() }
    val keyAliasName = System.getenv("SIGNING_KEY_ALIAS")?.takeIf { it.isNotBlank() } ?: "claudeenvguard"
    val fixedKeystoreFile = keystorePath?.let { file(it) }?.takeIf { it.exists() }

    defaultConfig {
        applicationId = "io.github.qisterxie.claudeenvguard"
        minSdk = 26
        targetSdk = 34
        versionCode = (ciRunNumber ?: 1).coerceAtLeast(1)
        versionName = rawReleaseVer ?: "1.0.0"

        buildConfigField("String", "GITHUB_REPO", "\"QisterXie/claude-env-guard-oss\"")
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        buildConfig = true
    }

    signingConfigs {
        if (fixedKeystoreFile != null && keystorePassword != null) {
            create("fixed") {
                storeFile = fixedKeystoreFile
                storePassword = keystorePassword
                storeType = "PKCS12"
                keyAlias = keyAliasName
                keyPassword = keystorePassword
            }
        }
    }

    buildTypes {
        debug {
            if (fixedKeystoreFile != null && keystorePassword != null) {
                signingConfig = signingConfigs.getByName("fixed")
            }
        }
        release {
            if (fixedKeystoreFile != null && keystorePassword != null) {
                signingConfig = signingConfigs.getByName("fixed")
            }
            isMinifyEnabled = false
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

    testOptions {
        unitTests.isIncludeAndroidResources = false
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")

    testImplementation("junit:junit:4.13.2")
}
