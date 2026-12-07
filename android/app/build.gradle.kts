plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Release signing comes from environment variables set by the GitHub Action
// (repository secrets). Without them the release build is signed with the debug key.
val ksFile = System.getenv("RP_KEYSTORE_FILE")
val hasReleaseKey = !ksFile.isNullOrBlank() && file(ksFile).exists()

android {
    namespace = "net.redpill.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.github.massan71.redpill"
        minSdk = 24
        targetSdk = 35
        versionCode = (System.getenv("RP_VERSION_CODE") ?: "1").toInt()
        versionName = System.getenv("RP_VERSION_NAME") ?: "1.0.0"
    }

    signingConfigs {
        if (hasReleaseKey) {
            create("release") {
                storeFile = file(ksFile!!)
                storePassword = System.getenv("RP_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("RP_KEY_ALIAS")
                keyPassword = System.getenv("RP_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = if (hasReleaseKey) signingConfigs.getByName("release") else signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("androidx.browser:browser:1.8.0")
    implementation("androidx.swiperefreshlayout:swiperefreshlayout:1.1.0")
    implementation("androidx.work:work-runtime-ktx:2.10.0")
}
