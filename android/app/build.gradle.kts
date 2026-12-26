plugins {
    id("com.android.application")
}

android {
    namespace = "com.nvmchris.vpnrs"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.nvmchris.vpnrs"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }
}

dependencies {
    implementation("androidx.activity:activity-ktx:1.13.0")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
}

// Build the Rust core (libvpn_rs.so) before every Android build.
val buildRust = tasks.register<Exec>("buildRust") {
    workingDir = rootDir
    commandLine("./build-rust.sh")
}
tasks.named("preBuild") { dependsOn(buildRust) }
