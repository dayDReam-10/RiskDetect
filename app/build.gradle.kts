plugins {
    id("com.android.application")
}

android {
    namespace = "com.example.riskdetect"
    compileSdk = 36
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.example.riskdetect"
        minSdk = 33
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    sourceSets {
        getByName("main") {
            // CMake stages the gate executable here as libspawn_gate.so.
            jniLibs.srcDir(layout.buildDirectory.dir("generated/spawnGateJniLibs"))
        }
    }

    packaging {
        jniLibs {
            // Extract libagent.so so a root helper can pass its path to dlopen
            // in the target process; the default APK-only packaging has no path.
            useLegacyPackaging = true
        }
    }
}
