plugins { kotlin("jvm"); kotlin("plugin.serialization"); jacoco }
kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
java { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
dependencies {
    implementation(project(":core:decision"))
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    testImplementation("junit:junit:4.13.2")
}
sourceSets { test { resources.srcDir(rootProject.file("contracts/v1")) } }
tasks.test {
    exclude("**/MeasurementScopeGoInteropTest.class")
    exclude("**/SupportStatusGoInteropTest.class")
    exclude("**/LocalTrialGoInteropTest.class")
    exclude("**/SubscriptionExpiryGoInteropTest.class")
    finalizedBy(tasks.jacocoTestReport)
}
val measurementFixture = providers.environmentVariable("SYN443_MEASUREMENT_INTEROP_OUTPUT")
tasks.register<Test>("measurementScopeInteropTest") {
    description = "Verify the synthetic Control Plane publication with the Kotlin policy verifier"
    dependsOn(tasks.testClasses)
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    filter.includeTestsMatching("io.syn443.policy.MeasurementScopeGoInteropTest")
    filter.setFailOnNoMatchingTests(true)
    inputs.file(measurementFixture.map { file(it) }).withPathSensitivity(PathSensitivity.NONE)
    doFirst {
        check(System.getenv("GITHUB_ACTIONS") == "true")
        environment("SYN443_MEASUREMENT_INTEROP_OUTPUT", measurementFixture.get())
    }
}
val statusFixture = providers.environmentVariable("SYN443_SUPPORT_STATUS_INTEROP_OUTPUT")
tasks.register<Test>("supportStatusInteropTest") {
    description = "Verify the exact Go-issued synthetic support status permit"
    dependsOn(tasks.testClasses)
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    filter.includeTestsMatching("io.syn443.policy.SupportStatusGoInteropTest")
    filter.setFailOnNoMatchingTests(true)
    inputs.file(statusFixture.map { file(it) }).withPathSensitivity(PathSensitivity.NONE)
    doFirst {
        check(System.getenv("GITHUB_ACTIONS") == "true")
        environment("SYN443_SUPPORT_STATUS_INTEROP_OUTPUT", statusFixture.get())
    }
}
val localTrialFixture = providers.environmentVariable("SYN443_LOCAL_TRIAL_INTEROP_OUTPUT")
tasks.register<Test>("localTrialInteropTest") {
    description = "Verify the exact Go-issued synthetic local trial permit"
    dependsOn(tasks.testClasses)
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    filter.includeTestsMatching("io.syn443.policy.LocalTrialGoInteropTest")
    filter.setFailOnNoMatchingTests(true)
    inputs.file(localTrialFixture.map { file(it) }).withPathSensitivity(PathSensitivity.NONE)
    doFirst {
        check(System.getenv("GITHUB_ACTIONS") == "true")
        environment("SYN443_LOCAL_TRIAL_INTEROP_OUTPUT", localTrialFixture.get())
    }
}
val subscriptionExpiryFixture = providers.environmentVariable("SYN443_SUBSCRIPTION_EXPIRY_INTEROP_OUTPUT")
tasks.register<Test>("subscriptionExpiryInteropTest") {
    description = "Verify the exact Go-issued synthetic subscription expiry receipt"
    dependsOn(tasks.testClasses)
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    filter.includeTestsMatching("io.syn443.policy.SubscriptionExpiryGoInteropTest")
    filter.setFailOnNoMatchingTests(true)
    inputs.file(subscriptionExpiryFixture.map { file(it) }).withPathSensitivity(PathSensitivity.NONE)
    doFirst {
        check(System.getenv("GITHUB_ACTIONS") == "true")
        environment("SYN443_SUBSCRIPTION_EXPIRY_INTEROP_OUTPUT", subscriptionExpiryFixture.get())
    }
}
tasks.jacocoTestReport { dependsOn(tasks.test); reports { xml.required.set(true); html.required.set(true) } }
jacoco { toolVersion = "0.8.13" }
