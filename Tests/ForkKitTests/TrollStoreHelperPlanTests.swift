//
//  TrollStoreHelperPlanTests.swift
//  ForkKitTests
//
//  Round 12 (log.zip-7) ended with ldid succeeding and installd still refusing the bundle:
//
//      end fakesign
//      note install mode=trollstore-fakesign file=App.ipa
//      MIInstallerErrorDomain 13 "Failed to verify code signature of …/Payload/App.app
//      : 0xe800801c (No code signature found.)"
//
//  The fix is to install through TrollStore's own helper, which adds the fake root
//  certificate (CoreTrust bypass) after ldid. These tests pin down the three things that
//  can go wrong in that hand-off — argv, "was a helper found at all", and how the helper's
//  exit status is read — and that the diagnosis rules name them instead of falling back.
//

import XCTest

@testable import AltStoreForkKit

final class TrollStoreHelperPlanTests: XCTestCase {

    private let helperPath = "/var/containers/Bundle/Application/ABC-123/TrollStore.app/trollstorehelper"
    private let ipaPath = "/private/var/mobile/Containers/Data/Application/DEF-456/Documents/AltStore/com.ncs.gbox/Refreshed.ipa"

    private func plan(method: TrollStoreHelperPlan.InstallMethod = .custom,
                      force: Bool = false,
                      helper: String? = nil,
                      ipa: String? = nil,
                      executable: Bool = true) throws -> TrollStoreHelperPlan
    {
        let helperPath = helper ?? self.helperPath
        let ipaPath = ipa ?? self.ipaPath

        return try TrollStoreHelperPlan(
            helperURL: URL(fileURLWithPath: helperPath),
            ipaURL: URL(fileURLWithPath: ipaPath),
            method: method,
            force: force,
            // The *existing* files are the fixtures, not whatever was passed in: that is how
            // "helper missing" / "ipa missing" are simulated.
            fileExists: { $0 == self.helperPath || $0 == self.ipaPath },
            isExecutable: { _ in executable }
        )
    }

    // MARK: argv

    /// TrollStore's helper takes the .ipa as the **last** argument and only understands
    /// `force` / `installd` as markers (RootHelper/main.m, `install` branch).
    func testCustomMethodArguments() throws {
        let plan = try self.plan()

        XCTAssertEqual(plan.arguments, ["trollstorehelper", "install", self.ipaPath])
        XCTAssertEqual(plan.journalDescription, "install " + self.ipaPath)
    }

    func testForceAndInstalldArguments() throws {
        let plan = try self.plan(method: .installd, force: true)

        XCTAssertEqual(plan.arguments,
                       ["trollstorehelper", "install", "force", "installd", self.ipaPath])
        XCTAssertTrue(plan.isInstalldMethod)
    }

    /// The default is TrollStore's own default: "use system method when specified, otherwise
    /// use custom method". Custom registers the app as System, which is what makes a
    /// fake-signed app launchable.
    func testDefaultMethodIsCustom() throws {
        XCTAssertFalse(try self.plan().isInstalldMethod)
    }

    // MARK: Planning errors

    func testMissingIpaIsReportedBeforeAnythingRuns() {
        XCTAssertThrowsError(try self.plan(ipa: "/nope/Refreshed.ipa")) { error in
            guard case TrollStoreHelperPlan.PlanningError.ipaMissing(let path) = error else {
                return XCTFail("unexpected error: \(error)")
            }
            XCTAssertEqual(path, "/nope/Refreshed.ipa")
        }
    }

    func testMissingHelperIsReported() {
        XCTAssertThrowsError(try self.plan(helper: "/Applications/TrollStore.app/trollstorehelper")) { error in
            guard case TrollStoreHelperPlan.PlanningError.helperMissing(let tried) = error else {
                return XCTFail("unexpected error: \(error)")
            }
            XCTAssertEqual(tried, ["/Applications/TrollStore.app/trollstorehelper"])
            XCTAssertTrue(String(describing: error).contains("trollstorehelper"))
        }
    }

    /// A helper that exists but lost its executable bit (TrollStore installs it setuid root,
    /// so this means someone chmod'ed it) must be reported as such, not spawned.
    func testNonExecutableHelperIsReported() {
        XCTAssertThrowsError(try self.plan(executable: false)) { error in
            guard case TrollStoreHelperPlan.PlanningError.helperNotExecutable(let path) = error else {
                return XCTFail("unexpected error: \(error)")
            }
            XCTAssertEqual(path, self.helperPath)
        }
    }

    // MARK: Candidate paths

    func testCandidatesCoverContainersAndApplicationsWithoutDuplicates() {
        let candidates = TrollStoreHelperPlan.candidateHelperPaths(applicationBundlePaths: [
            "/var/containers/Bundle/Application/ABC-123/TrollStore.app",
            "/Applications/TrollStore.app"
        ])

        XCTAssertEqual(candidates, [
            "/var/containers/Bundle/Application/ABC-123/TrollStore.app/trollstorehelper",
            "/Applications/TrollStore.app/trollstorehelper",
            "/Applications/TrollStoreLite.app/trollstorehelper",
            "/var/jb/Applications/TrollStore.app/trollstorehelper",
            "/var/jb/Applications/TrollStoreLite.app/trollstorehelper"
        ])
    }

    func testAllCandidatesIncludeTrollStoreHelperLiteAndRoothideCLI() {
        let candidates = TrollStoreHelperPlan.allCandidateHelperPaths(
            applicationBundlePaths: ["/var/containers/Bundle/Application/.jbroot-0123456789abcdef/Applications/TrollStoreLite.app"],
            roothideRootPaths: ["/var/containers/Bundle/Application/.jbroot-0123456789abcdef"]
        )

        XCTAssertEqual(
            candidates.first,
            "/var/containers/Bundle/Application/.jbroot-0123456789abcdef/Applications/TrollStoreLite.app/trollstorehelper"
        )
        XCTAssertTrue(candidates.contains("/var/containers/Bundle/Application/.jbroot-0123456789abcdef/Applications/TrollStoreLite.app/trollstorehelper_lite"))
        XCTAssertTrue(candidates.contains("/usr/local/bin/trollstorehelper_lite"))
        XCTAssertTrue(candidates.contains("/var/jb/usr/local/bin/trollstorehelper_lite"))
        XCTAssertTrue(candidates.contains("/var/containers/Bundle/Application/.jbroot-0123456789abcdef/usr/local/bin/trollstorehelper_lite"))
        XCTAssertEqual(Set(candidates).count, candidates.count)
    }

    func testTrollStoreDetectionFromInfoPlist() {
        XCTAssertTrue(TrollStoreHelperPlan.isTrollStoreApp(
            infoPlist: ["CFBundleIdentifier": "com.opa334.TrollStore"]
        ))
        XCTAssertTrue(TrollStoreHelperPlan.isTrollStoreApp(
            infoPlist: ["CFBundleIdentifier": "COM.OPA334.TROLLSTORELITE"]
        ))
        XCTAssertFalse(TrollStoreHelperPlan.isTrollStoreApp(
            infoPlist: ["CFBundleIdentifier": "com.ncs.gbox"]
        ))
        XCTAssertFalse(TrollStoreHelperPlan.isTrollStoreApp(infoPlist: [:]))
    }

    // MARK: Exit codes

    /// 173 and 180 are the two that used to look like "the app is broken".
    func testKnownExitCodesAreExplained() {
        XCTAssertTrue(TrollStoreHelperPlan.meaning(ofExitCode: 173).contains("ldid"))
        XCTAssertTrue(TrollStoreHelperPlan.meaning(ofExitCode: 180).contains("encrypted"))
        XCTAssertTrue(TrollStoreHelperPlan.meaning(ofExitCode: 185).contains("CoreTrust"))
        XCTAssertTrue(TrollStoreHelperPlan.meaning(ofExitCode: -1).contains("root"))
        XCTAssertFalse(TrollStoreHelperPlan.meaning(ofExitCode: 0).isEmpty)
    }

    func testUnknownExitCodeStillReadable() {
        XCTAssertTrue(TrollStoreHelperPlan.meaning(ofExitCode: 77).contains("77"))
    }

    /// 182/184 mean "installed, but…" — they must not fail the operation.
    func testWarningCodes() {
        XCTAssertTrue(TrollStoreHelperPlan.isWarningExitCode(182))
        XCTAssertTrue(TrollStoreHelperPlan.isWarningExitCode(184))
        XCTAssertFalse(TrollStoreHelperPlan.isWarningExitCode(0))
        XCTAssertFalse(TrollStoreHelperPlan.isWarningExitCode(185))
    }

    // MARK: Diagnosis rules

    /// The exact text installd produced on device must resolve to the CoreTrust rule, and the
    /// rule must point at the helper rather than telling the user to reinstall the app.
    func testNoCodeSignatureResolvesToCoreTrustRule() {
        let description = "Failed to verify code signature of /private/var/installd/Library/Caches/"
            + "com.apple.mobile.installd.staging/temp.5Wm2jq/extracted/Payload/App.app : "
            + "0xe800801c (No code signature found.)"

        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 13,
                                 localizedDescription: description,
                                 stage: .installation)

        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "install.coretrustFakesignNotTrusted")
        XCTAssertTrue(resolution.rootCause.explanation.contains("CoreTrust"))
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("TrollStore") })
    }

    /// Same error, but flattened into the LibMISErrorNumber form also present in the log.
    func testLibMISErrorNumberResolvesToCoreTrustRule() {
        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 13,
                                 localizedDescription: "ApplicationVerificationFailed",
                                 userInfo: ["LibMISErrorNumber": "-402620388"],
                                 stage: .installation)

        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "install.coretrustFakesignNotTrusted")
    }

    /// …but an expired-certificate style signature rejection must keep its old rule.
    func testOtherSignatureRejectionsKeepTheGenericRule() {
        let input = FailureInput(domain: DiagnosisRules.miInstallerErrorDomain,
                                 code: 1,
                                 localizedDescription: "ApplicationVerificationFailed",
                                 stage: .installation)

        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "install.signatureRejected")
    }

    func testMissingHelperResolvesToHelperMissing() {
        let input = FailureInput(domain: TrollStoreHelperPlan.errorDomain,
                                 code: Int(TrollStoreHelperPlan.OwnCode.helperMissing.rawValue),
                                 localizedDescription: "TrollStore's helper is not installed",
                                 stage: .installation)

        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "install.trollstoreHelperMissing")
        XCTAssertTrue(resolution.rootCause.explanation.contains("trollstorehelper"))
    }

    func testSpawnFailureResolvesToSpawnRule() {
        let input = FailureInput(domain: TrollStoreHelperPlan.errorDomain,
                                 code: Int(TrollStoreHelperPlan.OwnCode.launchFailed.rawValue),
                                 localizedDescription: "posix_spawn failed",
                                 stage: .installation)

        XCTAssertEqual(DiagnosisRules.resolve(input).ruleID, "install.trollstoreHelperSpawnFailed")
    }

    /// The helper's status code is carried through to the title so 173/180 stay legible.
    func testHelperStatusIsCarriedIntoTheReport() {
        let input = FailureInput(domain: TrollStoreHelperPlan.errorDomain,
                                 code: 180,
                                 localizedDescription: "helper failed",
                                 stage: .installation)

        let resolution = DiagnosisRules.resolve(input)
        XCTAssertEqual(resolution.ruleID, "install.trollstoreHelperFailed")
        XCTAssertTrue(resolution.rootCause.title.contains("180"))
        XCTAssertTrue(resolution.rootCause.explanation.contains("encrypted"))
    }

    func testHelperDomainDoesNotSwallowOtherFailures() {
        let input = FailureInput(domain: DiagnosisRules.posixErrorDomain,
                                 code: 1,
                                 localizedDescription: "Operation not permitted",
                                 stage: .installation)

        XCTAssertNotEqual(DiagnosisRules.resolve(input).ruleID, "install.trollstoreHelperFailed")
    }

    // MARK: Apple returning HTML (log 7, 11:00 / 11:01)

    func testHTMLResponseHasItsOwnRule() {
        let input = FailureInput(domain: DiagnosisRules.cocoaErrorDomain,
                                 code: 3840,
                                 localizedDescription: "Encountered unknown tag html on line 1",
                                 stage: .authentication)

        let resolution = DiagnosisRules.resolve(input)

        XCTAssertEqual(resolution.ruleID, "appleApi.htmlInsteadOfPlist")
        XCTAssertTrue(resolution.rootCause.explanation.contains("HTML"))
        XCTAssertTrue(resolution.rootCause.remediation.contains { $0.contains("sign out") })
    }

    func testHTMLRuleDoesNotCatchNormalPlistErrors() {
        let input = FailureInput(domain: DiagnosisRules.cocoaErrorDomain,
                                 code: 3840,
                                 localizedDescription: "Encountered unknown tag plist on line 1",
                                 stage: .authentication)

        XCTAssertNotEqual(DiagnosisRules.resolve(input).ruleID, "appleApi.htmlInsteadOfPlist")
    }

    func testTrollStoreLiteAndRoothidePathsSupported() {
        XCTAssertTrue(TrollStoreHelperPlan.wellKnownApplicationPaths.contains("/var/jb/Applications/TrollStoreLite.app"))
        XCTAssertTrue(TrollStoreHelperPlan.wellKnownApplicationPaths.contains("/Applications/TrollStoreLite.app"))
        XCTAssertTrue(TrollStoreHelperPlan.bundleIdentifiers.contains("com.opa334.TrollStoreLite"))

        XCTAssertTrue(TrollStoreHelperPlan.isRoothideJailbreakRootDirectoryName(".jbroot-1234567890ABCDEF"))
        XCTAssertTrue(TrollStoreHelperPlan.isRoothideJailbreakRootDirectoryName(".jbroot-0123456789abcdef"))
        XCTAssertFalse(TrollStoreHelperPlan.isRoothideJailbreakRootDirectoryName(".jbroot-short"))
        XCTAssertFalse(TrollStoreHelperPlan.isRoothideJailbreakRootDirectoryName("jbroot-1234567890abcdef"))
        XCTAssertFalse(TrollStoreHelperPlan.isRoothideJailbreakRootDirectoryName(".jbroot-1234567890abcdeg"))
    }
}
