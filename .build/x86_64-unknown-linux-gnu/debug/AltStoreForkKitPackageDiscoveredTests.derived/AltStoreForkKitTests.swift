import XCTest
@testable import AltStoreForkKitTests

fileprivate extension AltStoreBundleIdentifierTests {
    @available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
    static nonisolated(unsafe) let __allTests__AltStoreBundleIdentifierTests = [
        ("testAppExtensionsAreTreatedAsAltStore", testAppExtensionsAreTreatedAsAltStore),
        ("testCanonicalIdentifiersAreRecognised", testCanonicalIdentifiersAreRecognised),
        ("testLookAlikeIdentifiersAreRejected", testLookAlikeIdentifiersAreRejected),
        ("testRunningBundleIdentifierDefaultsToCurrentProcess", testRunningBundleIdentifierDefaultsToCurrentProcess),
        ("testTeamPrefixedIdentifiersAreRecognised", testTeamPrefixedIdentifiersAreRecognised),
        ("testUnrelatedAppsAreRejected", testUnrelatedAppsAreRejected)
    ]
}

fileprivate extension DiagnosisEngineTests {
    @available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
    static nonisolated(unsafe) let __allTests__DiagnosisEngineTests = [
        ("testEnvironmentCausesAreDeduplicatedAndAppended", testEnvironmentCausesAreDeduplicatedAndAppended),
        ("testEvidenceIsPreservedInExport", testEvidenceIsPreservedInExport),
        ("testReportRoundTripsThroughJSON", testReportRoundTripsThroughJSON),
        ("testSummaryNamesOperationAppAndStage", testSummaryNamesOperationAppAndStage)
    ]
}

fileprivate extension DiagnosisLogStoreTests {
    @available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
    static nonisolated(unsafe) let __allTests__DiagnosisLogStoreTests = [
        ("testAppendAndLoad", testAppendAndLoad),
        ("testClearEmptiesStore", testClearEmptiesStore),
        ("testCorruptLineDoesNotBreakHistory", testCorruptLineDoesNotBreakHistory),
        ("testEntryCapKeepsNewest", testEntryCapKeepsNewest),
        ("testLoadRecentLimitsResult", testLoadRecentLimitsResult),
        ("testSensitiveEvidenceIsRedactedBeforeWrite", testSensitiveEvidenceIsRedactedBeforeWrite)
    ]
}

fileprivate extension DiagnosisRedactorTests {
    @available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
    static nonisolated(unsafe) let __allTests__DiagnosisRedactorTests = [
        ("testMasksSensitiveKeys", testMasksSensitiveKeys),
        ("testRedactsUserInfoDictionary", testRedactsUserInfoDictionary),
        ("testTruncatesLongValues", testTruncatesLongValues)
    ]
}

fileprivate extension DiagnosisRulesTests {
    @available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
    static nonisolated(unsafe) let __allTests__DiagnosisRulesTests = [
        ("testAppleGSA22410", testAppleGSA22410),
        ("testAppleHTTP429", testAppleHTTP429),
        ("testCocoaWriteNoPermission", testCocoaWriteNoPermission),
        ("testInstallationFailedMapsToInstalldStage", testInstallationFailedMapsToInstalldStage),
        ("testLaunchServicesUnimplementedOnIOS26", testLaunchServicesUnimplementedOnIOS26),
        ("testMIInstallerBundleIDMismatch", testMIInstallerBundleIDMismatch),
        ("testMIInstallerSignatureRejection", testMIInstallerSignatureRejection),
        ("testMIInstallerUnknownKeepsInstalldText", testMIInstallerUnknownKeepsInstalldText),
        ("testOfflineNetwork", testOfflineNetwork),
        ("testOutOfSpacePOSIX", testOutOfSpacePOSIX),
        ("testSandboxPermissionDenied", testSandboxPermissionDenied),
        ("testUnderlyingWrapperIsUnwrapped", testUnderlyingWrapperIsUnwrapped),
        ("testUnknownFallsBackButKeepsError", testUnknownFallsBackButKeepsError),
        ("testXPCInterrupted", testXPCInterrupted)
    ]
}

fileprivate extension DiagnosisStageInferenceTests {
    @available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
    static nonisolated(unsafe) let __allTests__DiagnosisStageInferenceTests = [
        ("testInstallationDomains", testInstallationDomains),
        ("testKeywordInference", testKeywordInference),
        ("testNetworkDomainMapsToAuthentication", testNetworkDomainMapsToAuthentication),
        ("testUnknownWhenNothingMatches", testUnknownWhenNothingMatches)
    ]
}

fileprivate extension LoopbackChannelTests {
    @available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
    static nonisolated(unsafe) let __allTests__LoopbackChannelTests = [
        ("testBufferedDataIsReturnedImmediately", testBufferedDataIsReturnedImmediately),
        ("testCloseFailsPendingReads", testCloseFailsPendingReads),
        ("testPairPropagatesCloseToBothEnds", testPairPropagatesCloseToBothEnds),
        ("testPartialWriteKeepsReadParked", testPartialWriteKeepsReadParked),
        ("testReadParksUntilDataArrives", testReadParksUntilDataArrives),
        ("testReadsAreServedInFIFOOrder", testReadsAreServedInFIFOOrder),
        ("testWriteAfterCloseIsRejected", testWriteAfterCloseIsRejected),
        ("testZeroLengthReadCompletesImmediately", testZeroLengthReadCompletesImmediately)
    ]
}

fileprivate extension ReadinessEngineTests {
    @available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
    static nonisolated(unsafe) let __allTests__ReadinessEngineTests = [
        ("testAnisetteStates", testAnisetteStates),
        ("testExpiredAppWarns", testExpiredAppWarns),
        ("testExpiringSessionWarns", testExpiringSessionWarns),
        ("testFailedServerCarriesLastError", testFailedServerCarriesLastError),
        ("testFullyConfiguredEnvironmentIsReady", testFullyConfiguredEnvironmentIsReady),
        ("testHeadlineMentionsBlockedItem", testHeadlineMentionsBlockedItem),
        ("testIncompleteMobileInstallSPIBlocks", testIncompleteMobileInstallSPIBlocks),
        ("testLowDiskBlocksAndTightDiskWarns", testLowDiskBlocksAndTightDiskWarns),
        ("testMissingNoSandboxIsWarningNotBlocked", testMissingNoSandboxIsWarningNotBlocked),
        ("testMissingPlatformEntitlementBlocks", testMissingPlatformEntitlementBlocks),
        ("testMissingSigningIdentityBlocks", testMissingSigningIdentityBlocks),
        ("testNotSignedInBlocksAccount", testNotSignedInBlocksAccount),
        ("testServerCategorySortsFirst", testServerCategorySortsFirst),
        ("testStoppedServerBlocks", testStoppedServerBlocks)
    ]
}

fileprivate extension SelfInstallStagerTests {
    @available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
    static nonisolated(unsafe) let __allTests__SelfInstallStagerTests = [
        ("testDirectoryIsRejected", testDirectoryIsRejected),
        ("testEmptyFileIsRejected", testEmptyFileIsRejected),
        ("testStageCopiesWithUniqueName", testStageCopiesWithUniqueName),
        ("testStagedFileCount", testStagedFileCount),
        ("testStaleFilesAreRemovedButFreshOnesKept", testStaleFilesAreRemovedButFreshOnesKept),
        ("testTooLargeIsRejected", testTooLargeIsRejected)
    ]
}
@available(*, deprecated, message: "Not actually deprecated. Marked as deprecated to allow inclusion of deprecated tests (which test deprecated functionality) without warnings")
func __AltStoreForkKitTests__allTests() -> [XCTestCaseEntry] {
    return [
        testCase(AltStoreBundleIdentifierTests.__allTests__AltStoreBundleIdentifierTests),
        testCase(DiagnosisEngineTests.__allTests__DiagnosisEngineTests),
        testCase(DiagnosisLogStoreTests.__allTests__DiagnosisLogStoreTests),
        testCase(DiagnosisRedactorTests.__allTests__DiagnosisRedactorTests),
        testCase(DiagnosisRulesTests.__allTests__DiagnosisRulesTests),
        testCase(DiagnosisStageInferenceTests.__allTests__DiagnosisStageInferenceTests),
        testCase(LoopbackChannelTests.__allTests__LoopbackChannelTests),
        testCase(ReadinessEngineTests.__allTests__ReadinessEngineTests),
        testCase(SelfInstallStagerTests.__allTests__SelfInstallStagerTests)
    ]
}