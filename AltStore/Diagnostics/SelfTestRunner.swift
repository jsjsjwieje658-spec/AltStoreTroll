//
//  SelfTestRunner.swift
//  AltStore (fork: embedded AltServer)
//
//  The Settings self-test: it runs the probes the readiness checks consume and,
//  when something fails, records a DiagnosisReport describing *which* piece is
//  missing. This is the difference between "server not ready" and "server not
//  ready because mobileinstall SPI is absent".
//

import Foundation
import UIKit

import AltStoreCore
import AltSign

final class SelfTestRunner {
    static let shared = SelfTestRunner()

    private let engine = ReadinessEngine()

    private init() {}

    /// Runs probes off the main thread, then reports on the main thread.
    func run(completion: @escaping (ReadinessReport) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async {
            let installationProbePassed = LocalAppInstaller.shared.probeInstallationAPI()
            let profilesDirectoryWritable = LocalAppInstaller.shared.probeProfilesDirectoryWritability()

            // Anisette needs a real AuthKit round-trip; run it and let
            // LocalAnisetteProvider record the diagnosis on failure.
            let semaphore = DispatchSemaphore(value: 0)
            var anisetteError: Error?

            Task {
                do {
                    _ = try await LocalAnisetteProvider.shared.requestAnisetteData()
                } catch {
                    anisetteError = error
                }
                semaphore.signal()
            }

            _ = semaphore.wait(timeout: .now() + 20)

            if let anisetteError = anisetteError {
                DiagnosisRecorder.shared.record(anisetteError,
                                                operation: "selfTest.anisette",
                                                app: nil,
                                                stageOverride: .anisette)
            }

            var environment = AppReadinessEnvironment.make(includeProbes: false)
            environment.installSPIProbePassed = installationProbePassed
            environment.profilesDirectoryWritable = profilesDirectoryWritable
            environment.embeddedServerState = EmbeddedServer.shared.state.lifecycle
            environment.anisetteLastResult = LocalAnisetteProvider.shared.lastResult
            environment.anisetteLastError = LocalAnisetteProvider.shared.lastErrorDescription

            let report = self.engine.evaluate(environment)

            DispatchQueue.main.async {
                completion(report)
            }
        }
    }
}
