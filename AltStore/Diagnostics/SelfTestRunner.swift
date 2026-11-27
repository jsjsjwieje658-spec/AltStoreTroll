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
    ///
    /// Everything here is awaited instead of using a blocking semaphore: the
    /// anisette probe can now go through the anisette-v3 fallback (provisioning
    /// round-trip), which legitimately takes longer than the 20 s a semaphore
    /// tolerated and would have reported a false failure.
    func run(completion: @escaping (ReadinessReport) -> Void) {
        Task {
            // Probes only touch the file system / LaunchServices.
            let installationProbePassed = await Task.detached(priority: .userInitiated) {
                LocalAppInstaller.shared.probeInstallationAPI()
            }.value

            _ = await Task.detached(priority: .userInitiated) {
                LocalAppInstaller.shared.probeProfilesDirectoryWritability()
            }.value

            // Anisette needs a real round-trip (AuthKit first, then the anisette-v3
            // fallback); LocalAnisetteProvider records the diagnosis on failure.
            do {
                _ = try await LocalAnisetteProvider.shared.requestAnisetteData()
            } catch {
                DiagnosisRecorder.shared.record(error,
                                                operation: "selfTest.anisette",
                                                app: nil,
                                                stageOverride: .anisette)
            }

            // Building the environment reads Core Data, which belongs on the main queue.
            await MainActor.run {
                var environment = AppReadinessEnvironment.make(includeProbes: false)
                environment.installSPIProbePassed = installationProbePassed
                environment.embeddedServerState = EmbeddedServer.shared.state.lifecycle

                completion(self.engine.evaluate(environment))
            }
        }
    }
}
