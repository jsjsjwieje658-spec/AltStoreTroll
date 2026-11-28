//
//  AuthenticationOperation.swift
//  AltStore
//
//  Created by Riley Testut on 6/5/19.
//  Copyright © 2019 Riley Testut. All rights reserved.
//

import Foundation
import Roxas
import Network

import AltStoreCore
import AltSign

private extension UIColor
{
    static let altInvertedPrimary = UIColor(named: "SettingsHighlighted")!
}

typealias AuthenticationError = AuthenticationErrorCode.Error
enum AuthenticationErrorCode: Int, ALTErrorEnum, CaseIterable
{
    case noTeam
    case noCertificate
    
    case missingPrivateKey
    case missingCertificate
    
    var errorFailureReason: String {
        switch self {
        case .noTeam: return NSLocalizedString("Your Apple ID has no developer teams.", comment: "")
        case .noCertificate: return NSLocalizedString("The developer certificate could not be found.", comment: "")
        case .missingPrivateKey: return NSLocalizedString("The certificate's private key could not be found.", comment: "")
        case .missingCertificate: return NSLocalizedString("The certificate could not be found.", comment: "")
        }
    }
}

@objc(AuthenticationOperation)
class AuthenticationOperation: ResultOperation<(ALTTeam, ALTCertificate, ALTAppleAPISession)>, @unchecked Sendable
{
    let context: AuthenticatedOperationContext
    
    private weak var presentingViewController: UIViewController?
    
    private lazy var navigationController: UINavigationController = {
        let navigationController = self.storyboard.instantiateViewController(withIdentifier: "navigationController") as! UINavigationController
        navigationController.isModalInPresentation = true
        return navigationController
    }()
    
    private lazy var storyboard = UIStoryboard(name: "Authentication", bundle: nil)
    
    private var appleIDEmailAddress: String?
    private var appleIDPassword: String?
    private var shouldShowInstructions = false
    
    private let operationQueue = OperationQueue()
    
    private var submitCodeAction: UIAlertAction?
    
    init(context: AuthenticatedOperationContext, presentingViewController: UIViewController?)
    {
        self.context = context
        self.presentingViewController = presentingViewController
        
        super.init()
        
        self.context.authenticationOperation = self
        self.operationQueue.name = "com.altstore.AuthenticationOperation"
        self.progress.totalUnitCount = 4
    }
    
    override func main()
    {
        super.main()
        
        if let error = self.context.error
        {
            self.finish(.failure(error))
            return
        }
                
        // Sign In
        self.signIn() { (result) in
            guard !self.isCancelled else { return self.finish(.failure(OperationError.cancelled)) }
            
            switch result
            {
            case .failure(let error): self.finish(.failure(error))
            case .success((let account, let session)):
                self.context.session = session
                self.progress.completedUnitCount += 1
                
                // Fetch Team
                self.fetchTeam(for: account, session: session) { (result) in
                    guard !self.isCancelled else { return self.finish(.failure(OperationError.cancelled)) }
                    
                    switch result
                    {
                    case .failure(let error): self.finish(.failure(error))
                    case .success(let team):
                        self.context.team = team
                        self.progress.completedUnitCount += 1
                        
                        // Fetch Certificate
                        self.fetchCertificate(for: team, session: session) { (result) in
                            guard !self.isCancelled else { return self.finish(.failure(OperationError.cancelled)) }
                            
                            switch result
                            {
                            case .failure(let error): self.finish(.failure(error))
                            case .success(let certificate):
                                self.context.certificate = certificate
                                self.progress.completedUnitCount += 1
                                       
                                // Register Device
                                self.registerCurrentDevice(for: team, session: session) { (result) in
                                    guard !self.isCancelled else { return self.finish(.failure(OperationError.cancelled)) }
                                    
                                    switch result
                                    {
                                    case .failure(let error): self.finish(.failure(error))
                                    case .success:
                                        self.progress.completedUnitCount += 1
                                        
                                        // Save account/team to disk.
                                        self.save(team) { (result) in
                                            guard !self.isCancelled else { return self.finish(.failure(OperationError.cancelled)) }
                                            
                                            switch result
                                            {
                                            case .failure(let error): self.finish(.failure(error))
                                            case .success:
                                                // Must cache App IDs _after_ saving account/team to disk.
                                                self.cacheAppIDs(team: team, session: session) { (result) in
                                                    let result = result.map { _ in (team, certificate, session) }
                                                    self.finish(result)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    
    func save(_ altTeam: ALTTeam, completionHandler: @escaping (Result<Void, Error>) -> Void)
    {
        let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()
        context.performAndWait {
            do
            {
                let account: Account
                let team: Team
                
                if let tempAccount = Account.first(satisfying: NSPredicate(format: "%K == %@", #keyPath(Account.identifier), altTeam.account.identifier), in: context)
                {
                    account = tempAccount
                }
                else
                {
                    account = Account(altTeam.account, context: context)
                }
                
                if let tempTeam = Team.first(satisfying: NSPredicate(format: "%K == %@", #keyPath(Team.identifier), altTeam.identifier), in: context)
                {
                    team = tempTeam
                }
                else
                {
                    team = Team(altTeam, account: account, context: context)
                }
                
                account.update(account: altTeam.account)
                
                if let providedEmailAddress = self.appleIDEmailAddress
                {
                    // Save the user's provided email address instead of the one associated with their account (which may be outdated).
                    account.appleID = providedEmailAddress
                }
                
                team.update(team: altTeam)
                                
                try context.save()
                
                completionHandler(.success(()))
            }
            catch
            {
                completionHandler(.failure(error))
            }
        }
    }
    
    override func finish(_ result: Result<(ALTTeam, ALTCertificate, ALTAppleAPISession), Error>)
    {
        guard !self.isFinished else { return }
        
        switch result
        {
        case .failure(let error): Logger.sideload.error("Failed to authenticate account. \(error.localizedDescription, privacy: .public)")
        case .success((let team, _, _)): Logger.sideload.notice("Authenticated account for team \(team.identifier, privacy: .public).")
        }
        
        let context = DatabaseManager.shared.persistentContainer.newBackgroundContext()
        context.perform {
            do
            {
                let (altTeam, altCertificate, session) = try result.get()
                
                guard
                    let account = Account.first(satisfying: NSPredicate(format: "%K == %@", #keyPath(Account.identifier), altTeam.account.identifier), in: context),
                    let team = Team.first(satisfying: NSPredicate(format: "%K == %@", #keyPath(Team.identifier), altTeam.identifier), in: context)
                else { throw AuthenticationError(.noTeam) }
                
                // Account
                account.isActiveAccount = true
                
                let otherAccountsFetchRequest = Account.fetchRequest() as NSFetchRequest<Account>
                otherAccountsFetchRequest.predicate = NSPredicate(format: "%K != %@", #keyPath(Account.identifier), account.identifier)
                
                let otherAccounts = try context.fetch(otherAccountsFetchRequest)
                for account in otherAccounts
                {
                    account.isActiveAccount = false
                }
                
                // Team
                team.isActiveTeam = true
                
                let otherTeamsFetchRequest = Team.fetchRequest() as NSFetchRequest<Team>
                otherTeamsFetchRequest.predicate = NSPredicate(format: "%K != %@", #keyPath(Team.identifier), team.identifier)
                
                let otherTeams = try context.fetch(otherTeamsFetchRequest)
                for team in otherTeams
                {
                    team.isActiveTeam = false
                }
                
                let activeAppsMinimumVersion = OperatingSystemVersion(majorVersion: 13, minorVersion: 3, patchVersion: 1)
                if team.type == .free, ProcessInfo.processInfo.isOperatingSystemAtLeast(activeAppsMinimumVersion)
                {
                    UserDefaults.standard.activeAppsLimit = InstalledApp.freeAccountActiveAppsLimit
                }
                else
                {
                    UserDefaults.standard.activeAppsLimit = nil
                }
                
                // Save
                try context.save()
                
                // Update keychain
                Keychain.shared.appleIDEmailAddress = self.appleIDEmailAddress ?? altTeam.account.appleID // Prefer the user's provided email address over the one associated with their account (which may be outdated).
                Keychain.shared.appleIDPassword = self.appleIDPassword
                
                Keychain.shared.signingCertificate = altCertificate.p12Data()
                Keychain.shared.signingCertificatePassword = altCertificate.machineIdentifier
                
                // Everything below presents UI and starts the next operations, so it must
                // not run on this Core Data queue: it used to, which put the entire
                // post-authentication pipeline (and `ALTApplication`'s profile parsing)
                // on a private background context queue, and left the crash reports ending
                // exactly at the last line that path logs.
                DispatchQueue.main.async {
                    self.showInstructionsIfNecessary() { (didShowInstructions) in

                        let signer = ALTSigner(team: altTeam, certificate: altCertificate)
                        // Refresh screen must go last since a successful refresh will cause the app to quit.
                        self.showRefreshScreenIfNecessary(signer: signer, session: session) { (didShowRefreshAlert) in
                            super.finish(result)

                            DispatchQueue.main.async {
                                self.navigationController.dismiss(animated: true, completion: nil)
                            }
                        }
                    }
                }
            }
            catch
            {
                super.finish(result)
                
                DispatchQueue.main.async {
                    self.navigationController.dismiss(animated: true, completion: nil)
                }
            }
        }
    }
}

private extension AuthenticationOperation
{
    func present(_ viewController: UIViewController) -> Bool
    {
        guard let presentingViewController = self.presentingViewController else { return false }
        
        self.navigationController.view.tintColor = .altInvertedPrimary
        
        if self.navigationController.viewControllers.isEmpty
        {
            guard presentingViewController.presentedViewController == nil else { return false }
            
            self.navigationController.setViewControllers([viewController], animated: false)            
            presentingViewController.present(self.navigationController, animated: true, completion: nil)
        }
        else
        {
            viewController.navigationItem.leftBarButtonItem = nil
            self.navigationController.pushViewController(viewController, animated: true)
        }
        
        return true
    }
}

private extension AuthenticationOperation
{
    func signIn(completionHandler: @escaping (Result<(ALTAccount, ALTAppleAPISession), Swift.Error>) -> Void)
    {
        func authenticate()
        {
            DispatchQueue.main.async {
                let authenticationViewController = self.storyboard.instantiateViewController(withIdentifier: "authenticationViewController") as! AuthenticationViewController
                authenticationViewController.authenticationHandler = { (appleID, password, completionHandler) in
                    self.authenticate(appleID: appleID, password: password) { (result) in
                        completionHandler(result)
                    }
                }
                authenticationViewController.completionHandler = { (result) in
                    if let (account, session, password) = result
                    {
                        // We presented the Auth UI and the user signed in.
                        // In this case, we'll assume we should show the instructions again.
                        self.shouldShowInstructions = true
                        
                        self.appleIDPassword = password
                        completionHandler(.success((account, session)))
                    }
                    else
                    {
                        completionHandler(.failure(OperationError.cancelled))
                    }
                }
                
                if !self.present(authenticationViewController)
                {
                    completionHandler(.failure(OperationError.notAuthenticated))
                }
            }
        }
        
        if let appleID = Keychain.shared.appleIDEmailAddress, let password = Keychain.shared.appleIDPassword
        {
            Logger.sideload.notice("Authenticating Apple ID...")
            
            self.authenticate(appleID: appleID, password: password) { (result) in
                switch result
                {
                case .success((let account, let session)):
                    self.appleIDPassword = password
                    completionHandler(.success((account, session)))
                    
                case .failure(ALTAppleAPIError.incorrectCredentials), .failure(ALTAppleAPIError.appSpecificPasswordRequired):
                    authenticate()
                    
                case .failure(let error):
                    completionHandler(.failure(error))
                }
            }
        }
        else
        {
            authenticate()
        }
    }
    
    func authenticate(appleID: String, password: String, completionHandler: @escaping (Result<(ALTAccount, ALTAppleAPISession), Swift.Error>) -> Void)
    {
        self.appleIDEmailAddress = appleID

        self.performAuthentication(appleID: appleID, password: password, isFallbackRetry: false, completionHandler: completionHandler)
    }

    /// Sign-in with one provider-fallback retry.
    ///
    /// AltSign reports *every* GSA identity problem as
    /// `ALTAppleAPIErrorAuthenticationHandshakeFailed` (code 20) — see the failure
    /// branches in ALTAppleAPI+Authentication.m — so this is the only place where a
    /// wrong/expired anisette identity becomes visible. When that happens and
    /// AuthKit was the provider, switch to anisette-v3 and try exactly once more;
    /// otherwise the user only ever sees "Failed to perform authentication
    /// handshake with server" with no way forward.
    private func performAuthentication(appleID: String,
                                       password: String,
                                       isFallbackRetry: Bool,
                                       completionHandler: @escaping (Result<(ALTAccount, ALTAppleAPISession), Swift.Error>) -> Void)
    {
        let fetchAnisetteDataOperation = FetchAnisetteDataOperation(context: self.context)
        fetchAnisetteDataOperation.resultHandler = { (result) in
            switch result
            {
            case .failure(let error): completionHandler(.failure(error))
            case .success(let anisetteData):
                let verificationHandler: ((@escaping (String?) -> Void) -> Void)?
                
                if let presentingViewController = self.presentingViewController
                {
                    verificationHandler = { (completionHandler) in
                        DispatchQueue.main.async {
                            let alertController = UIAlertController(title: NSLocalizedString("Please enter the 6-digit verification code that was sent to your Apple devices.", comment: ""), message: nil, preferredStyle: .alert)
                            alertController.addTextField { (textField) in
                                textField.autocorrectionType = .no
                                textField.autocapitalizationType = .none
                                textField.keyboardType = .numberPad
                                
                                NotificationCenter.default.addObserver(self, selector: #selector(AuthenticationOperation.textFieldTextDidChange(_:)), name: UITextField.textDidChangeNotification, object: textField)
                            }
                            
                            let submitAction = UIAlertAction(title: NSLocalizedString("Continue", comment: ""), style: .default) { (action) in
                                let textField = alertController.textFields?.first
                                
                                let code = textField?.text ?? ""
                                completionHandler(code)
                            }
                            submitAction.isEnabled = false
                            alertController.addAction(submitAction)
                            self.submitCodeAction = submitAction
                            
                            alertController.addAction(UIAlertAction(title: RSTSystemLocalizedString("Cancel"), style: .cancel) { (action) in
                                completionHandler(nil)
                            })
                            
                            if self.navigationController.presentingViewController != nil
                            {
                                self.navigationController.present(alertController, animated: true, completion: nil)
                            }
                            else
                            {
                                presentingViewController.present(alertController, animated: true, completion: nil)
                            }
                        }
                    }
                }
                else
                {
                    // No view controller to present security code alert, so don't provide verificationHandler.
                    verificationHandler = nil
                }
                    
                ALTAppleAPI.shared.authenticate(appleID: appleID, password: password, anisetteData: anisetteData,
                                                verificationHandler: verificationHandler) { (account, session, error) in
                    if let account = account, let session = session
                    {
                        completionHandler(.success((account, session)))
                        return
                    }

                    let failure = error ?? OperationError.unknown()

                    if !isFallbackRetry, Self.isAnisetteRelatedFailure(failure)
                    {
                        // -80046 is the app-token refusal Apple started returning on
                        // 2026-10-21 for non-Mac ADI; anything else in this family is a
                        // handshake/identity problem. Both are fixed by a different
                        // identity, so drop the cached one and retry exactly once.
                        let nsError = failure as NSError
                        if AltSignAppleAPIErrorCode.isAppTokenRefused(domain: nsError.domain, code: nsError.code)
                        {
                            LocalAnisetteProvider.shared.markTokenRefused(reason: nsError.localizedDescription)
                        }
                        else
                        {
                            LocalAnisetteProvider.shared.markAuthKitRejected()
                        }

                        Logger.sideload.notice("Apple refused the anisette identity (\(nsError.code)); re-provisioning and retrying sign-in once...")
                        self.performAuthentication(appleID: appleID, password: password, isFallbackRetry: true, completionHandler: completionHandler)
                    }
                    else
                    {
                        // Record the failure itself: without this the export contains only
                        // "server started" events, which is exactly what made the original
                        // report impossible to interpret.
                        DiagnosisRecorder.shared.record(failure,
                                                        operation: "authenticate",
                                                        app: nil,
                                                        stageOverride: .authentication,
                                                        extraEvidence: [
                                                            DiagnosisEvidence(key: "authentication.retriedWithFallback", value: isFallbackRetry ? "yes" : "no"),
                                                            DiagnosisEvidence(key: "anisette.provider", value: LocalAnisetteProvider.shared.lastProvider?.rawValue ?? "none"),
                                                            DiagnosisEvidence(key: "anisette.fallbackProvisioned", value: LocalAnisetteProvider.shared.isProvisionedWithFallback ? "yes" : "no"),
                                                            // The -80046 report could not be diagnosed because these
                                                            // three facts were either absent or redacted.
                                                            DiagnosisEvidence(key: "anisette.platform",
                                                                              value: AnisetteClientInfo(raw: AnisetteV3Client.shared.clientInfo).platform.rawValue),
                                                            DiagnosisEvidence(key: "anisette.providerHost",
                                                                              value: AnisetteV3Client.shared.selectedProviderHost ?? "none"),
                                                            DiagnosisEvidence(key: "anisette.retriedWithMacADI",
                                                                              value: (isFallbackRetry && LocalAnisetteProvider.shared.lastProvider == .anisetteV3) ? "yes" : "no"),
                                                            DiagnosisEvidence(key: "error.domain", value: (failure as NSError).domain),
                                                            DiagnosisEvidence(key: "error.code", value: "\((failure as NSError).code)")
                                                        ])
                        completionHandler(.failure(Self.reportedFailure(failure, retried: isFallbackRetry)))
                    }
                }
            }
        }

        self.operationQueue.addOperation(fetchAnisetteDataOperation)
    }

    /// Replaces the opaque GSA text ("This action cannot be completed at this time.")
    /// with what actually happened, once the automatic provider retry has been used up.
    /// The original error stays attached as the underlying error, so the diagnosis still
    /// sees domain/code -80046.
    private static func reportedFailure(_ error: Swift.Error, retried: Bool) -> Swift.Error {
        let nsError = error as NSError
        guard AltSignAppleAPIErrorCode.isAppTokenRefused(domain: nsError.domain, code: nsError.code) else {
            return error
        }

        let message = retried
            ? NSLocalizedString("Apple refused the signing token for every anisette identity this device could reach (-80046). Apple only issues it to macOS anisette data since 22 Oct 2026 — open Diagnosis for the exact provider and the fix.", comment: "")
            : NSLocalizedString("Apple refused the signing token for this anisette identity (-80046). Open Diagnosis for the fix.", comment: "")

        return NSError(domain: nsError.domain,
                       code: nsError.code,
                       userInfo: [
                            NSLocalizedDescriptionKey: message,
                            NSUnderlyingErrorKey: nsError
                       ])
    }

    /// True when the failure means "Apple did not accept the identity we presented",
    /// i.e. a different anisette provider can still fix it.
    ///
    /// The numbers come from AltSign's `NSError+ALTErrors.h` at the pinned commit
    /// (see ForkKit.Support.AltSignAppleAPIErrorCode): 3020
    /// (`authenticationHandshakeFailed`) and 3021 (`invalidAnisetteData`). An earlier
    /// version of this check compared against 20 and therefore never matched, which
    /// is why the provider fallback had no effect on device.
    private static func isAnisetteRelatedFailure(_ error: Swift.Error) -> Bool {
        let nsError = error as NSError
        return AltSignAppleAPIErrorCode.isAnisetteRelated(domain: nsError.domain, code: nsError.code)
    }

    func fetchTeam(for account: ALTAccount, session: ALTAppleAPISession, completionHandler: @escaping (Result<ALTTeam, Swift.Error>) -> Void)
    {
        func selectTeam(from teams: [ALTTeam])
        {
            if let team = teams.first(where: { $0.type == .individual })
            {
                return completionHandler(.success(team))
            }
            else if let team = teams.first(where: { $0.type == .free })
            {
                return completionHandler(.success(team))
            }
            else if let team = teams.first
            {
                return completionHandler(.success(team))
            }
            else
            {
                return completionHandler(.failure(AuthenticationError(.noTeam)))
            }
        }

        ALTAppleAPI.shared.fetchTeams(for: account, session: session) { (teams, error) in
            switch Result(teams, error)
            {
            case .failure(let error): completionHandler(.failure(error))
            case .success(let teams):
                DatabaseManager.shared.persistentContainer.performBackgroundTask { (context) in
                    if let activeTeam = DatabaseManager.shared.activeTeam(in: context), let altTeam = teams.first(where: { $0.identifier == activeTeam.identifier })
                    {
                        completionHandler(.success(altTeam))
                    }
                    else
                    {
                        selectTeam(from: teams)
                    }
                }
            }
        }
    }
    
    func fetchCertificate(for team: ALTTeam, session: ALTAppleAPISession, completionHandler: @escaping (Result<ALTCertificate, Swift.Error>) -> Void)
    {
        func requestCertificate()
        {
            let machineName = "AltStore - " + UIDevice.current.name
            ALTAppleAPI.shared.addCertificate(machineName: machineName, to: team, session: session) { (certificate, error) in
                do
                {
                    let certificate = try Result(certificate, error).get()
                    guard let privateKey = certificate.privateKey else { throw AuthenticationError(.missingPrivateKey) }
                    
                    ALTAppleAPI.shared.fetchCertificates(for: team, session: session) { (certificates, error) in
                        do
                        {
                            let certificates = try Result(certificates, error).get()
                            
                            guard let certificate = certificates.first(where: { $0.serialNumber == certificate.serialNumber }) else {
                                throw AuthenticationError(.missingCertificate)
                            }
                            
                            certificate.privateKey = privateKey
                            completionHandler(.success(certificate))
                        }
                        catch
                        {
                            completionHandler(.failure(error))
                        }
                    }
                }
                catch
                {
                    completionHandler(.failure(error))
                }
            }
        }
        
        func replaceCertificate(from certificates: [ALTCertificate])
        {
            guard let certificate = certificates.first(where: { $0.machineName?.starts(with: "AltStore") == true }) ?? certificates.first else { return completionHandler(.failure(AuthenticationError(.noCertificate))) }
            
            ALTAppleAPI.shared.revoke(certificate, for: team, session: session) { (success, error) in
                if let error = error, !success
                {
                    completionHandler(.failure(error))
                }
                else
                {
                    requestCertificate()
                }
            }
        }
        
        ALTAppleAPI.shared.fetchCertificates(for: team, session: session) { (certificates, error) in
            do
            {
                let certificates = try Result(certificates, error).get()
                
                if
                    let data = Keychain.shared.signingCertificate,
                    let localCertificate = ALTCertificate(p12Data: data, password: nil),
                    let certificate = certificates.first(where: { $0.serialNumber == localCertificate.serialNumber })
                {
                    // We have a certificate stored in the keychain and it hasn't been revoked.
                    localCertificate.machineIdentifier = certificate.machineIdentifier
                    completionHandler(.success(localCertificate))
                }
                else if
                    let serialNumber = Keychain.shared.signingCertificateSerialNumber,
                    let privateKey = Keychain.shared.signingCertificatePrivateKey,
                    let certificate = certificates.first(where: { $0.serialNumber == serialNumber })
                {
                    // LEGACY
                    // We have the private key for one of the certificates, so add it to certificate and use it.
                    certificate.privateKey = privateKey
                    completionHandler(.success(certificate))
                }
                else if
                    let serialNumber = Bundle.main.object(forInfoDictionaryKey: Bundle.Info.certificateID) as? String,
                    let certificate = certificates.first(where: { $0.serialNumber == serialNumber }),
                    let machineIdentifier = certificate.machineIdentifier,
                    FileManager.default.fileExists(atPath: Bundle.main.certificateURL.path),
                    let data = try? Data(contentsOf: Bundle.main.certificateURL),
                    let localCertificate = ALTCertificate(p12Data: data, password: machineIdentifier)
                {
                    // We have an embedded certificate that hasn't been revoked.
                    localCertificate.machineIdentifier = machineIdentifier
                    completionHandler(.success(localCertificate))
                }
                else if certificates.isEmpty
                {
                    // No certificates, so request a new one.
                    requestCertificate()
                }
                else
                {
                    // We don't have private keys for any of the certificates,
                    // so we need to revoke one and create a new one.
                    replaceCertificate(from: certificates)
                }
            }
            catch
            {
                completionHandler(.failure(error))
            }
        }
    }
    
    func registerCurrentDevice(for team: ALTTeam, session: ALTAppleAPISession, completionHandler: @escaping (Result<ALTDevice, Error>) -> Void)
    {
        let resolution = DeviceIdentity.resolution()

        guard let udid = resolution.udid else {
            DiagnosisRecorder.shared.recordEvent("No device UDID could be resolved",
                                                 stage: .authentication,
                                                 evidence: [
                                                    DiagnosisEvidence(key: "device.udidSource", value: "none"),
                                                    DiagnosisEvidence(key: "device.udidRejected", value: Self.describeRejected(resolution))
                                                 ])
            return completionHandler(.failure(OperationError.unknownUDID))
        }

        // Registering a non-hardware identifier is what made every install fail with
        // 0xE8008015: the profile is issued for that identifier, installd compares the
        // *hardware* UDID and refuses. Sign-in is allowed to continue (the session and
        // certificate are still useful), but the diagnosis must say it loudly.
        if !resolution.isUsable || resolution.source?.isHardwareBacked != true
        {
            DiagnosisRecorder.shared.recordEvent("Signing device is not this iPhone's hardware UDID",
                                                 stage: .authentication,
                                                 evidence: [
                                                    DiagnosisEvidence(key: "device.udid", value: udid),
                                                    DiagnosisEvidence(key: "device.udidSource", value: resolution.source?.rawValue ?? "none"),
                                                    DiagnosisEvidence(key: "device.udidRejected", value: Self.describeRejected(resolution))
                                                 ])
        }
        else
        {
            Logger.sideload.notice("Using hardware UDID \(udid, privacy: .public) (\(resolution.source?.rawValue ?? "unknown", privacy: .public))")
        }
        
        let deviceName = UIDevice.current.name

        ALTAppleAPI.shared.fetchDevices(for: team, types: [.iphone, .ipad], session: session) { (devices, error) in
            do
            {
                let devices = try Result(devices, error).get()

                // Compare in canonical form: Apple upper-cases UDIDs, pairing records may
                // hand them out with separators, and an exact string compare silently
                // "misses" a device that is in fact registered.
                let identifiers = devices.map { $0.identifier }
                switch DeviceRegistration.outcome(udid: udid, listedIdentifiers: identifiers)
                {
                case .found(let identifier):
                    if let device = devices.first(where: { $0.identifier == identifier })
                    {
                        return completionHandler(.success(device))
                    }
                    completionHandler(.success(ALTDevice(name: deviceName, identifier: identifier, type: .iphone)))

                case .alreadyRegistered, .notRegistered, .failed:
                    // `.failed` cannot occur without an error from `addDevice`, which has
                    // not run yet — registering is the only sensible next step.
                    self.registerDevice(named: deviceName, udid: udid, team: team, session: session, completionHandler: completionHandler)
                }
            }
            catch
            {
                completionHandler(.failure(error))
            }
        }
    }

    /// Registers the hardware UDID, tolerating Apple's "already exists".
    ///
    /// `addDevice.action` answers resultCode 35 ("… already exists") whenever the UDID is
    /// on the team, including the common case where an earlier attempt in the same session
    /// registered it and `listDevices` has not caught up. AltSign maps that to 3006, which
    /// used to abort sign-in *after* a successful Apple ID + 2FA login — the device log of
    /// 2026-11-28 08:26 ends exactly there. Being registered is the state we want, so the
    /// pipeline continues with our UDID instead of failing.
    private func registerDevice(named name: String,
                                udid: String,
                                team: ALTTeam,
                                session: ALTAppleAPISession,
                                completionHandler: @escaping (Result<ALTDevice, Error>) -> Void)
    {
        ALTAppleAPI.shared.registerDevice(name: name, identifier: udid, type: .iphone, team: team, session: session) { (device, error) in
            if let device = device
            {
                return completionHandler(.success(device))
            }

            let nsError = (error ?? OperationError.unknown()) as NSError
            let outcome = DeviceRegistration.outcome(udid: udid,
                                                     listedIdentifiers: [],
                                                     errorDomain: nsError.domain,
                                                     errorCode: nsError.code,
                                                     errorDescription: nsError.localizedDescription)
            switch outcome
            {
            case .alreadyRegistered:
                DiagnosisRecorder.shared.recordEvent("Device already registered with the team (3006); continuing sign-in",
                                                     stage: .authentication,
                                                     evidence: [
                                                        DiagnosisEvidence(key: "device.udid", value: udid),
                                                        DiagnosisEvidence(key: "device.registration", value: "already-registered"),
                                                        DiagnosisEvidence(key: "device.registrationCode", value: "\(nsError.code)")
                                                     ])
                completionHandler(.success(ALTDevice(name: name, identifier: udid, type: .iphone)))

            case .failed, .found, .notRegistered:
                self.recordRegistrationFailure(nsError, udid: udid)
                completionHandler(.failure(nsError))
            }
        }
    }

    private func recordRegistrationFailure(_ error: NSError, udid: String)
    {
        DiagnosisRecorder.shared.record(error,
                                        operation: "authenticate",
                                        app: nil,
                                        stageOverride: .authentication,
                                        extraEvidence: [
                                            DiagnosisEvidence(key: "device.udid", value: udid),
                                            DiagnosisEvidence(key: "device.registration", value: "failed"),
                                            DiagnosisEvidence(key: "device.registrationCode", value: "\(error.code)"),
                                            DiagnosisEvidence(key: "error.domain", value: error.domain)
                                        ])
    }
    
    /// Renders rejected UDID candidates as one evidence string.
    private static func describeRejected(_ resolution: DeviceIdentity.Resolution) -> String
    {
        guard !resolution.rejected.isEmpty else { return "none" }
        return resolution.rejected.map { "\($0.value) [\($0.source.rawValue)]" }.joined(separator: ", ")
    }

    func cacheAppIDs(team: ALTTeam, session: ALTAppleAPISession, completionHandler: @escaping (Result<Void, Error>) -> Void)
    {
        let fetchAppIDsOperation = FetchAppIDsOperation(context: self.context)
        fetchAppIDsOperation.resultHandler = { (result) in
            do
            {
                let (_, context) = try result.get()
                try context.save()
                
                completionHandler(.success(()))
            }
            catch
            {
                completionHandler(.failure(error))
            }
        }
        
        self.operationQueue.addOperation(fetchAppIDsOperation)
    }
    
    func showInstructionsIfNecessary(completionHandler: @escaping (Bool) -> Void)
    {
        guard self.shouldShowInstructions else { return completionHandler(false) }
        
        DispatchQueue.main.async {
            let instructionsViewController = self.storyboard.instantiateViewController(withIdentifier: "instructionsViewController") as! InstructionsViewController
            instructionsViewController.showsBottomButton = true
            instructionsViewController.completionHandler = {
                completionHandler(true)
            }
            
            if !self.present(instructionsViewController)
            {
                completionHandler(false)
            }
        }
    }
    
    /// The running app's own bundle, loaded at most once per launch.
    ///
    /// `ALTApplication(fileURL:)` reads `embedded.mobileprovision` and logs
    ///    "Error loading provisioning profile from disk: … there is no such file"
    /// through NSLog when the file is absent — which it is for this fork, because the app was
    /// installed without an embedded profile. `showRefreshScreenIfNecessary` runs before *every*
    /// authenticated operation, so log 9 contains the same three lines (app + widget + widget)
    /// dozens of times and they drown out the real errors. Caching keeps one copy of the noise.
    private static let runningApplication: ALTApplication? = ALTApplication(fileURL: Bundle.main.bundleURL)

    func showRefreshScreenIfNecessary(signer: ALTSigner, session: ALTAppleAPISession, completionHandler: @escaping (Bool) -> Void)
    {
        guard let application = Self.runningApplication, let provisioningProfile = application.provisioningProfile else { return completionHandler(false) }
        
        // If we're not using the same certificate used to install AltStore, warn user that they need to refresh.
        guard !provisioningProfile.certificates.contains(signer.certificate) else { return completionHandler(false) }
        
#if DEBUG
        completionHandler(false)
#else
        DispatchQueue.main.async {
            let context = AuthenticatedOperationContext(context: self.context)
            context.operations.removeAllObjects() // Prevent deadlock due to endless waiting on previous operations to finish.
            
            let refreshViewController = self.storyboard.instantiateViewController(withIdentifier: "refreshAltStoreViewController") as! RefreshAltStoreViewController
            refreshViewController.context = context
            refreshViewController.completionHandler = { _ in
                completionHandler(true)
            }
            
            if !self.present(refreshViewController)
            {
                completionHandler(false)
            }
        }
#endif
    }
}

extension AuthenticationOperation
{
    @objc func textFieldTextDidChange(_ notification: Notification)
    {
        guard let textField = notification.object as? UITextField else { return }
        
        self.submitCodeAction?.isEnabled = (textField.text ?? "").count == 6
    }
}
