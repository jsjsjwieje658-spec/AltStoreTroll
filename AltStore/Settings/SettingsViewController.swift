//
//  SettingsViewController.swift
//  AltStore
//
//  Created by Riley Testut on 8/31/19.
//  Copyright © 2019 Riley Testut. All rights reserved.
//

import UIKit
import SafariServices
import MessageUI
import Intents
import IntentsUI

import AltStoreCore

extension SettingsViewController
{
    enum Section: Int, CaseIterable
    {
        // Round 15: the fork section moved to just above `debug`, i.e. the *bottom* of Settings,
        // as the user asked ("new features below the existing ones, not on top"). The enum order
        // still mirrors Settings.storyboard exactly, so every index can go straight to `super`.
        case signIn
        case account
        case patreon
        case display
        case instructions
        case techyThings
        case credits
        case support
        case macDirtyCow
        case fork
        case debug
    }

    /// Round 15: the five rows that replaced the tall `SettingsReadinessHeaderView` card,
    /// reordered so the *diagnostic* rows stay first and the new JIT row sits last.
    ///
    /// `moreDetail` used to be called "Apple ID"; the user asked for the name "More detail",
    /// because the row is a summary (App IDs / certificates / devices) rather than the account
    /// itself — the account is edited in the section above.
    /// The fork rows, **in the same order as the static cells in `Settings.storyboard`**.
    ///
    /// This table view is a *static* table: `UITableView` answers "how many rows?" from the
    /// storyboard, and `numberOfRowsInSection` must agree with it exactly. It is wrapped in a
    /// `UITableViewController`, so when a subclass overrides `numberOfRowsInSection` it also
    /// inherits the default `heightForRowAt`, which forwards straight to UIKit's own static data
    /// source. Advertising one row more than the storyboard has therefore does not produce a blank
    /// row — it makes UIKit ask its data source for row 5 while it only holds 5 cells (0…4), and
    /// `-[UITableViewDataSource tableView:heightForRowAtIndexPath:]` throws
    /// `NSRangeException: index 5 beyond bounds [0 .. 4]`. That is exactly the abort in
    /// AltStore-2026-12-01-142433 (SettingsViewController.tableView(_:heightForRowAt:) →
    /// UITableView prefetch → main-thread SIGABRT).
    ///
    /// **Invariant:** `ForkRow.allCases.count == Settings.storyboard` fork-section <tableViewCell>
    /// count. Round 26 added `kernelSandbox` to this enum but not a sixth cell to the storyboard,
    /// which broke it; `forkRowCount` below is now derived from the storyboard so the two cannot
    /// disagree again.
    enum ForkRow: Int, CaseIterable
    {
        case serverStatus
        case moreDetail
        case certificates
        case exportCertificate
        case enableJIT
        /// Round 26: the kernel/sandbox gate + measured sandbox state + ESign status.
        case kernelSandbox
    }

    /// Number of rows the storyboard's fork section actually contains.
    ///
    /// Read from the table view's own data source instead of `ForkRow.allCases.count`, so a row
    /// added to the enum without a matching static cell can never be advertised to UIKit. When the
    /// table view is not loaded yet (`nil`), the enum count is a safe upper bound only for callers
    /// that already know the cells exist; the table itself always has one by then.
    private var forkRowCount: Int
    {
        let storyboardCount = self.tableView?.numberOfRows(inSection: Section.fork.rawValue) ?? ForkRow.allCases.count
        let declaredCount = ForkRow.allCases.count
        if storyboardCount != declaredCount
        {
            // Loud, once, in the log: the invariant above is broken and the *storyboard* wins,
            // because UIKit is what would crash.
            Logger.main.error("Settings fork section has \(storyboardCount) static cells but ForkRow declares \(declaredCount) rows; using the storyboard count. Add/remove a cell in Settings.storyboard to fix.")
        }
        return storyboardCount
    }

    
    fileprivate enum AccountRow: Int, CaseIterable
    {
        case name
        case email
        case username
        case type
    }
    
    fileprivate enum CreditsRow: Int, CaseIterable
    {
        case developer
        case operations
        case designer
        case softwareLicenses
    }
    
    fileprivate enum TechyThingsRow: Int, CaseIterable
    {
        case errorLog
        /// Round 20: Settings → Server Alt. The order mirrors Settings.storyboard: the row sits
        /// directly under "View Diagnosis Log" and above "Clear Cache…".
        case altServerConsole
        case clearCache
    }
    
    fileprivate enum SupportRow: Int, CaseIterable
    {
        case contactUs
        case privacyPolicy
    }
    
    fileprivate enum DebugRow: Int, CaseIterable
    {
        case sendFeedback
        case refreshAttempts
        case responseCaching
        case manageInstalledApps
    }
}

class SettingsViewController: UITableViewController
{
    #if MARKETPLACE
    private var activeAccount: SocialWebAccount?
    #else
    private var activeTeam: Team?
    #endif
    
    private var prototypeHeaderFooterView: SettingsHeaderFooterView!
    
    /// Round 14: readiness report backing the "Status" row (see `cachedReadinessReport`).
    var _cachedReadinessReport: ReadinessReport?

    private var debugGestureCounter = 0
    private weak var debugGestureTimer: Timer?
    
    @IBOutlet private var accountNameLabel: UILabel!
    @IBOutlet private var accountUsernameLabel: UILabel!
    @IBOutlet private var accountEmailLabel: UILabel!
    @IBOutlet private var accountTypeLabel: UILabel!
    
    @IBOutlet private var enforceThreeAppLimitSwitch: UISwitch!
    @IBOutlet private var disableResponseCachingSwitch: UISwitch!
    @IBOutlet private var manageInstalledAppsSwitch: UISwitch!
    
    @IBOutlet private var mastodonButton: UIButton!
    @IBOutlet private var threadsButton: UIButton!
    @IBOutlet private var blueskyButton: UIButton!
    @IBOutlet private var twitterButton: UIButton!
    @IBOutlet private var githubButton: UIButton!
    
    @IBOutlet private var versionLabel: UILabel!
    
    override var preferredStatusBarStyle: UIStatusBarStyle {
        return .lightContent
    }
    
    required init?(coder aDecoder: NSCoder)
    {
        super.init(coder: aDecoder)
        
        NotificationCenter.default.addObserver(self, selector: #selector(SettingsViewController.openPatreonSettings(_:)), name: AppDelegate.openPatreonSettingsDeepLinkNotification, object: nil)
        NotificationCenter.default.addObserver(self, selector: #selector(SettingsViewController.openErrorLog(_:)), name: ToastView.openErrorLogNotification, object: nil)

        // Round 14: the status card in the table header is gone; these notifications now just
        // refresh the "Status" row's one-line summary.
        NotificationCenter.default.addObserver(self,
                                               selector: #selector(SettingsViewController.refreshStatusRow),
                                               name: EmbeddedServer.stateDidChangeNotification,
                                               object: nil)
        NotificationCenter.default.addObserver(self,
                                               selector: #selector(SettingsViewController.refreshStatusRow),
                                               name: DiagnosisRecorder.didRecordReportNotification,
                                               object: nil)
    }
    
    override func viewDidLoad()
    {
        super.viewDidLoad()
        
        let nib = UINib(nibName: "SettingsHeaderFooterView", bundle: nil)
        self.prototypeHeaderFooterView = nib.instantiate(withOwner: nil, options: nil)[0] as? SettingsHeaderFooterView
        
        self.tableView.register(nib, forHeaderFooterViewReuseIdentifier: "HeaderFooterView")
        
        let debugModeGestureRecognizer = UISwipeGestureRecognizer(target: self, action: #selector(SettingsViewController.handleDebugModeGesture(_:)))
        debugModeGestureRecognizer.delegate = self
        debugModeGestureRecognizer.direction = .up
        debugModeGestureRecognizer.numberOfTouchesRequired = 3
        self.tableView.addGestureRecognizer(debugModeGestureRecognizer)
        
        if let version = Bundle.main.object(forInfoDictionaryKey: "ALTVersion") as? String
        {
            self.versionLabel.text = NSLocalizedString(String(format: "Version %@", version), comment: "AltStore Version")
        }
        else if let installedApp = InstalledApp.fetchAltStore(in: DatabaseManager.shared.viewContext)
        {
            #if BETA
            // Only show build version for BETA builds.
            let localizedVersion = if let bundleVersion = Bundle.main.object(forInfoDictionaryKey: kCFBundleVersionKey as String) as? String {
                "\(installedApp.version) (\(bundleVersion))"
            }
            else {
                installedApp.localizedVersion
            }
            #else
            let localizedVersion = installedApp.version
            #endif
            
            self.versionLabel.text = NSLocalizedString(String(format: "Version %@", localizedVersion), comment: "AltStore Version")
        }
        else if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        {
            self.versionLabel.text = NSLocalizedString(String(format: "Version %@", version), comment: "AltStore Version")
        }
        else
        {
            self.versionLabel.text = nil
        }
        
        self.tableView.contentInset.bottom = 20

        self.update()
        
        if #available(iOS 15, *)
        {
            if let appearance = self.tabBarController?.tabBar.standardAppearance
            {
                appearance.stackedLayoutAppearance.normal.badgeBackgroundColor = .altPrimary
                self.navigationController?.tabBarItem.scrollEdgeAppearance = appearance
                
                // As of iOS 18.0 we also need to manually reset the tab bar's scrollEdgeAppearance to apply changes.
                self.tabBarController?.tabBar.scrollEdgeAppearance = nil
            }
            
            // We can only configure the contentMode for a button's background image from Interface Builder.
            // This works, but it means buttons don't visually highlight because there's no foreground image.
            // As a workaround, we manually set the foreground image + contentMode here.
            for button in [self.mastodonButton!, self.threadsButton!, self.blueskyButton!, self.twitterButton!, self.githubButton!]
            {
                // Get the assigned image from Interface Builder.
                let image = button.configuration?.background.image
                
                button.configuration = nil
                button.setImage(image, for: .normal)
                button.imageView?.contentMode = .scaleAspectFit
            }
        }
        
        if #available(iOS 26, *)
        {
            // Removes styling created by NavigationBar
            self.navigationController?.navigationBar.scrollEdgeAppearance = UINavigationBarAppearance()
            self.navigationController?.navigationBar.standardAppearance = UINavigationBarAppearance()
            
            let textAttributes = [NSAttributedString.Key.foregroundColor: UIColor.white]
            
            let appearance = UINavigationBarAppearance()
            appearance.configureWithDefaultBackground()
            appearance.shadowColor = nil
            appearance.titleTextAttributes = textAttributes
            appearance.largeTitleTextAttributes = textAttributes
            
            self.navigationItem.standardAppearance = appearance
            self.navigationItem.scrollEdgeAppearance = appearance
        }
    }
    

    override func viewWillAppear(_ animated: Bool)
    {
        super.viewWillAppear(animated)
        
        self.update()

        // The Status row caches its report; it is rebuilt through `cellForRowAt` on every
        // appearance, so just drop the cache (never `reloadRows`, see `refreshStatusRow`).
        self._cachedReadinessReport = nil
    }
}

private extension SettingsViewController
{
    func update()
    {
        #if MARKETPLACE
        
        if let account = DatabaseManager.shared.socialWebAccount()
        {
            self.accountNameLabel.text = account.name
            self.accountUsernameLabel.text = account.displayUsername
            self.accountTypeLabel.text = account.type.localizedName
            
            self.activeAccount = account
        }
        else
        {
            self.activeAccount = nil
        }
        
        #else
        
        if let team = DatabaseManager.shared.activeTeam()
        {
            self.accountNameLabel.text = team.name
            self.accountEmailLabel.text = team.account.appleID
            self.accountTypeLabel.text = team.type.localizedDescription
            
            self.activeTeam = team
        }
        else
        {
            self.activeTeam = nil
        }
        
        #endif
        
        self.enforceThreeAppLimitSwitch.isOn = !UserDefaults.standard.ignoreActiveAppsLimit
        self.disableResponseCachingSwitch.isOn = UserDefaults.standard.responseCachingDisabled
        self.manageInstalledAppsSwitch.isOn = UserDefaults.shared.shouldManageInstalledApps
        
        if self.isViewLoaded
        {
            self.tableView.reloadData()
        }
    }
    
    func prepare(_ settingsHeaderFooterView: SettingsHeaderFooterView, for section: Section, isHeader: Bool)
    {
        settingsHeaderFooterView.primaryLabel.isHidden = !isHeader
        settingsHeaderFooterView.secondaryLabel.isHidden = isHeader
        settingsHeaderFooterView.button.isHidden = true
        
        settingsHeaderFooterView.layoutMargins.bottom = isHeader ? 0 : 8
        
        switch section
        {
        case .signIn:
            if isHeader
            {
                #if MARKETPLACE
                settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("SOCIAL WEB (BETA)", comment: "")
                #else
                settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("ACCOUNT", comment: "")
                #endif
            }
            else
            {
                #if MARKETPLACE
                settingsHeaderFooterView.secondaryLabel.text = NSLocalizedString("Sign in with your social web account to like apps, updates, and news items in AltStore.", comment: "")
                #else
                settingsHeaderFooterView.secondaryLabel.text = NSLocalizedString("Sign in with your Apple ID to download apps from AltStore.", comment: "")
                #endif
            }
            
        case .patreon:
            if isHeader
            {
                settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("PATREON", comment: "")
            }
            else
            {
                settingsHeaderFooterView.secondaryLabel.text = NSLocalizedString("Receive access to beta versions of AltStore, Delta, and more by becoming a patron.", comment: "")
            }
            
        case .account:
            #if MARKETPLACE
            settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("SOCIAL WEB ACCOUNT (BETA)", comment: "")
            #else
            settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("ACCOUNT", comment: "")
            #endif
            
            settingsHeaderFooterView.button.setTitle(NSLocalizedString("SIGN OUT", comment: ""), for: .normal)
            settingsHeaderFooterView.button.addTarget(self, action: #selector(SettingsViewController.signOut(_:)), for: .primaryActionTriggered)
            settingsHeaderFooterView.button.isHidden = false
            
        case .display:
            if isHeader
            {
                settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("DISPLAY", comment: "")
            }
            else
            {
                settingsHeaderFooterView.secondaryLabel.text = NSLocalizedString("Personalize your AltStore experience by choosing an alternate app icon.", comment: "")
            }
            
            
        case .instructions:
            break
            
        case .techyThings:
            if isHeader
            {
                settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("TECHY THINGS", comment: "")
            }
            else
            {
                settingsHeaderFooterView.secondaryLabel.text = NSLocalizedString("Free up disk space by removing non-essential data, such as temporary files and backups for uninstalled apps.", comment: "")
            }
            
        case .credits:
            settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("CREDITS", comment: "")
            
        case .support:
            settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("SUPPORT", comment: "")
            
        case .macDirtyCow:
            if isHeader
            {
                settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("MACDIRTYCOW", comment: "")
            }
            else
            {
                settingsHeaderFooterView.secondaryLabel.text = NSLocalizedString("If you've removed the 3-sideloaded app limit via the MacDirtyCow exploit, disable this setting to sideload more than 3 apps at a time.", comment: "")
            }
            
        case .debug:
            settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("DEBUG", comment: "")

        case .fork:
            settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("STATUS & SIGNING", comment: "")
        }
    }
    
    func preferredHeight(for settingsHeaderFooterView: SettingsHeaderFooterView, in section: Section, isHeader: Bool) -> CGFloat
    {
        let widthConstraint = settingsHeaderFooterView.contentView.widthAnchor.constraint(equalToConstant: tableView.bounds.width)
        NSLayoutConstraint.activate([widthConstraint])
        defer { NSLayoutConstraint.deactivate([widthConstraint]) }
        
        self.prepare(settingsHeaderFooterView, for: section, isHeader: isHeader)
        
        let size = settingsHeaderFooterView.contentView.systemLayoutSizeFitting(UIView.layoutFittingCompressedSize)
        return size.height
    }
    
    func isSectionHidden(_ section: Section) -> Bool
    {
        #if MARKETPLACE
        
        switch section
        {
        case .instructions, .macDirtyCow: return true
        default: return false
        }
        
        #else
        
        switch section
        {
        case .macDirtyCow:
            let isHidden = !(UserDefaults.standard.isCowExploitSupported && UserDefaults.standard.isDebugModeEnabled)
            return isHidden
            
        default: return false
        }
        
        #endif
    }
}

private extension SettingsViewController
{
    func signIn()
    {
        #if MARKETPLACE
        
        Task<Void, Never> {
            do
            {
                try await FederationManager.shared.authenticate(presentingViewController: self)
            }
            catch is CancellationError
            {
                // Ignore
            }
            catch
            {
                await self.presentAlert(title: String(localized: "Unable to Sign In"), message: error.localizedDescription)
            }
            
            self.update()
        }
        
        #else
        
        AppManager.shared.authenticate(presentingViewController: self) { (result) in
            DispatchQueue.main.async {
                switch result
                {
                case .failure(OperationError.cancelled):
                    // Ignore
                    break
                    
                case .failure(let error):
                    DiagnosisRecorder.shared.recordActionFailure(
                        error,
                        operation: "signIn",
                        stage: .authentication
                    )
                    let toastView = ToastView(error: error)
                    toastView.opensErrorLog = true
                    toastView.show(in: self)
                    
                case .success(let (team, _, _)):
                    DiagnosisRecorder.shared.recordActionSuccess(
                        operation: "signIn",
                        title: "Signed in to Apple ID",
                        detail: "Team: \(team.name) (\(team.identifier))",
                        stage: .authentication
                    )
                }
                
                self.update()
            }
        }
        
        #endif
    }
    
    @objc func signOut(_ sender: UIBarButtonItem)
    {
        func signOut()
        {
            Task<Void, Never> {
                do
                {
                    #if MARKETPLACE
                    
                    await FederationManager.shared.signOut()
                    
                    #else
                    
                    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                        DatabaseManager.shared.signOut { (error) in
                            if let error
                            {
                                continuation.resume(throwing: error)
                            }
                            else
                            {
                                continuation.resume()
                            }
                        }
                    }

                    DiagnosisRecorder.shared.recordActionSuccess(
                        operation: "signOut",
                        title: "Signed out of Apple ID",
                        stage: .authentication
                    )
                    
                    #endif
                }
                catch
                {
                    DiagnosisRecorder.shared.recordActionFailure(
                        error,
                        operation: "signOut",
                        stage: .authentication
                    )
                    let toastView = ToastView(error: error)
                    toastView.show(in: self)
                }
                
                self.update()
            }
        }
        
        #if MARKETPLACE
        let message = NSLocalizedString("You will no longer be able to like apps, updates, and news items once you sign out.", comment: "")
        #else
        let message = NSLocalizedString("You will no longer be able to install or refresh apps once you sign out.", comment: "")
        #endif
        
        let alertController = UIAlertController(title: NSLocalizedString("Are you sure you want to sign out?", comment: ""), message: message, preferredStyle: .actionSheet)
        alertController.addAction(UIAlertAction(title: NSLocalizedString("Sign Out", comment: ""), style: .destructive) { _ in signOut() })
        alertController.addAction(.cancel)
        self.present(alertController, animated: true, completion: nil)
    }
    
    @IBAction func toggleEnforceThreeAppLimit(_ sender: UISwitch)
    {
        UserDefaults.standard.ignoreActiveAppsLimit = !sender.isOn
        
        if UserDefaults.standard.activeAppsLimit != nil
        {
            UserDefaults.standard.activeAppsLimit = InstalledApp.freeAccountActiveAppsLimit
        }

        DiagnosisRecorder.shared.recordActionSuccess(
            operation: "updateSetting",
            title: "Enforce 3-app limit: \(sender.isOn ? "On" : "Off")",
            stage: .settings
        )
    }
    
    @IBAction func toggleDisableResponseCaching(_ sender: UISwitch)
    {
        UserDefaults.standard.responseCachingDisabled = sender.isOn
        DiagnosisRecorder.shared.recordActionSuccess(
            operation: "updateSetting",
            title: "Disable response caching: \(sender.isOn ? "On" : "Off")",
            stage: .settings
        )
    }
    
    @IBAction func toggleManageInstalledApps(_ sender: UISwitch)
    {
        UserDefaults.shared.shouldManageInstalledApps = sender.isOn
        DiagnosisRecorder.shared.recordActionSuccess(
            operation: "updateSetting",
            title: "Manage installed apps: \(sender.isOn ? "On" : "Off")",
            stage: .settings
        )
    }
    
    func clearCache()
    {
        let alertController = UIAlertController(title: NSLocalizedString("Are you sure you want to clear AltStore's cache?", comment: ""),
                                                message: NSLocalizedString("This will remove all temporary files as well as backups for uninstalled apps.", comment: ""),
                                                preferredStyle: .actionSheet)
        alertController.addAction(UIAlertAction(title: UIAlertAction.cancel.title, style: UIAlertAction.cancel.style) { [weak self] _ in
            self?.tableView.indexPathForSelectedRow.map { self?.tableView.deselectRow(at: $0, animated: true) }
        })
        alertController.addAction(UIAlertAction(title: NSLocalizedString("Clear Cache", comment: ""), style: .destructive) { [weak self] _ in
            AppManager.shared.clearAppCache { result in
                DispatchQueue.main.async {
                    self?.tableView.indexPathForSelectedRow.map { self?.tableView.deselectRow(at: $0, animated: true) }
                    
                    switch result
                    {
                    case .success: break
                    case .failure(let error):
                        let alertController = UIAlertController(title: NSLocalizedString("Unable to Clear Cache", comment: ""), message: error.localizedDescription, preferredStyle: .alert)
                        alertController.addAction(.ok)
                        self?.present(alertController, animated: true)
                    }
                }
            }
        })
        
        self.present(alertController, animated: true)
    }
    
    @IBAction func handleDebugModeGesture(_ gestureRecognizer: UISwipeGestureRecognizer)
    {
        self.debugGestureCounter += 1
        self.debugGestureTimer?.invalidate()
        
        if self.debugGestureCounter >= 3
        {
            self.debugGestureCounter = 0
            
            UserDefaults.standard.isDebugModeEnabled.toggle()
            self.tableView.reloadData()
        }
        else
        {
            self.debugGestureTimer = Timer.scheduledTimer(withTimeInterval: 0.4, repeats: false) { [weak self] (timer) in
                self?.debugGestureCounter = 0
            }
        }
    }
    
    func openTwitter(username: String)
    {
        let twitterAppURL = URL(string: "twitter://user?screen_name=" + username)!
        UIApplication.shared.open(twitterAppURL, options: [:]) { (success) in
            if success
            {
                if let selectedIndexPath = self.tableView.indexPathForSelectedRow
                {
                    self.tableView.deselectRow(at: selectedIndexPath, animated: true)
                }
            }
            else
            {
                let safariURL = URL(string: "https://twitter.com/" + username)!
                
                let safariViewController = SFSafariViewController(url: safariURL)
                safariViewController.preferredControlTintColor = .altPrimary
                self.present(safariViewController, animated: true, completion: nil)
            }
        }
    }
    
    func openMastodon(username: String)
    {
        // Rely on universal links to open app.
        
        let components = username.split(separator: "@")
        guard components.count == 2 else { return }
        
        let server = String(components[1])
        let username = "@" + String(components[0])
        
        guard let serverURL = URL(string: "https://" + server) else { return }
        
        let mastodonURL = serverURL.appendingPathComponent(username)
        UIApplication.shared.open(mastodonURL, options: [:])
    }
    
    func openThreads(username: String)
    {
        // Rely on universal links to open app.
        
        let safariURL = URL(string: "https://www.threads.net/@" + username)!
        UIApplication.shared.open(safariURL, options: [:])
    }
    
    @IBAction func followAltStoreMastodon()
    {
        self.openMastodon(username: "@altstore@fosstodon.org")
    }
    
    @IBAction func followAltStoreThreads()
    {
        self.openThreads(username: "altstoreio")
    }
    
    @IBAction func followAltStoreBluesky()
    {
        let url = URL(string: "https://bsky.app/profile/altstore.io")!
        UIApplication.shared.open(url, options: [:])
    }
    
    @IBAction func followAltStoreTwitter()
    {
        self.openTwitter(username: "altstoreio")
    }
    
    @IBAction func followAltStoreGitHub()
    {
        let safariURL = URL(string: "https://github.com/altstoreio")!
        UIApplication.shared.open(safariURL, options: [:])
    }
}

private extension SettingsViewController
{
    @objc func openPatreonSettings(_ notification: Notification)
    {
        guard self.presentedViewController == nil else { return }
                
        UIView.performWithoutAnimation {
            self.navigationController?.popViewController(animated: false)
            self.performSegue(withIdentifier: "showPatreon", sender: nil)
        }
    }
    
    @objc func openErrorLog(_ notification: Notification)
    {
        guard self.presentedViewController == nil else { return }
        
        self.navigationController?.popViewController(animated: false)
        
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) {
            self.performSegue(withIdentifier: "showErrorLog", sender: nil)
        }
    }
}

extension SettingsViewController
{
    override func numberOfSections(in tableView: UITableView) -> Int
    {
        // Round 15 fix: the `+1` is gone.
        //
        // Round 14 moved the fork rows into Settings.storyboard but kept the `+1` that had been
        // needed while the section was built in code. It only did not crash because the `-1`
        // below (debug section hidden outside debug mode) cancelled it — with debug mode ON the
        // count was one too many, `Section.allCases[section]` ran past the end and the Settings
        // screen would trap. Every section is a storyboard section now, so the count is `super`
        // minus the hidden debug section and nothing else.
        var numberOfSections = super.numberOfSections(in: tableView)
        
        if !UserDefaults.standard.isDebugModeEnabled
        {
            numberOfSections -= 1
        }
        
        return numberOfSections
    }
    
    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int
    {
        let settingsSection = Section.allCases[section]
        switch settingsSection
        {
        case _ where isSectionHidden(settingsSection): return 0

        case .fork: return self.forkRowCount

        #if MARKETPLACE
        case .signIn: return (self.activeAccount == nil) ? 1 : 0
        case .account: return (self.activeAccount == nil) ? 0 : 4
        #else
        case .signIn: return (self.activeTeam == nil) ? 1 : 0
        case .account: return (self.activeTeam == nil) ? 0 : 4
        #endif
            
        default: return super.tableView(tableView, numberOfRowsInSection: section)
        }
    }
    
    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell
    {
        let settingsSection = Section.allCases[indexPath.section]

        let cell = super.tableView(tableView, cellForRowAt: indexPath)

        if settingsSection == .fork
        {
            self.configure(forkCell: cell, at: indexPath)
            return cell
        }
        
        switch settingsSection
        {
            
        #if MARKETPLACE
        case .signIn:  cell.textLabel?.text = String(localized: "Sign in with Social Web Account…")
        #endif
            
        default: break
        }
        
        return cell
    }
    
    override func tableView(_ tableView: UITableView, viewForHeaderInSection section: Int) -> UIView?
    {
        let settingsSection = Section.allCases[section]
        switch settingsSection
        {
        case _ where isSectionHidden(settingsSection): return nil
            
        #if MARKETPLACE
        case .signIn where self.activeAccount != nil: return nil
        case .account where self.activeAccount == nil: return nil
        #else
        case .signIn where self.activeTeam != nil: return nil
        case .account where self.activeTeam == nil: return nil
        #endif
            
        case .signIn, .account, .fork, .patreon, .display, .techyThings, .credits, .support, .macDirtyCow, .debug:
            let headerView = tableView.dequeueReusableHeaderFooterView(withIdentifier: "HeaderFooterView") as! SettingsHeaderFooterView
            self.prepare(headerView, for: settingsSection, isHeader: true)
            return headerView
            
        case .instructions: return nil
        }
    }
    
    override func tableView(_ tableView: UITableView, viewForFooterInSection section: Int) -> UIView?
    {
        let settingsSection = Section.allCases[section]
        switch settingsSection
        {
        case _ where isSectionHidden(settingsSection): return nil
            
        #if MARKETPLACE
        case .signIn where self.activeAccount != nil: return nil
        #else
        case .signIn where self.activeTeam != nil: return nil
        #endif
            
        case .signIn, .patreon, .display, .techyThings, .macDirtyCow:
            let footerView = tableView.dequeueReusableHeaderFooterView(withIdentifier: "HeaderFooterView") as! SettingsHeaderFooterView
            self.prepare(footerView, for: settingsSection, isHeader: false)
            return footerView
            
        case .fork, .account, .credits, .support, .debug, .instructions: return nil
        }
    }
    
    override func tableView(_ tableView: UITableView, heightForRowAt indexPath: IndexPath) -> CGFloat
    {
        let settingsSection = Section.allCases[indexPath.section]
        switch settingsSection
        {
        case .account:
            let row = AccountRow.allCases[indexPath.row]
            switch row
            {
            #if MARKETPLACE
            case .email: return 0.0
            #else
            case .username: return 0.0
            #endif
            default: break
            }
            
        default: break
        }
        
        return super.tableView(tableView, heightForRowAt: indexPath)
    }

    override func tableView(_ tableView: UITableView, heightForHeaderInSection section: Int) -> CGFloat
    {
        let settingsSection = Section.allCases[section]
        switch settingsSection
        {
        case _ where isSectionHidden(settingsSection): return 1.0
            
        #if MARKETPLACE
        case .signIn where self.activeAccount != nil: return 1.0
        case .account where self.activeAccount == nil: return 1.0
        #else
        case .signIn where self.activeTeam != nil: return 1.0
        case .account where self.activeTeam == nil: return 1.0
        #endif
            
        case .signIn, .account, .fork, .patreon, .display, .techyThings, .credits, .support, .macDirtyCow, .debug:
            let height = self.preferredHeight(for: self.prototypeHeaderFooterView, in: settingsSection, isHeader: true)
            return height
            
        case .instructions: return 0.0
        }
    }
    
    override func tableView(_ tableView: UITableView, heightForFooterInSection section: Int) -> CGFloat
    {
        let settingsSection = Section.allCases[section]
        switch settingsSection
        {
        case _ where isSectionHidden(settingsSection): return 1.0

        case .fork: return 0.0
        
        #if MARKETPLACE
        case .signIn where self.activeAccount != nil: return 1.0
        case .account where self.activeAccount == nil: return 1.0
        #else
        case .signIn where self.activeTeam != nil: return 1.0
        case .account where self.activeTeam == nil: return 1.0
        #endif
            
        case .signIn, .patreon, .display, .techyThings, .macDirtyCow:
            let height = self.preferredHeight(for: self.prototypeHeaderFooterView, in: settingsSection, isHeader: false)
            return height
            
        case .account, .credits, .support, .debug, .instructions: return 0.0
        }
    }
}

extension SettingsViewController
{
    override func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath)
    {
        let settingsSection = Section.allCases[indexPath.section]

        if settingsSection == .fork
        {
            self.perform(forkRow: ForkRow.allCases[indexPath.row])
            return
        }

        switch settingsSection
        {
        case .fork: break  // handled above

        case .signIn: 
            self.signIn()
            
        case .techyThings:
            let row = TechyThingsRow.allCases[indexPath.row]
            switch row
            {
            case .errorLog: break

            case .altServerConsole:
                let console = AltServerConsoleViewController()
                self.navigationController?.pushViewController(console, animated: true)

                if let selectedIndexPath = self.tableView.indexPathForSelectedRow
                {
                    self.tableView.deselectRow(at: selectedIndexPath, animated: true)
                }

            case .clearCache: self.clearCache()
            }
            
        case .credits:
            let row = CreditsRow.allCases[indexPath.row]
            switch row
            {
            case .developer: self.openMastodon(username: "@rileytestut@mastodon.social")
            case .operations: self.openThreads(username: "shanegill.io")
            case .designer: self.openTwitter(username: "1carolinemoore")
            case .softwareLicenses: break
            }
            
            if let selectedIndexPath = self.tableView.indexPathForSelectedRow
            {
                self.tableView.deselectRow(at: selectedIndexPath, animated: true)
            }
            
        case .support:
            let row = SupportRow.allCases[indexPath.row]
            switch row
            {
            case .contactUs:
                if MFMailComposeViewController.canSendMail()
                {
                    let mailViewController = MFMailComposeViewController()
                    mailViewController.mailComposeDelegate = self
                    mailViewController.setToRecipients(["support@altstore.io"])
                    
                    if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
                    {
                        mailViewController.setSubject("AltStore \(version) Feedback")
                    }
                    else
                    {
                        mailViewController.setSubject("AltStore Feedback")
                    }
                    
                    self.present(mailViewController, animated: true, completion: nil)
                }
                else
                {
                    let toastView = ToastView(text: NSLocalizedString("Cannot Send Mail", comment: ""), detailText: nil)
                    toastView.show(in: self)
                }
                
            case .privacyPolicy:
                let safariURL = URL(string: "https://altstore.io/privacy")!
                UIApplication.shared.open(safariURL, options: [:])
            }
            
        case .debug:
            let row = DebugRow.allCases[indexPath.row]
            switch row
            {
            case .sendFeedback:
                if MFMailComposeViewController.canSendMail()
                {
                    let mailViewController = MFMailComposeViewController()
                    mailViewController.mailComposeDelegate = self
                    mailViewController.setToRecipients(["support@altstore.io"])
                    
                    if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
                    {
                        mailViewController.setSubject("AltStore Beta \(version) Feedback")
                    }
                    else
                    {
                        mailViewController.setSubject("AltStore Beta Feedback")
                    }
                    
                    self.present(mailViewController, animated: true, completion: nil)
                }
                else
                {
                    let toastView = ToastView(text: NSLocalizedString("Cannot Send Mail", comment: ""), detailText: nil)
                    toastView.show(in: self)
                }
                
            case .refreshAttempts, .responseCaching, .manageInstalledApps: break
            }
            
        case .account, .patreon, .display, .instructions, .macDirtyCow: break
        }
    }
}

extension SettingsViewController: MFMailComposeViewControllerDelegate
{
    func mailComposeController(_ controller: MFMailComposeViewController, didFinishWith result: MFMailComposeResult, error: Error?)
    {
        if let error = error
        {
            let toastView = ToastView(error: error)
            toastView.show(in: self)
        }
        
        controller.dismiss(animated: true, completion: nil)
    }
}

extension SettingsViewController: UIGestureRecognizerDelegate
{
    func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer) -> Bool
    {
        return true
    }
}

extension SettingsViewController: INUIAddVoiceShortcutViewControllerDelegate
{
    func addVoiceShortcutViewController(_ controller: INUIAddVoiceShortcutViewController, didFinishWith voiceShortcut: INVoiceShortcut?, error: Error?)
    {
        if let indexPath = self.tableView.indexPathForSelectedRow
        {
            self.tableView.deselectRow(at: indexPath, animated: true)
        }
        
        controller.dismiss(animated: true, completion: nil)
        
        guard let error = error else { return }
        
        let toastView = ToastView(error: error)
        toastView.show(in: self)
    }
    
    func addVoiceShortcutViewControllerDidCancel(_ controller: INUIAddVoiceShortcutViewController)
    {
        if let indexPath = self.tableView.indexPathForSelectedRow
        {
            self.tableView.deselectRow(at: indexPath, animated: true)
        }
        
        controller.dismiss(animated: true, completion: nil)
    }
}


// MARK: - Fork rows (Status · Apple ID · Certificates · Export for LiveContainer)

extension SettingsViewController
{
    /// Readiness is cheap (file-system probes only) but not free, and it runs on the main
    /// thread from a table-view data source, so cache it for the lifetime of one reload.
    var cachedReadinessReport: ReadinessReport {
        if let report = self._cachedReadinessReport { return report }
        let report = ReadinessEngine().evaluate(AppReadinessEnvironment.make())
        self._cachedReadinessReport = report
        return report
    }

    /// Fills one of the four `fork` rows.
    ///
    /// The cells themselves are **static cells in Settings.storyboard** (`style=Subtitle`,
    /// `customClass=InsetGroupTableViewCell`), so `textLabel` / `detailTextLabel` already exist and
    /// UIKit never has to be asked about an index path it does not know. Round 14 first tried to
    /// build these rows in code inside a code-only section; that crashed UIKit
    /// (`-tableview:indentationLevelForRowAtIndexPath:` throws for a static table view — ips
    /// 2026-11-28-130953 and -133342), so the rows moved into the storyboard instead.
    /// Round 18 — the five fork rows are one line each again.
    ///
    /// The user's list, verbatim: "bỏ chú thích bên dưới tên các mục đi cũng như xoá cứ tự cũ còn
    /// thừa để lại '>' giờ có tận 2 cái >". Both had one cause each:
    ///
    ///  * the sub-label was a second, 13 pt line — the rows are now plain `textLabel` cells, built
    ///    exactly like the original Settings rows (bold 17, rowHeight 51, `Next` chevron image);
    ///  * the second ">" came from setting `accessoryType = .disclosureIndicator` *and* the
    ///    storyboard cell already carrying the `Next` imageView. The accessory is gone; the chevron
    ///    is the one in the storyboard, like every row above.
    func configure(forkCell cell: UITableViewCell, at indexPath: IndexPath)
    {
        cell.accessoryType = .none

        // Round 22: `textLabel` again — the storyboard binds the row's label to the cell's
        // `textLabel` outlet (that is what `textLabel="fk18t-…"` in Settings.storyboard means), so
        // this is the same label the storyboard shows, and it needs no lookup that could pick the
        // wrong view. See `ensureChevron(on:)` for the chevron itself.
        let label = cell.textLabel
        label?.numberOfLines = 1

        // A static table can hand back a row index the enum does not have if the storyboard and
        // `ForkRow` ever drift; returning early leaves a blank row, which is survivable, where
        // `ForkRow.allCases[indexPath.row]` would trap and take the whole screen down.
        guard indexPath.row < self.forkRowCount, indexPath.row < ForkRow.allCases.count else
        {
            Self.ensureChevron(on: cell)
            return
        }

        // Round 23 — visual pass on the Settings tab.
        //
        // Everything here is *code*, deliberately: round 21 changed these five cells in
        // Settings.storyboard (removed their `IBUITableViewCellStyleDefault` / `textLabel` binding)
        // and the tab died on device before it drew, with no .ips. A symbol in the title and a
        // tinted chevron go through `attributedText` and `tintColor`, which cannot change how the
        // cells are unarchived.
        let row = ForkRow.allCases[indexPath.row]
        switch row
        {
        case .serverStatus:
            let report = self.cachedReadinessReport
            // Round 20, user's wording: the row is called **Alt Status** (it was "Status — unknown",
            // and "Status" alone was ambiguous next to the server section above it). The state word
            // stays — now coloured, so the row reads at a glance.
            label?.attributedText = Self.forkTitle(symbol: "waveform.path.ecg",
                                                   title: NSLocalizedString("Alt Status", comment: ""),
                                                   detail: report.overall.localizedTitle,
                                                   detailColor: Self.color(for: report.overall))

        case .moreDetail:
            label?.attributedText = Self.forkTitle(symbol: "person.text.rectangle",
                                                   title: NSLocalizedString("More detail", comment: ""))

        case .certificates:
            label?.attributedText = Self.forkTitle(symbol: "checkmark.seal",
                                                   title: NSLocalizedString("Certificates", comment: ""))

        case .exportCertificate:
            label?.attributedText = Self.forkTitle(symbol: "square.and.arrow.up",
                                                   title: NSLocalizedString("Export Signing Certificate…", comment: ""))

        case .enableJIT:
            label?.attributedText = Self.forkTitle(symbol: "bolt.horizontal.fill",
                                                   title: NSLocalizedString("Enable JIT", comment: ""))

        case .kernelSandbox:
            // Same construction as every other fork row: an attributed title, so this row cannot
            // change how the storyboard cell is unarchived (see the comment at the top of this
            // method). The dump glyph matches the report-and-diagnostics nature of the screen.
            label?.attributedText = Self.forkTitle(symbol: "doc.text.magnifyingglass",
                                                   title: NSLocalizedString("Kernel & Sandbox", comment: ""))
        }

        Self.ensureChevron(on: cell)
    }

    /// One line: a small symbol, the row's name and (for Alt Status) the state word in colour.
    ///
    /// The symbol is a `NSTextAttachment`, so it lives inside the label's own text instead of being a
    /// second view competing with the storyboard's layout.
    private static func forkTitle(symbol: String,
                                  title: String,
                                  detail: String? = nil,
                                  detailColor: UIColor = .secondaryLabel) -> NSAttributedString
    {
        let text = NSMutableAttributedString()

        let configuration = UIImage.SymbolConfiguration(pointSize: 13, weight: .semibold)
        if let image = UIImage(systemName: symbol, withConfiguration: configuration)?
            .withTintColor(UIColor(white: 1.0, alpha: 0.85), renderingMode: .alwaysOriginal)
        {
            let attachment = NSTextAttachment()
            attachment.image = image
            attachment.bounds = CGRect(x: 0, y: -1.5, width: image.size.width, height: image.size.height)
            text.append(NSAttributedString(attachment: attachment))
        }

        text.append(NSAttributedString(string: (text.length > 0 ? "  " : "") + title,
                                       attributes: [.font: UIFont.boldSystemFont(ofSize: 17),
                                                    .foregroundColor: UIColor.white]))

        if let detail
        {
            text.append(NSAttributedString(string: "  " + detail,
                                           attributes: [.font: UIFont.systemFont(ofSize: 15, weight: .semibold),
                                                        .foregroundColor: detailColor]))
        }

        return text
    }

    /// Round 22: exactly one `>`, drawn by UIKit.
    ///
    /// Rounds 19–21 tried to make the storyboard's own `Next` image view visible (by name, by
    /// `isHidden`, by `alpha`, then by removing the cell's `IBUITableViewCellStyleDefault`). The
    /// last of those crashed the Settings tab on device — with the style removed the cell stops
    /// matching the static-table layout IB compiled, and the screen died before it was drawn.
    ///
    /// So the storyboard is back to the build-92 shape and the chevron no longer depends on it at
    /// all: `.disclosureIndicator` is drawn by `UITableView` itself in the accessory area, which is
    /// the one place a chevron cannot be hidden by a cell's content layout. The storyboard image
    /// view is hidden so a second chevron can never appear.
    private static func ensureChevron(on cell: UITableViewCell)
    {
        for subview in cell.contentView.subviews where subview is UIImageView
        {
            subview.isHidden = true
        }

        cell.accessoryView = nil
        cell.accessoryType = .disclosureIndicator
        // The system chevron follows `tintColor`; white at low alpha matches the `Next` asset the
        // other rows use, so the fork rows do not look like a different table.
        cell.tintColor = UIColor(white: 1.0, alpha: 0.45)
    }

    func perform(forkRow row: ForkRow)
    {
        defer {
            if let selectedIndexPath = self.tableView.indexPathForSelectedRow
            {
                self.tableView.deselectRow(at: selectedIndexPath, animated: true)
            }
        }

        switch row
        {
        case .serverStatus:
            let statusViewController = EmbeddedServerStatusViewController(style: .insetGrouped)
            self.navigationController?.pushViewController(statusViewController, animated: true)

        case .moreDetail:
            let viewController = SigningAccountViewController(mode: .moreDetail)
            self.navigationController?.pushViewController(viewController, animated: true)

        case .certificates:
            let viewController = SigningAccountViewController(mode: .certificates)
            self.navigationController?.pushViewController(viewController, animated: true)

        case .exportCertificate:
            self.exportSigningCertificateForLiveContainer()

        case .enableJIT:
            let viewController = JITViewController()
            self.navigationController?.pushViewController(viewController, animated: true)

        case .kernelSandbox:
            // KernelSandboxViewController exposes `init()` (the default initialiser is
            // unavailable and the coder path fatalErrors), and that init applies
            // `super.init(style: .insetGrouped)` itself. `UITableViewController()` takes no
            // arguments, so passing a style here is a compile error.
            let viewController = KernelSandboxViewController()
            self.navigationController?.pushViewController(viewController, animated: true)
        }
    }

    @objc func refreshStatusRow()
    {
        // Main-thread hazard (round 13): `EmbeddedServer.stop()` posts `stateDidChangeNotification`
        // from a background queue, and touching UIKit from there raises
        // NSInternalInconsistencyException and terminates the app.
        guard !MainThread.deferToMainIfNeeded({ [weak self] in self?.refreshStatusRow() }) else { return }

        self._cachedReadinessReport = nil

        // CRASH FIX (round 14, second iteration).
        //
        // `reloadRows(at:with:)` crashed (ips 2026-11-28-130953) because UIKit re-measures a
        // reloaded row through `-[UITableViewDataSource tableView:indentationLevelForRowAtIndexPath:]`.
        // Replacing reloadRows with an in-place update was not enough (ips -133342 crashed in the
        // very same UIKit method while *drawing* the section), because the rows were not real
        // storyboard rows at all: the section was injected into a static table view, so every
        // index path it produced was unknown to UIKit's static store.
        //
        // Now the four rows are static cells in Settings.storyboard (see `ForkRow`), the section
        // indices match the storyboard one-to-one, and the only thing left to do here is re-fill
        // the visible cell's labels. No reloadRows, no insertRows, no index remapping.
        guard self.isViewLoaded, self.view.window != nil else { return }

        let forkSection = Section.allCases.firstIndex(of: .fork) ?? 0
        guard forkSection < self.tableView.numberOfSections else { return }

        let indexPath = IndexPath(row: ForkRow.serverStatus.rawValue, section: forkSection)
        guard let cell = self.tableView.cellForRow(at: indexPath) else { return }

        self.configure(forkCell: cell, at: indexPath)
    }

    @discardableResult
    func exportSigningCertificateForLiveContainer() -> Bool
    {
        SigningCertificateExporter.present(from: self)
    }

    static func color(for status: ReadinessStatus) -> UIColor
    {
        switch status
        {
        case .ready: return .systemGreen
        case .warning: return .systemOrange
        case .blocked: return .systemRed
        case .unknown: return .systemGray
        }
    }
}
