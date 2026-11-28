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
        case signIn
        case account
        case patreon
        case display
        case appRefresh
        case instructions
        case techyThings
        case credits
        case support
        case macDirtyCow
        case debug
        // Round 14. Not a storyboard section: this one is built entirely in code (see
        // `ForkRow`) and is displayed *first*, above the storyboard's static sections.
        // The raw values above must keep matching the storyboard's section order, so `fork`
        // deliberately sits last in the enum and is moved to the front by `sectionOrder`.
        case fork
    }

    /// Round 14: the four rows that replaced the tall `SettingsReadinessHeaderView` card.
    enum ForkRow: Int, CaseIterable
    {
        case serverStatus
        case signingAccount
        case certificates
        case exportCertificate
    }

    /// Display order for Settings. `fork` first, everything from the storyboard after it.
    static let sectionOrder: [Section] = [.fork] + Section.allCases.filter { $0 != .fork }
    
    fileprivate enum AccountRow: Int, CaseIterable
    {
        case name
        case email
        case username
        case type
    }
    
    fileprivate enum AppRefreshRow: Int, CaseIterable
    {
        case backgroundRefresh
        case addToSiri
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
    
    @IBOutlet private var backgroundRefreshSwitch: UISwitch!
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
        
        self.backgroundRefreshSwitch.isOn = UserDefaults.standard.isBackgroundRefreshEnabled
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
            
        case .appRefresh:
            if isHeader
            {
                settingsHeaderFooterView.primaryLabel.text = NSLocalizedString("REFRESHING APPS", comment: "")
            }
            else
            {
                settingsHeaderFooterView.secondaryLabel.text = NSLocalizedString("Enable Background Refresh to automatically refresh apps in the background when connected to the same Wi-Fi as AltServer.", comment: "")
            }
            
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
        case .appRefresh, .instructions, .macDirtyCow: return true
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
                    let toastView = ToastView(error: error)
                    toastView.show(in: self)
                    
                case .success: break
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
                    
                    #endif
                }
                catch
                {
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
    
    @IBAction func toggleIsBackgroundRefreshEnabled(_ sender: UISwitch)
    {
        UserDefaults.standard.isBackgroundRefreshEnabled = sender.isOn
    }
    
    @IBAction func toggleEnforceThreeAppLimit(_ sender: UISwitch)
    {
        UserDefaults.standard.ignoreActiveAppsLimit = !sender.isOn
        
        if UserDefaults.standard.activeAppsLimit != nil
        {
            UserDefaults.standard.activeAppsLimit = InstalledApp.freeAccountActiveAppsLimit
        }
    }
    
    @IBAction func toggleDisableResponseCaching(_ sender: UISwitch)
    {
        UserDefaults.standard.responseCachingDisabled = sender.isOn
    }
    
    @IBAction func toggleManageInstalledApps(_ sender: UISwitch)
    {
        UserDefaults.shared.shouldManageInstalledApps = sender.isOn
    }
    
    @IBAction func addRefreshAppsShortcut()
    {
        guard let shortcut = INShortcut(intent: INInteraction.refreshAllApps().intent) else { return }
        
        let viewController = INUIAddVoiceShortcutViewController(shortcut: shortcut)
        viewController.delegate = self
        viewController.modalPresentationStyle = .formSheet
        self.present(viewController, animated: true, completion: nil)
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
        // +1 for the in-code `fork` section (Status / Apple ID / Certificates / Export).
        var numberOfSections = super.numberOfSections(in: tableView) + 1
        
        if !UserDefaults.standard.isDebugModeEnabled
        {
            numberOfSections -= 1
        }
        
        return numberOfSections
    }
    
    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int
    {
        // `section` is a *display* index; storyboard sections live one slot lower.
        let settingsSection = Self.sectionOrder[section]
        switch settingsSection
        {
        case _ where isSectionHidden(settingsSection): return 0

        case .fork: return ForkRow.allCases.count

        #if MARKETPLACE
        case .signIn: return (self.activeAccount == nil) ? 1 : 0
        case .account: return (self.activeAccount == nil) ? 0 : 4
        #else
        case .signIn: return (self.activeTeam == nil) ? 1 : 0
        case .account: return (self.activeTeam == nil) ? 0 : 4
        #endif
            
        case .appRefresh: return AppRefreshRow.allCases.count
        default: return super.tableView(tableView, numberOfRowsInSection: section - 1)
        }
    }
    
    override func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell
    {
        let settingsSection = Self.sectionOrder[indexPath.section]

        // Built in code: a static (storyboard) table view cannot host our extra rows.
        if settingsSection == .fork
        {
            return self.forkCell(for: indexPath)
        }

        let storyboardIndexPath = IndexPath(row: indexPath.row, section: indexPath.section - 1)
        let cell = super.tableView(tableView, cellForRowAt: storyboardIndexPath)
        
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
        let settingsSection = Self.sectionOrder[section]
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
            
        case .signIn, .account, .fork, .patreon, .display, .appRefresh, .techyThings, .credits, .support, .macDirtyCow, .debug:
            let headerView = tableView.dequeueReusableHeaderFooterView(withIdentifier: "HeaderFooterView") as! SettingsHeaderFooterView
            self.prepare(headerView, for: settingsSection, isHeader: true)
            return headerView
            
        case .instructions: return nil
        }
    }
    
    override func tableView(_ tableView: UITableView, viewForFooterInSection section: Int) -> UIView?
    {
        let settingsSection = Self.sectionOrder[section]
        switch settingsSection
        {
        case _ where isSectionHidden(settingsSection): return nil
            
        #if MARKETPLACE
        case .signIn where self.activeAccount != nil: return nil
        #else
        case .signIn where self.activeTeam != nil: return nil
        #endif
            
        case .signIn, .patreon, .display, .appRefresh, .techyThings, .macDirtyCow:
            let footerView = tableView.dequeueReusableHeaderFooterView(withIdentifier: "HeaderFooterView") as! SettingsHeaderFooterView
            self.prepare(footerView, for: settingsSection, isHeader: false)
            return footerView
            
        case .fork, .account, .credits, .support, .debug, .instructions: return nil
        }
    }
    
    override func tableView(_ tableView: UITableView, heightForRowAt indexPath: IndexPath) -> CGFloat
    {
        let settingsSection = Self.sectionOrder[indexPath.section]
        switch settingsSection
        {
        case .fork:
            return UITableView.automaticDimension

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
        
        return super.tableView(tableView, heightForRowAt: IndexPath(row: indexPath.row, section: indexPath.section - 1))
    }

    override func tableView(_ tableView: UITableView, heightForHeaderInSection section: Int) -> CGFloat
    {
        let settingsSection = Self.sectionOrder[section]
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
            
        case .signIn, .account, .fork, .patreon, .display, .appRefresh, .techyThings, .credits, .support, .macDirtyCow, .debug:
            let height = self.preferredHeight(for: self.prototypeHeaderFooterView, in: settingsSection, isHeader: true)
            return height
            
        case .instructions: return 0.0
        }
    }
    
    override func tableView(_ tableView: UITableView, heightForFooterInSection section: Int) -> CGFloat
    {
        let settingsSection = Self.sectionOrder[section]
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
            
        case .signIn, .patreon, .display, .appRefresh, .techyThings, .macDirtyCow:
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
        let settingsSection = Self.sectionOrder[indexPath.section]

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
            
        case .appRefresh:
            let row = AppRefreshRow.allCases[indexPath.row]
            switch row
            {
            case .backgroundRefresh: break
            case .addToSiri: self.addRefreshAppsShortcut()
            }
            
        case .techyThings:
            let row = TechyThingsRow.allCases[indexPath.row]
            switch row
            {
            case .errorLog: break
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

    func forkCell(for indexPath: IndexPath) -> UITableViewCell
    {
        let cell = UITableViewCell(style: .subtitle, reuseIdentifier: nil)
        self.configure(forkCell: cell, at: indexPath, layoutOnly: false)
        return cell
    }

    /// Fills (or re-fills) one fork cell. `layoutOnly` skips the appearance properties so an
    /// in-place refresh of an on-screen cell cannot fight with the table's own configuration.
    func configure(forkCell cell: UITableViewCell, at indexPath: IndexPath, layoutOnly: Bool)
    {
        if !layoutOnly
        {
            cell.textLabel?.font = UIFont.preferredFont(forTextStyle: .body)
            cell.textLabel?.adjustsFontForContentSizeCategory = true
            cell.detailTextLabel?.font = UIFont.preferredFont(forTextStyle: .footnote)
            cell.detailTextLabel?.numberOfLines = 2
            cell.accessoryType = .disclosureIndicator
        }

        cell.detailTextLabel?.textColor = .secondaryLabel

        let row = ForkRow.allCases[indexPath.row]
        switch row
        {
        case .serverStatus:
            let report = self.cachedReadinessReport
            cell.textLabel?.text = NSLocalizedString("Status", comment: "")
            cell.imageView?.image = UIImage(systemName: Self.symbol(for: report.overall))
            cell.imageView?.tintColor = Self.color(for: report.overall)
            cell.detailTextLabel?.text = report.headline

        case .signingAccount:
            let snapshot = SigningAccountSnapshotStore().load()
            cell.textLabel?.text = NSLocalizedString("Apple ID", comment: "")
            cell.imageView?.image = UIImage(systemName: "person.crop.circle")
            cell.detailTextLabel?.text = snapshot?.settingsRowDetail(now: Date())
                ?? NSLocalizedString("App IDs, certificates, devices and expiry dates", comment: "")

        case .certificates:
            let snapshot = SigningAccountSnapshotStore().load()
            cell.textLabel?.text = NSLocalizedString("Certificates", comment: "")
            cell.imageView?.image = UIImage(systemName: "checkmark.seal")
            if let snapshot
            {
                cell.detailTextLabel?.text = String(format: NSLocalizedString("%d of %d certificates used — tap to view or revoke", comment: ""),
                                                    snapshot.certificates.count,
                                                    SigningAccountSnapshot.freeCertificateLimit)
            }
            else
            {
                cell.detailTextLabel?.text = NSLocalizedString("View and revoke the certificates registered for this Apple ID", comment: "")
            }

        case .exportCertificate:
            cell.textLabel?.text = NSLocalizedString("Export Signing Certificate…", comment: "")
            cell.imageView?.image = UIImage(systemName: "square.and.arrow.up")
            cell.detailTextLabel?.text = NSLocalizedString("Hand the current certificate to LiveContainer so it can install apps in JIT-Less mode", comment: "")
        }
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

        case .signingAccount:
            let viewController = SigningAccountViewController(mode: .account)
            self.navigationController?.pushViewController(viewController, animated: true)

        case .certificates:
            let viewController = SigningAccountViewController(mode: .certificates)
            self.navigationController?.pushViewController(viewController, animated: true)

        case .exportCertificate:
            self.exportSigningCertificateForLiveContainer()
        }
    }

    @objc func refreshStatusRow()
    {
        // Main-thread hazard (round 13): `EmbeddedServer.stop()` posts `stateDidChangeNotification`
        // from a background queue, and touching UIKit from there raises
        // NSInternalInconsistencyException ("Modifications to the layout engine must not be
        // performed from a background thread") and terminates the app.
        guard !MainThread.deferToMainIfNeeded({ [weak self] in self?.refreshStatusRow() }) else { return }

        self._cachedReadinessReport = nil

        // CRASH FIX (round 14, ips AltStore-2026-11-28-130953).
        // This used to be `tableView.reloadRows(at:with:)`, which crashed every time the embedded
        // server changed state while Settings was open:
        //
        //   SettingsViewController.refreshStatusRow
        //     -[UITableView _updateRowsAtIndexPaths:...]
        //       -[UITableViewDataSource tableView:indentationLevelForRowAtIndexPath:]  ← threw
        //
        // The reason is structural, not a bad index path: `reloadRows` asks UIKit to re-measure the
        // row through the data source, and for a *static* table view that question is answered by
        // UIKit's internal static store, which knows nothing about the code-built `fork` section.
        // Round 14's `cellForRowAt` never goes through that path (it returns our own cell), which
        // is why drawing the section worked and reloading it did not.
        //
        // The row only needs refreshing while it is on screen, so update the visible cell in place
        // and let `cellForRowAt` rebuild it when it scrolls back in (the cached report was just
        // invalidated).
        guard self.isViewLoaded, self.view.window != nil else { return }
        guard let forkSection = Self.sectionOrder.firstIndex(of: .fork),
              forkSection < self.tableView.numberOfSections else { return }

        let indexPath = IndexPath(row: ForkRow.serverStatus.rawValue, section: forkSection)
        guard let cell = self.tableView.cellForRow(at: indexPath) else { return }

        self.configure(forkCell: cell, at: indexPath, layoutOnly: true)
    }

    @discardableResult
    func exportSigningCertificateForLiveContainer() -> Bool
    {
        SigningCertificateExporter.present(from: self)
    }

    static func symbol(for status: ReadinessStatus) -> String
    {
        switch status
        {
        case .ready: return "checkmark.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .blocked: return "xmark.octagon.fill"
        case .unknown: return "questionmark.circle.fill"
        }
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
