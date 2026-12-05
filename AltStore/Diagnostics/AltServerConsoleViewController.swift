//
//  AltServerConsoleViewController.swift
//  AltStore (fork: embedded AltServer)
//
//  Round 20 — Settings → Server Alt: a console, not a report.
//  Round 21 — the user asked for it to *look* like a terminal ("ui visual như một terminal console"),
//  to show the log clearly, and to have a way back to Settings. So:
//
//    * black background, green monospaced text, a blinking block cursor and a prompt line, the way a
//      shell looks — not a table view with grey cells;
//    * one line per entry, timestamp + 11-column category + message, so columns line up and the
//      newest line is always the one at the bottom;
//    * a real toolbar (Clear · Pause · Copy) plus an explicit **‹ Settings** button, because the
//      screen is pushed from Settings and the previous build had replaced the back button with
//      "Pause";
//    * the source is still only `ServerActivityLog`, which only the embedded-server code writes to,
//      so the console cannot fill up with install errors or diagnosis reports.
//

import UIKit

import AltStoreCore

final class AltServerConsoleViewController: UIViewController {

    private let textView = UITextView()
    private var observer: NSObjectProtocol?
    private var cursorTimer: Timer?
    private var isCursorOn = true

    /// The console keeps its own view of the log so `Clear` can empty the screen as well as the
    /// buffer, and so "paused" really means paused.
    private var isFollowing = true

    private static let backgroundColor = UIColor(white: 0.05, alpha: 1.0)
    private static let textColor = UIColor(red: 0.25, green: 1.0, blue: 0.45, alpha: 1.0)
    private static let dimColor = UIColor(red: 0.35, green: 0.75, blue: 0.45, alpha: 1.0)
    private static let cursorColor = UIColor(red: 0.25, green: 1.0, blue: 0.45, alpha: 1.0)

    deinit {
        if let observer {
            NotificationCenter.default.removeObserver(observer)
        }
        self.cursorTimer?.invalidate()
    }

    override func viewDidLoad() {
        super.viewDidLoad()

        self.title = NSLocalizedString("Server Alt", comment: "")
        self.view.backgroundColor = Self.backgroundColor

        self.textView.translatesAutoresizingMaskIntoConstraints = false
        self.textView.isEditable = false
        self.textView.alwaysBounceVertical = true
        self.textView.textContainerInset = UIEdgeInsets(top: 14, left: 10, bottom: 40, right: 10)
        self.textView.font = UIFont.monospacedSystemFont(ofSize: 11.5, weight: .regular)
        self.textView.textColor = Self.textColor
        self.textView.backgroundColor = Self.backgroundColor
        self.textView.indicatorStyle = .white
        self.textView.keyboardDismissMode = .onDrag
        self.view.addSubview(self.textView)

        NSLayoutConstraint.activate([
            self.textView.topAnchor.constraint(equalTo: self.view.safeAreaLayoutGuide.topAnchor),
            self.textView.leadingAnchor.constraint(equalTo: self.view.leadingAnchor),
            self.textView.trailingAnchor.constraint(equalTo: self.view.trailingAnchor),
            self.textView.bottomAnchor.constraint(equalTo: self.view.bottomAnchor)
        ])

        self.installChrome()

        self.observer = NotificationCenter.default.addObserver(forName: ServerActivityLog.didChangeNotification,
                                                              object: nil,
                                                              queue: .main) { [weak self] _ in
            self?.reloadIfFollowing()
        }

        self.cursorTimer = Timer.scheduledTimer(withTimeInterval: 0.55, repeats: true) { [weak self] _ in
            guard let self, self.isFollowing else { return }
            self.isCursorOn.toggle()
            self.render()
        }

        self.reloadIfFollowing()
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)

        // A terminal is dark; the app's navigation bar is not.
        self.navigationController?.navigationBar.barStyle = .black
        self.navigationController?.setToolbarHidden(false, animated: animated)

        let appearance = UINavigationBarAppearance()
        appearance.configureWithOpaqueBackground()
        appearance.backgroundColor = Self.backgroundColor
        appearance.titleTextAttributes = [
            .foregroundColor: Self.textColor,
            .font: UIFont.monospacedSystemFont(ofSize: 15, weight: .semibold)
        ]
        self.navigationItem.standardAppearance = appearance
        self.navigationItem.scrollEdgeAppearance = appearance
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)

        self.navigationController?.navigationBar.barStyle = .default
        self.navigationController?.setToolbarHidden(true, animated: animated)

        self.navigationItem.standardAppearance = nil
        self.navigationItem.scrollEdgeAppearance = nil
    }

    // MARK: - Chrome

    /// Title, an explicit way back, and the terminal's own toolbar.
    private func installChrome() {
        self.navigationItem.leftBarButtonItem = UIBarButtonItem(title: NSLocalizedString("‹ Settings", comment: ""),
                                                                 style: .plain,
                                                                 target: self,
                                                                 action: #selector(goBack))

        self.navigationItem.rightBarButtonItem = UIBarButtonItem(image: UIImage(systemName: "doc.on.doc"),
                                                                  style: .plain,
                                                                  target: self,
                                                                  action: #selector(copyLog))

        let clear = UIBarButtonItem(title: NSLocalizedString("Clear", comment: ""),
                                    style: .plain,
                                    target: self,
                                    action: #selector(clear))

        let follow = UIBarButtonItem(title: NSLocalizedString("Pause", comment: ""),
                                     style: .plain,
                                     target: self,
                                     action: #selector(toggleFollow))
        follow.tag = 1

        let back = UIBarButtonItem(title: NSLocalizedString("Back", comment: ""),
                                   style: .done,
                                   target: self,
                                   action: #selector(goBack))

        let flexible = UIBarButtonItem(barButtonSystemItem: .flexibleSpace, target: nil, action: nil)
        self.toolbarItems = [clear, flexible, follow, flexible, back]

        let toolbarAppearance = UIToolbarAppearance()
        toolbarAppearance.configureWithOpaqueBackground()
        toolbarAppearance.backgroundColor = UIColor(white: 0.12, alpha: 1.0)
        self.navigationController?.toolbar.standardAppearance = toolbarAppearance
        self.navigationController?.toolbar.scrollEdgeAppearance = toolbarAppearance
        self.navigationController?.toolbar.tintColor = Self.textColor
        self.navigationController?.navigationBar.tintColor = Self.textColor
    }

    // MARK: - Actions

    @objc private func goBack() {
        self.navigationController?.popViewController(animated: true)
    }

    @objc private func clear() {
        ServerActivityLog.shared.clear()
        self.textView.text = ""
        self.render()
    }

    @objc private func copyLog() {
        UIPasteboard.general.string = ServerActivityLog.shared.text()
        self.navigationItem.prompt = NSLocalizedString("Copied to the clipboard", comment: "")
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) { [weak self] in
            self?.navigationItem.prompt = nil
        }
    }

    @objc private func toggleFollow() {
        self.isFollowing.toggle()

        if let items = self.toolbarItems, items.count >= 3 {
            items[2].title = self.isFollowing
                ? NSLocalizedString("Pause", comment: "")
                : NSLocalizedString("Resume", comment: "")
        }

        if self.isFollowing {
            self.reloadIfFollowing()
        }
    }

    // MARK: - Rendering

    private func reloadIfFollowing() {
        guard self.isFollowing else { return }
        self.render()
    }

    /// Draws the buffer as a terminal: prompt line first, then entries, then the cursor.
    private func render() {
        var text = NSLocalizedString("alt-server console — embedded AltServer activity only\n", comment: "")
        text += "$ altserver --status\n"

        let log = ServerActivityLog.shared.text()

        if log.isEmpty {
            text += NSLocalizedString("(no activity yet — open an app, refresh, install or enable JIT)\n", comment: "")
        } else {
            text += log
            text += "\n"
        }

        text += "$ "
        text += self.isFollowing ? (self.isCursorOn ? "█" : " ") : "▮ ▮"

        self.textView.text = text
        self.textView.textColor = Self.textColor
        self.scrollToBottom()
    }

    private func scrollToBottom() {
        guard !self.textView.text.isEmpty else { return }
        let end = NSRange(location: (self.textView.text as NSString).length, length: 0)
        self.textView.scrollRangeToVisible(end)
    }
}
