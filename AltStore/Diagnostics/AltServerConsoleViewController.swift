//
//  AltServerConsoleViewController.swift
//  AltStore (fork: embedded AltServer)
//
//  Round 20 — Settings → Server Alt.
//
//  A console, not a report: the monospaced output of the embedded AltServer and nothing else.
//  `ServerActivityLog` is the only source, and only the embedded-server code writes to it, so the
//  screen cannot drift into showing install errors, crash logs or the diagnosis reports the
//  "View Diagnosis Log" row is for.
//
//  Deliberately not a table view: a console wants line wrapping, selection and a caret, and the
//  round-14 crashes all came from static table views being fed dynamic rows.
//

import UIKit

import AltStoreCore

final class AltServerConsoleViewController: UIViewController {

    private let textView = UITextView()
    private var observer: NSObjectProtocol?

    /// The console keeps its own copy so a `Clear` on the screen does not have to fight the ring
    /// buffer, and so the "paused" state can hold a snapshot.
    private var isFollowing = true

    deinit {
        if let observer {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    override func viewDidLoad() {
        super.viewDidLoad()

        self.title = NSLocalizedString("Server Alt", comment: "")

        self.view.backgroundColor = .systemBackground

        self.textView.translatesAutoresizingMaskIntoConstraints = false
        self.textView.isEditable = false
        self.textView.alwaysBounceVertical = true
        self.textView.textContainerInset = UIEdgeInsets(top: 12, left: 10, bottom: 24, right: 10)
        self.textView.font = UIFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        self.textView.textColor = .label
        self.textView.backgroundColor = .systemBackground
        self.view.addSubview(self.textView)

        NSLayoutConstraint.activate([
            self.textView.topAnchor.constraint(equalTo: self.view.safeAreaLayoutGuide.topAnchor),
            self.textView.leadingAnchor.constraint(equalTo: self.view.leadingAnchor),
            self.textView.trailingAnchor.constraint(equalTo: self.view.trailingAnchor),
            self.textView.bottomAnchor.constraint(equalTo: self.view.bottomAnchor)
        ])

        self.navigationItem.rightBarButtonItem = UIBarButtonItem(image: UIImage(systemName: "trash"),
                                                                  style: .plain,
                                                                  target: self,
                                                                  action: #selector(clear))

        self.navigationItem.leftBarButtonItem = UIBarButtonItem(title: NSLocalizedString("Pause", comment: ""),
                                                                 style: .plain,
                                                                 target: self,
                                                                 action: #selector(toggleFollow))

        self.observer = NotificationCenter.default.addObserver(forName: ServerActivityLog.didChangeNotification,
                                                              object: nil,
                                                              queue: .main) { [weak self] _ in
            self?.reloadIfFollowing()
        }

        self.reloadIfFollowing()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        self.scrollToBottom()
    }

    // MARK: - Actions

    @objc private func clear() {
        ServerActivityLog.shared.clear()
        self.textView.text = NSLocalizedString("The embedded AltServer log was cleared. New activity appears here as it happens.", comment: "")
    }

    @objc private func toggleFollow() {
        self.isFollowing.toggle()

        self.navigationItem.leftBarButtonItem?.title = self.isFollowing
            ? NSLocalizedString("Pause", comment: "")
            : NSLocalizedString("Resume", comment: "")

        if self.isFollowing {
            self.reloadIfFollowing()
        }
    }

    // MARK: - Rendering

    private func reloadIfFollowing() {
        guard self.isFollowing else { return }

        let text = ServerActivityLog.shared.text()
        if text.isEmpty {
            self.textView.text = NSLocalizedString("No embedded AltServer activity yet. Open an app, refresh, install or enable JIT and the server's log appears here.", comment: "")
            self.textView.textColor = .secondaryLabel
            return
        }

        self.textView.textColor = .label
        self.textView.text = text
        self.scrollToBottom()
    }

    private func scrollToBottom() {
        guard !self.textView.text.isEmpty else { return }
        let end = NSRange(location: (self.textView.text as NSString).length, length: 0)
        self.textView.scrollRangeToVisible(end)
    }
}
