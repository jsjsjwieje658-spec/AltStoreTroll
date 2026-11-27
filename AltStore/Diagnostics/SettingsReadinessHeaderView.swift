//
//  SettingsReadinessHeaderView.swift
//  AltStore (fork: embedded AltServer)
//
//  A card pinned to the top of Settings. It answers, at a glance, the question
//  the user asks first: "can this AltStore install apps on this device right
//  now?" — and opens the full Server Status screen on tap.
//
//  Implemented as a plain UIControl so no storyboard change is required.
//

import UIKit

import AltStoreCore

final class SettingsReadinessHeaderView: UIControl {

    private let titleLabel = UILabel()
    private let headlineLabel = UILabel()
    private let detailLabel = UILabel()
    private let chevronImageView = UIImageView(image: UIImage(systemName: "chevron.right"))

    private var report: ReadinessReport?

    override init(frame: CGRect) {
        super.init(frame: frame)
        self.setUp()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        self.setUp()
    }

    private func setUp() {
        self.backgroundColor = .secondarySystemGroupedBackground

        self.titleLabel.font = .preferredFont(forTextStyle: .headline)
        self.titleLabel.numberOfLines = 0

        self.headlineLabel.font = .preferredFont(forTextStyle: .subheadline)
        self.headlineLabel.numberOfLines = 0
        self.headlineLabel.textColor = .label

        self.detailLabel.font = .preferredFont(forTextStyle: .footnote)
        self.detailLabel.numberOfLines = 0
        self.detailLabel.textColor = .secondaryLabel

        self.chevronImageView.tintColor = .tertiaryLabel
        self.chevronImageView.setContentHuggingPriority(.required, for: .horizontal)

        let textStackView = UIStackView(arrangedSubviews: [self.titleLabel, self.headlineLabel, self.detailLabel])
        textStackView.axis = .vertical
        textStackView.spacing = 2

        let stackView = UIStackView(arrangedSubviews: [textStackView, self.chevronImageView])
        stackView.axis = .horizontal
        stackView.alignment = .center
        stackView.spacing = 8
        stackView.translatesAutoresizingMaskIntoConstraints = false
        stackView.isUserInteractionEnabled = false

        self.addSubview(stackView)

        NSLayoutConstraint.activate([
            stackView.leadingAnchor.constraint(equalTo: self.layoutMarginsGuide.leadingAnchor),
            stackView.trailingAnchor.constraint(equalTo: self.layoutMarginsGuide.trailingAnchor),
            stackView.topAnchor.constraint(equalTo: self.topAnchor, constant: 12),
            stackView.bottomAnchor.constraint(equalTo: self.bottomAnchor, constant: -12)
        ])

        self.addTarget(self, action: #selector(showStatus), for: .touchUpInside)
    }

    func update(with report: ReadinessReport) {
        self.report = report

        let overall = report.overall
        self.titleLabel.text = "\(Self.symbol(for: overall))  \(NSLocalizedString("Embedded AltServer", comment: "")) — \(overall.localizedTitle)"
        self.headlineLabel.text = report.headline

        let serverState = EmbeddedServer.shared.state
        let serverText: String
        switch serverState {
        case .listening:
            serverText = NSLocalizedString("Running in-process (stops when AltStore is backgrounded).", comment: "")
        case .stopped:
            serverText = NSLocalizedString("Stopped.", comment: "")
        case .starting:
            serverText = NSLocalizedString("Starting…", comment: "")
        case .failed(let message):
            serverText = String(format: NSLocalizedString("Failed: %@", comment: ""), message)
        }

        let blocked = report.blockedItems.count
        let warnings = report.warningItems.count
        self.detailLabel.text = "\(serverText) · \(blocked) blocked · \(warnings) warning(s). " + NSLocalizedString("Tap for details.", comment: "")
    }

    /// Height that fits the current content, for use as a table header view.
    func fittingHeight(forWidth width: CGFloat) -> CGFloat {
        self.bounds.size.width = width
        self.setNeedsLayout()
        self.layoutIfNeeded()
        let size = self.systemLayoutSizeFitting(CGSize(width: width, height: 0),
                                               withHorizontalFittingPriority: .required,
                                               verticalFittingPriority: .fittingSizeLevel)
        return ceil(size.height)
    }

    @objc private func showStatus() {
        guard let viewController = self.findViewController() else { return }

        let statusViewController = EmbeddedServerStatusViewController(style: .insetGrouped)
        let navigationController = UINavigationController(rootViewController: statusViewController)
        viewController.present(navigationController, animated: true)
    }

    private func findViewController() -> UIViewController? {
        var responder: UIResponder? = self
        while let next = responder?.next {
            if let viewController = next as? UIViewController { return viewController }
            responder = next
        }
        return nil
    }

    private static func symbol(for status: ReadinessStatus) -> String {
        switch status {
        case .ready: return "🟢"
        case .warning: return "🟠"
        case .blocked: return "🔴"
        case .unknown: return "⚪️"
        }
    }
}
