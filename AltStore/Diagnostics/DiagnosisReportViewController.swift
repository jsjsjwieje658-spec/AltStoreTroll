//
//  DiagnosisReportViewController.swift
//  AltStore (fork: embedded AltServer + diagnosis logging)
//
//  Replaces ErrorDetailsViewController. Shows the whole cause chain: root cause,
//  contributing factors, evidence, and the untouched original error text.
//

import UIKit

import AltStoreCore

final class DiagnosisReportViewController: UIViewController {

    var report: DiagnosisReport?

    @IBOutlet private var textView: UITextView!

    override func viewDidLoad() {
        super.viewDidLoad()

        self.title = self.report?.stage.localizedTitle ?? NSLocalizedString("Diagnosis", comment: "")

        let font = self.textView.font ?? UIFont.preferredFont(forTextStyle: .body)
        self.textView.attributedText = Self.makeAttributedText(report: self.report, font: font)
        self.textView.isEditable = false

        self.navigationController?.navigationBar.tintColor = .altPrimary

        self.navigationItem.rightBarButtonItem = UIBarButtonItem(image: UIImage(systemName: "doc.on.doc"),
                                                                 style: .plain,
                                                                 target: self,
                                                                 action: #selector(copyReport))

        if #available(iOS 15, *), let sheetController = self.navigationController?.sheetPresentationController {
            sheetController.detents = [.medium(), .large()]
            sheetController.selectedDetentIdentifier = .medium
            sheetController.prefersGrabberVisible = true
        }
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()

        self.textView.textContainerInset.left = self.view.layoutMargins.left
        self.textView.textContainerInset.right = self.view.layoutMargins.right
    }

    @objc private func copyReport() {
        guard let report = self.report else { return }
        UIPasteboard.general.string = report.textRepresentation()
    }

    // MARK: Rendering

    private static func makeAttributedText(report: DiagnosisReport?, font: UIFont) -> NSAttributedString {
        guard let report = report else { return NSAttributedString(string: "No report.") }

        let bodyFont = font
        let monoFont = UIFont.monospacedSystemFont(ofSize: font.pointSize - 1, weight: .regular)

        let text = NSMutableAttributedString()
        let body: [NSAttributedString.Key: Any] = [.font: bodyFont, .foregroundColor: UIColor.label]
        let mono: [NSAttributedString.Key: Any] = [.font: monoFont, .foregroundColor: UIColor.secondaryLabel]

        func append(_ string: String, attributes: [NSAttributedString.Key: Any]) {
            text.append(NSAttributedString(string: string, attributes: attributes))
        }

        append(report.summary + "\n\n", attributes: body)

        append(NSLocalizedString("ROOT CAUSE", comment: "") + "\n", attributes: body)
        append(report.rootCause.title + "\n", attributes: body)
        append(report.rootCause.explanation + "\n\n", attributes: body)

        if !report.rootCause.remediation.isEmpty {
            append(NSLocalizedString("HOW TO FIX", comment: "") + "\n", attributes: body)
            for (index, step) in report.rootCause.remediation.enumerated() {
                append("\(index + 1). \(step)\n", attributes: body)
            }
            append("\n", attributes: body)
        }

        if !report.contributingCauses.isEmpty {
            append(NSLocalizedString("CONTRIBUTING FACTORS", comment: "") + "\n", attributes: body)
            for cause in report.contributingCauses {
                append("• \(cause.title)\n\(cause.explanation)\n", attributes: body)
            }
            append("\n", attributes: body)
        }

        if !report.evidence.isEmpty {
            append(NSLocalizedString("EVIDENCE", comment: "") + "\n", attributes: body)
            for item in report.evidence {
                append("\(item.key): \(item.value)\n", attributes: mono)
            }
            append("\n", attributes: body)
        }

        append(NSLocalizedString("TECHNICAL DETAILS", comment: "") + "\n", attributes: body)
        append("stage: \(report.stage.rawValue)\n", attributes: mono)
        append("rule: \(report.ruleID)\n", attributes: mono)
        append("error: \(report.domain) \(report.code)\n", attributes: mono)
        append("date: \(ISO8601DateFormatter().string(from: report.date))\n", attributes: mono)
        append("original: \(report.rawDescription)\n", attributes: mono)
        if let reason = report.rawFailureReason {
            append("failure reason: \(reason)\n", attributes: mono)
        }
        for underlying in report.underlying {
            append("underlying: \(underlying.domain) \(underlying.code) — \(underlying.localizedDescription)\n", attributes: mono)
        }

        return text
    }
}
