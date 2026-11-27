//
//  AltContentUnavailableView.swift
//  AltStore (fork: iOS 16 support)
//
//  `ContentUnavailableView` is iOS 17+, which would silently raise the minimum
//  OS back to 17 anywhere it is used. This is the iOS 16-safe equivalent with
//  the same visual intent.
//

import SwiftUI

struct AltContentUnavailableView: View {
    var title: String
    var systemImage: String
    var message: String?

    init(title: String, systemImage: String, message: String?) {
        self.title = title
        self.systemImage = systemImage
        self.message = message
    }

    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: self.systemImage)
                .font(.system(size: 42, weight: .regular))
                .foregroundColor(.secondary)

            Text(self.title)
                .font(.headline)
                .multilineTextAlignment(.center)

            if let message = self.message, !message.isEmpty {
                Text(message)
                    .font(.subheadline)
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .padding(24)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(Text(self.title))
    }
}
