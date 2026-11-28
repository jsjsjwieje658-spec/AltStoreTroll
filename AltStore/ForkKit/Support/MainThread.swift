//
//  MainThread.swift
//  ForkKit
//
//  Runs a closure on the main thread, hopping there if needed.
//
//  Why this exists: an Objective-C notification observer is invoked on the thread
//  that posted the notification. Every UI mutation in a handler is therefore a
//  potential "Modifications to the layout engine must not be performed from a
//  background thread" — and that raises NSInternalInconsistencyException, which
//  cannot be caught from Swift and kills the process instantly.
//
//  That is exactly what happened on device (2026-11-28, build 2026-11-27-crash-journal):
//
//      EmbeddedServer.stop()          (background queue)
//        → setState → NotificationCenter.post
//          → SettingsViewController.refreshReadinessHeader   (same background queue!)
//            → UITableView.tableHeaderView = …               (autolayout off the main thread)
//              → NSInternalInconsistencyException → SIGABRT
//
//  Every fork notification handler now runs through this, so a future observer added
//  on a background-posted notification cannot reintroduce the crash.
//

import Foundation

public enum MainThread {

    /// Runs `work` on the main thread. Executes immediately when already there, so
    /// synchronous callers (layout passes, tests) keep their synchronous behaviour.
    public static func run(_ work: @escaping () -> Void) {
        if Thread.isMainThread {
            work()
        } else {
            DispatchQueue.main.async(execute: work)
        }
    }

    /// `run` for `@objc` selectors: returns `true` when the call was deferred, meaning
    /// the caller must not continue with the current (background) work.
    @discardableResult
    public static func deferToMainIfNeeded(_ work: @escaping () -> Void) -> Bool {
        guard !Thread.isMainThread else { return false }
        DispatchQueue.main.async(execute: work)
        return true
    }
}
