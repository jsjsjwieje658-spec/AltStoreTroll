//
//  Operation.swift
//  AltStore
//
//  Created by Riley Testut on 6/7/19.
//  Copyright © 2019 Riley Testut. All rights reserved.
//

import Foundation
import Roxas

class ResultOperation<ResultType>: Operation, @unchecked Sendable
{
    var resultHandler: ((Result<ResultType, Error>) -> Void)?
    
    // Should only be set by subclasses.
    var localizedFailure: String?
    
    @available(*, unavailable)
    override func finish()
    {
        super.finish()
    }

    func finish(_ result: Result<ResultType, Error>)
    {
        guard !self.isFinished else { return }
        
        var result = result
        
        if self.isCancelled
        {
            result = .failure(OperationError.cancelled)
        }
        else if case .failure(let nsError as NSError) = result, let localizedFailure, nsError.localizedFailure == nil
        {
            // Error does not have localizedFailure, so give it the Operation's failure (if one exists).
            let error = nsError.withLocalizedFailure(localizedFailure)
            result = .failure(error)
        }
        
        self.resultHandler?(result)
        
        super.finish()
    }
}

class Operation: RSTOperation, ProgressReporting, @unchecked Sendable
{
    let progress = Progress.discreteProgress(totalUnitCount: 1)
    
    private var backgroundTaskID: UIBackgroundTaskIdentifier?
    
    /// Name written to the crash journal while this operation runs. Defaults to the
    /// class name without the "Operation" suffix, so a crash report says
    /// "ResignApp" instead of "somewhere in the pipeline".
    var journalPhase: String {
        let name = NSStringFromClass(type(of: self))
        return name.hasSuffix("Operation") ? String(name.dropLast("Operation".count)) : name
    }
    
    private var journalPhaseName: String { self.journalPhase }
    private let journalLock = NSLock()
    private var isJournaling = false
    
    override var isAsynchronous: Bool {
        return true
    }
    
    override init()
    {
        super.init()
        
        self.progress.cancellationHandler = { [weak self] in self?.cancel() }
    }
    
    override func cancel()
    {
        super.cancel()
        
        if !self.progress.isCancelled
        {
            self.progress.cancel()
        }
    }
    
    override func main()
    {
        super.main()
        
        // Crash journal: a step that never reaches finish() is the step the process
        // died in. Kept out of the way of the operation itself (no throwing, no I/O
        // failure paths), and flushed to disk by the recorder.
        self.journalLock.lock()
        self.isJournaling = true
        self.journalLock.unlock()
        OperationJournalRecorder.shared.begin(self.journalPhaseName)
        
        let name = "com.altstore." + NSStringFromClass(type(of: self))
        self.backgroundTaskID = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            guard let self = self, let backgroundTask = self.backgroundTaskID else { return }

            // Do NOT cancel here.
            //
            // This handler runs when the app is about to be suspended (the user switched
            // apps — reading a 2FA code is exactly that). Cancelling at this point turns
            // "suspended, will resume" into a guaranteed failure: the device log of
            // 2026-11-28 shows the whole sideload dying with nothing but
            // `Sideloaded app at …LiveContainer.ipa with result: failure(Swift.CancellationError())`,
            // because this handler cancelled every operation in the group.
            //
            // Ending the task is still required (not doing so gets the process killed),
            // so: end it, record that it happened, and let the operation continue — iOS
            // suspends the process and resumes it with the work intact, and if it really
            // cannot finish, the crash journal reports the step honestly instead of a
            // cancellation with no cause.
            OperationJournalRecorder.shared.note(self.journalPhaseName, "background task expired — suspending instead of cancelling")

            UIApplication.shared.endBackgroundTask(backgroundTask)
            self.backgroundTaskID = .invalid
        }
    }
    
    override func finish()
    {
        guard !self.isFinished else { return }
        
        self.journalLock.lock()
        let wasJournaling = self.isJournaling
        self.isJournaling = false
        self.journalLock.unlock()
        if wasJournaling
        {
            OperationJournalRecorder.shared.end(self.journalPhaseName)
        }
        
        super.finish()
        
        if let backgroundTaskID = self.backgroundTaskID
        {
            UIApplication.shared.endBackgroundTask(backgroundTaskID)
            self.backgroundTaskID = .invalid
        }
    }
}
