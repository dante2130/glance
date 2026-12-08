//
//  SudoAuthController.swift
//  glance
//
//  Owns the sudo face-auth socket server and keeps it in sync with session
//  lock state + the Settings toggle.
//

import Foundation
import Observation

@Observable
@MainActor
final class SudoAuthController {
    private let server = SudoAuthServer()
    private var sessionObserver: NSObjectProtocol?

    private(set) var isListenerActive = false
    private(set) var pamInstallStatus: SudoAuthInstaller.Status = .unknown
    private(set) var lastInstallError: String?

    var isSudoFaceEnabled: Bool {
        get { GlanceSettings.shared.isSudoFaceEnabled }
        set {
            GlanceSettings.shared.isSudoFaceEnabled = newValue
            Task { await applyPreferenceChange(enabled: newValue) }
        }
    }

    init() {
        sessionObserver = NotificationCenter.default.addObserver(
            forName: .secureCredentialSessionDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.refreshInstallStatus()
                self?.reconcileListener()
            }
        }
        refreshInstallStatus()
        reconcileListener()
    }

    func refreshInstallStatus() {
        pamInstallStatus = SudoAuthInstaller.currentStatus()
    }

    func reconcileListener() {
        refreshInstallStatus()
        let unlocked = SecureCredentialManager.isSessionUnlocked
        let enabled = GlanceSettings.shared.isSudoFaceEnabled
        let pamOK = pamInstallStatus.isOperational
        let shouldListen = enabled && unlocked && pamOK
        if shouldListen {
            server.startIfNeeded()
        } else {
            server.stop()
        }
        isListenerActive = server.isListening
        if enabled && pamOK && !unlocked {
            lastInstallError = "Unlock session (menu bar → Session Locked) — Face for sudo needs an unlocked session."
        } else if enabled && isListenerActive {
            lastInstallError = nil
        }
    }

    private func applyPreferenceChange(enabled: Bool) async {
        lastInstallError = nil
        refreshInstallStatus()
        if enabled && !pamInstallStatus.isOperational {
            do {
                try await SudoAuthInstaller.install()
                refreshInstallStatus()
            } catch {
                GlanceSettings.shared.isSudoFaceEnabled = false
                reconcileListener()
                lastInstallError = error.localizedDescription
                if error.localizedDescription.contains("Operation not permitted") {
                    lastInstallError = "macOS blocked Glance from writing the sudo configuration. Run the bundled installer from an administrator Terminal, then try again."
                }
                return
            }
            if !pamInstallStatus.isOperational {
                GlanceSettings.shared.isSudoFaceEnabled = false
                lastInstallError = "Glance could not verify the sudo configuration after installation."
            }
        }
        reconcileListener()
    }
}
