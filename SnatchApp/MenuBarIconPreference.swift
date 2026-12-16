import Foundation

/// Whether Snatch shows its menu bar icon. Kept in `UserDefaults` rather than
/// `SnatchConfig`, which is pushed to the System Extension and may be synced
/// between Macs.
struct MenuBarIconPreference {
    static let key = "showMenuBarIcon"

    var defaults: UserDefaults = .standard

    var isVisible: Bool {
        get { defaults.object(forKey: Self.key) as? Bool ?? true }
        nonmutating set { defaults.set(newValue, forKey: Self.key) }
    }

    /// A manual launch with the icon hidden opens the panel, so setup stays
    /// reachable. Login launches, and launches of unknown origin, stay silent.
    static func shouldOpenPanelAtLaunch(iconVisible: Bool, isOpenEvent: Bool, isLoginItem: Bool) -> Bool {
        !iconVisible && isOpenEvent && !isLoginItem
    }
}
