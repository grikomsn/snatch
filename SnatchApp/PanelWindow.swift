import AppKit
import SwiftUI

/// Shows `MenuBarView` in a floating panel when Snatch is opened again. SwiftUI has
/// no public way to open a `MenuBarExtra` window, and its icon may be hidden.
final class PanelWindowPresenter: NSObject, NSWindowDelegate {
    private var panel: NSPanel?
    var isOpen: Bool { panel != nil }

    func show(controller: AppController) {
        if let panel {
            NSApp.activate(ignoringOtherApps: true)
            panel.makeKeyAndOrderFront(nil)
            return
        }

        // Resize the panel ourselves, after layout. When a hosting view sizes its own window,
        // content that grows while the panel is open recurses through layout until it crashes.
        let hosting = NSHostingView(
            rootView: MenuBarView(controller: controller)
                .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                .fixedSize()
                .onGeometryChange(for: CGSize.self) { $0.size } action: { [weak self] size in
                    DispatchQueue.main.async { self?.resize(to: size) }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        )
        let initialSize = hosting.fittingSize
        hosting.sizingOptions = []
        let container = NSView(frame: NSRect(origin: .zero, size: initialSize))
        hosting.frame = container.bounds
        hosting.autoresizingMask = [.width, .height]
        container.addSubview(hosting)

        let newPanel = KeyablePanel(
            contentRect: .zero,
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        newPanel.level = .floating
        newPanel.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
        newPanel.isOpaque = false
        newPanel.backgroundColor = .clear
        newPanel.hasShadow = true
        newPanel.hidesOnDeactivate = false
        newPanel.isReleasedWhenClosed = false
        newPanel.appearance = NSAppearance(named: .darkAqua)
        newPanel.contentView = container
        newPanel.setContentSize(initialSize)
        newPanel.delegate = self
        panel = newPanel

        position(newPanel)
        NSApp.activate(ignoringOtherApps: true)
        newPanel.makeKeyAndOrderFront(nil)
        // Match the menu bar popover, which opens without a focused control.
        newPanel.makeFirstResponder(nil)
    }

    func close() {
        guard let closing = panel else { return }
        panel = nil
        closing.delegate = nil
        closing.orderOut(nil)
        // Drop the content so MenuBarView disappears and its polling stops.
        closing.contentView = nil
    }

    /// Keeps the top edge in place as the content grows or shrinks.
    private func resize(to size: CGSize) {
        guard let panel, size.width > 0, size.height > 0, panel.frame.size != size else { return }
        let top = panel.frame.maxY
        panel.setFrame(NSRect(x: panel.frame.minX, y: top - size.height, width: size.width, height: size.height), display: true)
    }

    /// Top center, clear of the Ask Me alert's default spot at top right.
    private func position(_ panel: NSPanel) {
        guard let visible = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame else { return }
        panel.setFrameTopLeftPoint(NSPoint(x: visible.midX - panel.frame.width / 2, y: visible.maxY - 8))
    }

    func windowDidResignKey(_ notification: Notification) {
        close()
    }
}

private final class KeyablePanel: NSPanel {
    override var canBecomeKey: Bool { true }

    override func cancelOperation(_ sender: Any?) {
        (delegate as? PanelWindowPresenter)?.close()
    }
}
