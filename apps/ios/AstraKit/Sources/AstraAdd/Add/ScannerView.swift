import AVFoundation
import AstraCore
import AstraDesign
import CryptoKit
import SwiftUI
import UIKit

package struct ScannerView: View {
    @Environment(\.dismiss) private var dismiss
    private let setupRoute: Binding<AddRoute>?
    private let pairing: ((Data) -> String?)?

    init(route: Binding<AddRoute>) {
        setupRoute = route
        pairing = nil
    }

    package init(pairing: @escaping (Data) -> String?) {
        setupRoute = nil
        self.pairing = pairing
    }
    @State private var access = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var scanError: String?

    private var usable: Bool {
        access == .authorized && AVCaptureDevice.default(for: .video) != nil
    }

    package var body: some View {
        ScrollView {
            VStack(spacing: Space.s4) {
                if usable {
                    CameraPreview { text in
                        if let pairing {
                            scanError = pairing(Self.pairingData(text) ?? Data())
                            return scanError == nil
                        }
                        guard SetupLink(text) != nil else {
                            scanError = Messages.notSetupCode
                            return false
                        }
                        setupRoute?.wrappedValue = .review(text)
                        return true
                    }
                    .frame(minHeight: 240)
                    .clipShape(RoundedRectangle(cornerRadius: Radius.lg))
                    .overlay(alignment: .center) {
                        RoundedRectangle(cornerRadius: Radius.md).strokeBorder(Palette.starlight, lineWidth: 3).frame(width: 200, height: 200)
                    }
                    .accessibilityLabel("Camera view")
                    if let scanError {
                        InlineError(text: scanError)
                    } else {
                        Text(pairing == nil
                             ? "Hold the camera over the QR code on the site's two-step sign-in page."
                             : "Point the camera at the QR code shown in Astra on the new device.")
                            .textStyle(.bodySmall)
                            .foregroundStyle(Palette.textSecondary)
                            .multilineTextAlignment(.center)
                    }
                    if let setupRoute {
                        Button("Enter a setup key instead") { setupRoute.wrappedValue = .manual }.astraButton(.secondary)
                    }
                } else if access == .notDetermined {
                    ProgressView()
                } else {
                    Image(systemName: "camera").font(.largeTitle).foregroundStyle(Palette.textSecondary).accessibilityHidden(true)
                    Text("Astra can't use the camera").textStyle(.title2).foregroundStyle(Palette.textPrimary)
                    Text(pairing == nil
                         ? "Allow the camera for Astra in system settings, or type the setup key the site shows near its QR code."
                         : "Allow the camera for Astra in Settings to scan the pairing QR code on your other device.")
                        .textStyle(.body)
                        .foregroundStyle(Palette.textSecondary)
                        .multilineTextAlignment(.center)
                    Button("Open settings") {
                        if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                    }
                    .astraButton(.primary)
                    if let setupRoute {
                        Button("Enter a setup key") { setupRoute.wrappedValue = .manual }.astraButton(.secondary)
                    } else {
                        Button("Cancel") { dismiss() }.astraButton(.secondary)
                    }
                }
            }
            .padding(Space.s4)
        }
        .navigationTitle(pairing == nil ? "Scan the QR code" : "Scan pairing QR code")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { CloseButton() }
        .task {
            if access == .notDetermined {
                _ = await AVCaptureDevice.requestAccess(for: .video)
                access = AVCaptureDevice.authorizationStatus(for: .video)
            }
        }
    }

    private static func pairingData(_ text: String) -> Data? {
        guard text.utf8.count <= 5464 else { return nil }
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.utf8.count % 4) % 4)
        guard let bytes = Data(base64Encoded: base64), SyncSessionTransport.base64URL(bytes) == text else { return nil }
        return bytes
    }
}

struct CameraPreview: UIViewRepresentable {
    let found: (String) -> Bool

    func makeCoordinator() -> Coordinator {
        Coordinator(found: found)
    }

    func makeUIView(context: Context) -> PreviewView {
        let view = PreviewView()
        let session = context.coordinator.session
        if let device = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) {
            session.addInput(input)
            let output = AVCaptureMetadataOutput()
            if session.canAddOutput(output) {
                session.addOutput(output)
                output.setMetadataObjectsDelegate(context.coordinator, queue: .main)
                output.metadataObjectTypes = [.qr]
            }
        }
        view.previewLayer.session = session
        view.previewLayer.videoGravity = .resizeAspectFill
        DispatchQueue.global(qos: .userInitiated).async { session.startRunning() }
        return view
    }

    func updateUIView(_ uiView: PreviewView, context: Context) {
        context.coordinator.found = found
    }

    static func dismantleUIView(_ uiView: PreviewView, coordinator: Coordinator) {
        coordinator.session.stopRunning()
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        let session = AVCaptureSession()
        var found: (String) -> Bool
        private var done = false
        private var rejected: SHA256.Digest?

        init(found: @escaping (String) -> Bool) {
            self.found = found
        }

        func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
            guard !done, let text = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue else { return }
            let digest = SHA256.hash(data: Data(text.utf8))
            guard digest != rejected else { return }
            if found(text) {
                done = true
                session.stopRunning()
            } else {
                rejected = digest
            }
        }
    }

    final class PreviewView: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        var previewLayer: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
    }
}
