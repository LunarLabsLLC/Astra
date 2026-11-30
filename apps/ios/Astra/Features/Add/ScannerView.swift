import AVFoundation
import SwiftUI
import UIKit

struct ScannerView: View {
    @Binding var route: AddRoute
    @State private var access = AVCaptureDevice.authorizationStatus(for: .video)
    @State private var unreadable = false

    private var usable: Bool {
        access == .authorized && AVCaptureDevice.default(for: .video) != nil
    }

    var body: some View {
        VStack(spacing: Space.s4) {
            if usable {
                CameraPreview { text in
                    guard SetupLink(text) != nil else {
                        unreadable = true
                        return false
                    }
                    route = .review(text)
                    return true
                }
                .clipShape(RoundedRectangle(cornerRadius: Radius.lg))
                .overlay(alignment: .center) {
                    RoundedRectangle(cornerRadius: Radius.md).strokeBorder(Palette.starlight, lineWidth: 3).frame(width: 200, height: 200)
                }
                .accessibilityLabel("Camera view")
                if unreadable {
                    InlineError(text: Messages.notSetupCode)
                } else {
                    Text("Hold the camera over the QR code on the site's two-step sign-in page.")
                        .textStyle(.bodySmall)
                        .foregroundStyle(Palette.textSecondary)
                        .multilineTextAlignment(.center)
                }
                Button("Enter a setup key instead") { route = .manual }.astraButton(.secondary)
            } else if access == .notDetermined {
                Spacer()
                ProgressView()
                Spacer()
            } else {
                Spacer()
                Image(systemName: "camera").font(.largeTitle).foregroundStyle(Palette.textSecondary).accessibilityHidden(true)
                Text("Astra can't use the camera").textStyle(.title2).foregroundStyle(Palette.textPrimary)
                Text("Allow the camera for Astra in system settings, or type the setup key the site shows near its QR code.")
                    .textStyle(.body)
                    .foregroundStyle(Palette.textSecondary)
                    .multilineTextAlignment(.center)
                Spacer()
                Button("Open settings") {
                    if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                }
                .astraButton(.primary)
                Button("Enter a setup key") { route = .manual }.astraButton(.secondary)
            }
        }
        .padding(Space.s4)
        .navigationTitle("Scan the QR code")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { CloseButton() }
        .task {
            if access == .notDetermined {
                _ = await AVCaptureDevice.requestAccess(for: .video)
                access = AVCaptureDevice.authorizationStatus(for: .video)
            }
        }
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

    func updateUIView(_ uiView: PreviewView, context: Context) {}

    static func dismantleUIView(_ uiView: PreviewView, coordinator: Coordinator) {
        coordinator.session.stopRunning()
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        let session = AVCaptureSession()
        let found: (String) -> Bool
        private var done = false
        private var rejected: String?

        init(found: @escaping (String) -> Bool) {
            self.found = found
        }

        func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
            guard !done, let text = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue, text != rejected else { return }
            if found(text) {
                done = true
                session.stopRunning()
            } else {
                rejected = text
            }
        }
    }

    final class PreviewView: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        var previewLayer: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
    }
}
